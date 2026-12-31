"""Core parsing, routing and rendering tests (synthetic fixtures only)."""

from __future__ import annotations

import json

from advisory_radar import core
from advisory_radar.config import DEFAULT_THRESHOLDS


class TestIds:
    def test_extract_ids_normalises(self):
        assert core.extract_ids("CVE-2026-1234 and ghsa-abcd-efgh-ijkl, PSA-2026-00001-1") == (
            "CVE-2026-1234",
            "GHSA-abcd-efgh-ijkl",
            "PSA-2026-00001-1",
        )

    def test_dsa_id(self):
        assert core.dsa_id("DSA-6558-1 curl - security update") == "DSA-6558-1"
        assert core.dsa_id("some other title") is None

    def test_php_release_requires_php_host(self):
        assert core.php_release("PHP 8.4.26 released!", "https://www.php.net/releases/8.4.26.php") == "8.4.26"
        assert core.php_release("PHP 8.4.26 released!", "https://evil.example.com/x") is None

    def test_nodejs_slug(self):
        slug = core.nodejs_slug("https://nodejs.org/en/blog/vulnerability/october-2026-security-releases")
        assert slug == "october-2026-security-releases"
        assert core.nodejs_slug("https://nodejs.org/en/blog/vulnerability/openssl-assessment") == "openssl-assessment"
        assert core.nodejs_slug("https://nodejs.org/en/blog/release/x") is None
        assert core.nodejs_slug("https://evil.example.com/en/blog/vulnerability/x") is None

    def test_headline_strips_repeated_summary(self):
        assert core.headline("Title", "Title repeated body") == ("Title", "repeated body")


class TestNeutralise:
    def test_escapes_markdown_and_control_chars(self):
        out = core.neutralise("**bold** [link](https://x.example) \u202e bidi")
        assert "**" not in out.replace("\\*", "")
        assert "\u202e" not in out
        assert "https\\://" in out

    def test_md_collapses_to_one_line(self):
        assert core._md("a\nb\t c") == core.neutralise("a b c")

    def test_cap_never_ends_in_lone_backslash(self):
        assert not core._cap("x" * 50 + "\\", 10).endswith("\\…")

    def test_public_https(self):
        assert core._public_https("https://example.com/a?b=1")
        assert not core._public_https("http://example.com")
        assert not core._public_https("https://user@example.com")
        assert not core._public_https("https://exa mple.com")


class TestFactsParsing:
    def test_cve_org_cna_wins_over_adp(self):
        document = {
            "containers": {
                "cna": {"metrics": [{"cvssV3_1": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N"}}]},
                "adp": [
                    {
                        "providerMetadata": {"shortName": "CISA-ADP"},
                        "metrics": [
                            {"cvssV3_1": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:L"}},
                            {"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}]}}},
                        ],
                    }
                ],
            }
        }
        cvss, ssvc, remote, malformed = core.cve_org_facts(document)
        assert malformed is False
        assert cvss == 9.8 and ssvc == "active" and remote is True

    def test_nvd_prefers_primary(self):
        document = {
            "vulnerabilities": [
                {
                    "cve": {
                        "metrics": {
                            "cvssMetricV31": [
                                {"type": "Primary", "cvssData": {"baseScore": 5.0, "vectorString": "AV:L"}},
                                {"type": "Secondary", "cvssData": {"baseScore": 9.0, "vectorString": "AV:N/PR:N/UI:N"}},
                            ]
                        }
                    }
                }
            ]
        }
        assert core.nvd_facts(document) == (5.0, False, False)

    def test_disagreeing_vectors_are_all_kept_with_their_providers(self):
        v31, v40 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N", "CVSS:4.0/AV:L/AC:H/PR:H/UI:N"
        cna = {
            "metrics": [
                {
                    "cvssV3_1": {"baseScore": 9.8, "vectorString": v31},
                    "cvssV4_0": {"baseScore": 5.1, "vectorString": v40},
                }
            ],
            "problemTypes": [{"descriptions": [{"cweId": "CWE-79"}, {"cweId": "<b>CWE-1</b>"}, "damaged"]}],
            "affected": [
                {
                    "product": "widget",
                    "versions": [
                        {"version": "1.0", "lessThan": "1.2", "status": "affected"},
                        {"version": "2.0", "status": "unaffected"},
                    ],
                }
            ],
        }
        options = [{"Exploitation": "poc"}, {"Technical Impact": "enormous"}]
        adp = {
            "providerMetadata": {"shortName": "CISA-ADP"},
            "metrics": [
                {"cvssV3_1": {"baseScore": 4.3, "vectorString": v31}},
                {"other": {"type": "ssvc", "content": {"options": options}}},
            ],
        }
        found = core.cve_org_evidence({"containers": {"cna": cna, "adp": [adp]}})
        assert sorted(found["cvss"]) == [
            ["CISA-ADP", "3.1", 4.3, v31],
            ["CNA", "3.1", 9.8, v31],
            ["CNA", "4.0", 5.1, v40],
        ]
        assert found["ssvc"] == {"Exploitation": "poc"}, "a missing or unknown decision point is no value"
        assert found["cwe"] == ["CWE-79"] and found["affected"] == "widget 1.0 before 1.2"
        assert core.cve_org_evidence({}) == {"cvss": [], "ssvc": {}, "cwe": [], "affected": ""}

    def test_nvd_and_osv_evidence_reach_the_cache_without_another_request(self):
        cve, ghsa, calls = "CVE-2099-0001", "GHSA-aaaa-bbbb-cccc", []
        vector = "CVSS:4.0/AV:N/AC:L"
        nvd = {
            "id": cve,
            "weaknesses": [{"description": [{"value": "CWE-20"}, {"value": "NVD-CWE-noinfo"}]}],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "type": "Primary",
                        "cvssData": {"version": "3.1", "baseScore": 5.0, "vectorString": "CVSS:3.1/AV:L"},
                    },
                    {"type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 9.0}},
                ]
            },
        }
        answers = {
            core.CVE_ORG_URL: {"cveMetadata": {"cveId": cve}, "containers": {"cna": {}}},
            core.NVD_URL: {"vulnerabilities": [{"cve": nvd}]},
            core.EPSS_URL: {"data": [{"cve": cve, "epss": "0.2", "percentile": "0.9", "date": "2099-01-02"}]},
            core.OSV_URL: {
                "id": ghsa,
                "aliases": [cve],
                "severity": [{"type": "CVSS_V4", "score": vector}],
                "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-22"]},
            },
        }

        def http(method, url, headers, body):
            calls.append(url)
            return 200, {}, json.dumps(next(v for k, v in answers.items() if url.startswith(k))).encode()

        cache: dict = {}
        intel = core.Intel(http, cache, lambda: 1000.0, lambda seconds: None)
        intel.ghsa(ghsa)
        fact = intel.cves([cve])[cve]
        assert len(calls) == 4, "one request per provider, as before"
        assert fact.cvss == 5.0 and cache[cve]["at"] == 1000
        assert fact.evidence == cache[cve]["evidence"] == intel.cves([cve])[cve].evidence
        assert fact.evidence["cvss"] == [
            ["NVD", "3.1", 5.0, "CVSS:3.1/AV:L"],
            ["NVD (secondary)", "3.1", 9.0, ""],
        ]
        assert fact.evidence["cwe"] == ["CWE-20"] and fact.evidence["epss_date"] == "2099-01-02"
        assert cache[ghsa]["evidence"] == {"cvss": [["GHSA/OSV", "4.0", None, vector]], "cwe": ["CWE-22"]}

    def test_the_kev_record_never_turns_a_failed_read_into_not_listed(self):
        state = {**core.new_state(), "seen": {"CVE-2099-0001": {}, "CVE-2099-0002": {}}}
        core.record_kev(state, frozenset(), False, {}, 10)
        assert "kev_listed" not in state
        listed = frozenset({"CVE-2099-0001", "CVE-2099-0009"})
        core.record_kev(state, listed, False, {}, 20)
        assert state["kev_listed"] == {"at": None, "listed": {"CVE-2099-0001": None}}
        core.record_kev(state, listed, True, {"CVE-2099-0001": 1}, 30)
        assert state["kev_listed"] == {"at": 30, "listed": {"CVE-2099-0001": "1970-01-02"}}
        # Neither a failed read nor an older copy without the CVE takes it off the list or moves the time.
        core.record_kev(state, frozenset(), False, {}, 40)
        core.record_kev(state, frozenset({"CVE-2099-0002"}), False, {}, 50)
        core.record_kev(state, listed, False, {}, 60)
        assert state["kev_listed"] == {"at": 30, "listed": {"CVE-2099-0001": "1970-01-02", "CVE-2099-0002": None}}
        core.record_kev(state, listed, True, {}, 70)
        assert state["kev_listed"] == {"at": 70, "listed": {"CVE-2099-0001": None}}

    def test_a_cve_first_seen_after_the_last_catalogue_read_is_unknown_not_unlisted(self):
        state = {**core.new_state(), "seen": {"CVE-2099-0001": {"at": 20}, "CVE-2099-0002": {"at": 40}}}
        state["pending"] = [{"ids": ["CVE-2099-0003"], "queued_at": 30}, {"ids": ["CVE-2099-0004"], "queued_at": 31}]
        assert core.kev_listing(state, "CVE-2099-0001") == (None, None, None), "the catalogue was never read"
        core.record_kev(state, frozenset({"CVE-2099-0009"}), True, {}, 30)
        for cve, expected in {
            "CVE-2099-0001": (False, None, 30),
            "CVE-2099-0002": (None, None, None),
            "CVE-2099-0003": (False, None, 30),
            "CVE-2099-0004": (None, None, None),
            "CVE-2099-0009": (None, None, None),
        }.items():
            assert core.kev_listing(state, cve) == expected, cve

    def test_the_notes_about_unsent_advisories_have_a_hard_limit(self, monkeypatch):
        monkeypatch.setattr(core, "MAX_UNSENT", 3)
        state = core.new_state()
        for n in range(5):
            item = core.Item(f"g{n}", f"Title {n}", "https://vendor.example.com/a", "", None, ())
            core._unsent(state, [f"CVE-2099-000{n}"], item, "backlog", "old", n)
        assert [note["ids"] for note in state["unsent"]] == [[f"CVE-2099-000{n}"] for n in (2, 3, 4)]
        assert len(state["seen"]) == 5, "the identifier and its outcome stay"

    def test_remote_unauth_token_exact(self):
        assert core.remote_unauth("CVSS:3.1/AV:N/AC:L/PR:N/UI:N")
        assert not core.remote_unauth("CVSS:3.1/AV:NX/PR:N/UI:N")
        assert not core.remote_unauth("CVSS:3.1/AV:N/AC:L/PR:N")  # UI missing
        assert not core.remote_unauth(None)

    def test_parse_php_changelog(self):
        page = (
            '<section class="version" id="8.4.26"><h3><time class="releasedate" datetime="2026-10-21">'
            "2026-10-21</time></h3> Fixed CVE-2026-1111, CVE-2026-2222 and GHSA-aaaa-bbbb-cccc. </section>"
        )
        sections = core.parse_php_changelog(page)
        assert sections["8.4.26"] == ("2026-10-21", ("CVE-2026-2222", "CVE-2026-1111"), ("GHSA-aaaa-bbbb-cccc",))

    def test_parse_nodejs_page(self):
        page = (
            "Updates are now available for the 26.x, 24.x Node.js release lines. Fixed CVE-2026-9999 and cve-2026-1000."
        )
        release = core.parse_nodejs_page(page)
        assert release.cves == ("CVE-2026-9999", "CVE-2026-1000")
        assert release.lines == ("26.x", "24.x")


class TestRouting:
    def facts(self, cvss=None, ssvc=None, epss=None, complete=True, remote=False, skipped=False):
        return core.CveFacts(cvss, ssvc, epss, None, complete, skipped=skipped, remote_unauth=remote)

    def test_critical_reasons_order(self):
        assert core.critical_reason(self.facts(), kev=True, thresholds=DEFAULT_THRESHOLDS) == "kev"
        assert core.critical_reason(self.facts(ssvc="active"), kev=False, thresholds=DEFAULT_THRESHOLDS) == "ssvc"
        assert (
            core.critical_reason(self.facts(cvss=9.5, remote=True), kev=False, thresholds=DEFAULT_THRESHOLDS)
            == "remote"
        )
        assert core.critical_reason(self.facts(cvss=9.5, epss=0.5), kev=False, thresholds=DEFAULT_THRESHOLDS) == "epss"
        assert core.critical_reason(self.facts(cvss=9.5), kev=False, thresholds=DEFAULT_THRESHOLDS) is None

    def test_level_suppression_needs_complete_data(self):
        assert core.level_of(self.facts(cvss=3.0), kev=False, kev_known=True, thresholds=DEFAULT_THRESHOLDS) == (
            "suppressed",
            None,
        )
        assert core.level_of(
            self.facts(cvss=3.0, complete=False), kev=False, kev_known=True, thresholds=DEFAULT_THRESHOLDS
        ) == ("warning", None)
        assert core.level_of(self.facts(), kev=False, kev_known=False, thresholds=DEFAULT_THRESHOLDS) == (
            "warning",
            None,
        )

    def test_judge_picks_deciding_cve(self):
        facts = {"CVE-2026-1": self.facts(cvss=5.0), "CVE-2026-2": self.facts(cvss=9.8, remote=True)}
        verdict = core.judge(
            ["CVE-2026-1", "CVE-2026-2"], facts, frozenset(), True, None, thresholds=DEFAULT_THRESHOLDS
        )
        assert verdict.tag == "critical"
        assert "CVE-2026-2" in verdict.line

    def test_judge_suppressed_and_warning(self):
        facts = {"CVE-2026-1": self.facts(cvss=2.0)}
        assert (
            core.judge(["CVE-2026-1"], facts, frozenset(), True, None, thresholds=DEFAULT_THRESHOLDS).tag
            == "suppressed"
        )
        facts = {"CVE-2026-1": self.facts(cvss=6.0)}
        assert (
            core.judge(["CVE-2026-1"], facts, frozenset(), True, None, thresholds=DEFAULT_THRESHOLDS).tag == "warning"
        )

    def test_judge_unscored_never_suppressed(self):
        facts = {"CVE-2026-1": self.facts(complete=False, skipped=True)}
        assert (
            core.judge(["CVE-2026-1"], facts, frozenset(), True, None, thresholds=DEFAULT_THRESHOLDS).tag == "warning"
        )

    def test_metrics_line_english(self):
        line = core.metrics_line(9.8, 0.42, 0.99, "active", True)
        assert "CVSS 9.8" in line and "EPSS 0.42 (p99)" in line and "SSVC active" in line and "KEV" in line


class TestRender:
    def test_render_blocks_and_caps(self):
        title, body = core.render(
            "critical",
            "Some advisory",
            ["CVE-2026-1"],
            "CVSS 9.8",
            "note",
            "https://vendor.example.com/advisory",
            "Vendor **text** with markdown",
            1760000000,
            "feeds.example.com",
            "Vendor Feed",
            "https://feeds.example.com/rss",
        )
        assert title.startswith("CRITICAL:")
        assert "- **Severity:** CVSS 9.8" in body
        assert "- **IDs:** CVE-2026-1" in body
        assert "- **Advisory:** <https://vendor.example.com/advisory>" in body
        assert "- **Source:**" in body
        assert "> " in body  # blockquote excerpt
        assert "Vendor \\*\\*text\\*\\*" in body  # neutralised


class TestState:
    def test_delivered_marks_seen_and_watch(self):
        state = core.new_state()
        entry = {
            "kind": "new",
            "ids": ["CVE-2026-1"],
            "levels": {"CVE-2026-1": "critical"},
            "scores": {"CVE-2026-1": 9.8},
            "source": "s",
            "link": "https://x.example",
        }
        core._delivered(state, entry, 100)
        assert state["seen"]["CVE-2026-1"]["outcome"] == "delivered"
        assert state["watch"]["CVE-2026-1"]["cvss"] == 9.8

    def test_suppressed_records(self):
        state = core.new_state()
        item = core.Item("g", "t", "https://x.example", "s", None, ("CVE-2026-1",))
        verdict = core.Verdict("suppressed", (("CVE-2026-1", "suppressed"),), "CVSS 2.0", "")
        core._suppressed(state, ["CVE-2026-1"], verdict, item, {"CVE-2026-1": 2.0}, 100, DEFAULT_THRESHOLDS)
        assert state["seen"]["CVE-2026-1"]["outcome"] == "suppressed"
        assert "CVE-2026-1" in core._claimed(state)


def test_kev_load_fresh_and_fallback():
    from advisory_radar.kev import load_kev

    catalog = b'{"catalogVersion": "x", "vulnerabilities": [{"cveID": "cve-2026-1234"}]}'

    def http_ok(method, url, headers, body):
        assert "If-None-Match" not in headers
        return 200, {"ETag": "e1"}, catalog

    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        from pathlib import Path

        cache = Path(tmp) / "kev.json"
        kev, known = load_kev(http_ok, cache, save=True)
        assert known and kev == frozenset({"CVE-2026-1234"})

        # 304 path
        def http_304(method, url, headers, body):
            assert headers.get("If-None-Match") == "e1"
            return 304, {}, b""

        kev2, known2 = load_kev(http_304, cache, save=True)
        assert known2 and kev2 == kev
        # failure with cache falls back, but an unvalidated catalog may be missing a new entry: its CVEs still
        # promote, while never authorizing a suppression ("not listed" is not verified this pass)
        kev3, known3 = load_kev(lambda *a: (0, {}, b""), cache, save=True)
        assert kev3 == kev and known3 is False


def test_kev_days_are_cached_beside_the_ids_and_a_cache_without_them_is_fetched_whole(tmp_path):
    import json

    from advisory_radar.kev import KEV_CACHE_SCHEMA, load_kev
    from advisory_radar.state import save_state

    cache = tmp_path / "kev.json"
    rows = [{"cveID": "cve-2099-1001", "dateAdded": "1970-01-11"}, {"cveID": "CVE-2099-1002", "dateAdded": "soon"}]
    asked: list[dict] = []

    def http(method, url, headers, body):
        asked.append(headers)
        if "If-None-Match" in headers:
            return 304, {}, b""
        return 200, {"ETag": "e1"}, json.dumps({"vulnerabilities": rows}).encode()

    old = {"schema": KEV_CACHE_SCHEMA, "etag": "e0", "last_modified": "", "cves": ["CVE-2099-1001"]}
    for damaged in ({}, {"added": ["x"]}, {"added": {"CVE-2099-1001": 7}}):
        save_state(cache, {**old, **damaged})
        added: dict[str, int] = {}
        load_kev(http, cache, save=True, added=added)
        assert "If-None-Match" not in asked[-1], "a 304 would leave the days unknown"
        assert added == {"CVE-2099-1001": 10}, "a day that cannot be read is left out, not guessed"
    document = json.loads(cache.read_text())
    assert document["schema"] == KEV_CACHE_SCHEMA and document["cves"] == ["CVE-2099-1001", "CVE-2099-1002"]
    added = {}
    assert load_kev(http, cache, save=True, added=added) == (frozenset(document["cves"]), True)
    assert asked[-1]["If-None-Match"] == "e1" and added == {"CVE-2099-1001": 10}
    save_state(cache, old)
    added = {}
    assert load_kev(lambda *a: (304, {}, b""), cache, save=True, added=added)[1] is True
    assert added == {}, "a 304 nobody asked for brings no days"


class TestEnvDefaults:
    def test_expand_default_unset_empty_set_and_empty_default(self, tmp_path):
        from advisory_radar.config import _expand, config_from_document

        resolved: list[str] = []
        assert _expand("${SAMPLE:-fallback}", {}, resolved) == "fallback"
        assert _expand("${SAMPLE:-fallback}", {"SAMPLE": ""}, resolved) == "fallback"
        assert _expand("${SAMPLE:-}", {}, resolved) == ""
        assert resolved == []
        assert _expand("${SAMPLE:-fallback}", {"SAMPLE": "custom-value"}, resolved) == "custom-value"
        assert resolved == ["custom-value"]

        doc = {
            "sources": [{"id": "feed", "type": "rss", "url": "https://${HOST:-feeds.example.net}/rss"}],
            "notifiers": [{"id": "ops", "type": "ntfy", "url": "${HOOK:-https://ntfy.example.net/h}", "topic": "a"}],
        }
        cfg_path = tmp_path / "config.yml"
        unset = config_from_document(doc, cfg_path, {})
        assert unset.secret_names == ("HOOK", "HOST")
        assert unset.secret_values == ()
        assert unset.sources[0]["url"] == "https://feeds.example.net/rss"
        assert unset.notifiers[0]["url"] == "https://ntfy.example.net/h"

        present = config_from_document(doc, cfg_path, {"HOOK": "https://override.example.net/secret"})
        assert present.secret_names == ("HOOK", "HOST")
        assert present.secret_values == ("https://override.example.net/secret",)

    def test_expand_default_refuses_nested_and_file_names(self):
        import pytest

        from advisory_radar.config import ConfigError, _expand

        with pytest.raises(ConfigError, match="nested"):
            _expand("${OUTER:-${INNER}}", {})
        with pytest.raises(ConfigError, match="_FILE"):
            _expand("${TOKEN_FILE:-fallback}", {})
