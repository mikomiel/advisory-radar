"""The ``takeover`` level rule: the decision per CVE, the reason a page shows, the watch list across a change of rule,
the ``cvss`` rule that must stay what it was, and the pages that say which rule is in force.
"""

from __future__ import annotations

import itertools
import json

import pytest
from fastapi.testclient import TestClient

from advisory_radar import core
from advisory_radar.config import DEFAULT_THRESHOLDS, ConfigError, Thresholds, load_config
from advisory_radar.runtime import Runtime
from advisory_radar.state import save_state
from advisory_radar.watchlist import Policy
from advisory_radar.web import create_app

NOW = 4082400000  # 2099-05-13
DAY = 86400
CVE = "CVE-2099-0001"
GHSA = "GHSA-aaaa-bbbb-cccc"
TAKEOVER = Thresholds(level_rule="takeover")
LOGIN = Thresholds(level_rule="takeover", include_login_required=True)
TOKEN = "secret-token-0123456789abcdef"

RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
RCE_V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
DOS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
DOS_V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
MINOR = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
ACCOUNT = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"
CLICK = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"


def facts(cvss, *vectors, ssvc=None, epss=None, complete=True, points=None, osv=(), remote=False):
    """Facts whose rows are ``(score, vector)`` pairs, or a vector that has the CVE's own score."""
    rows = [["CNA", "", *vector] if isinstance(vector, tuple) else ["CNA", "", cvss, vector] for vector in vectors]
    evidence = {"cvss": rows, "ssvc": points or {}}
    extra = tuple(["GHSA/OSV", "", None, vector] for vector in osv)
    return core.CveFacts(cvss, ssvc, epss, None, complete, remote_unauth=remote, evidence=evidence, advisory_rows=extra)


def level(fact, *, kev=False, known=True, rule=TAKEOVER, fallback=None):
    return core.level_of(fact, kev, known, fallback, thresholds=rule)


# --- the decision ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fact", "expected"),
    [
        (facts(8.0, RCE), "takeover"),
        (facts(9.8, RCE.replace("3.1", "3.0")), "takeover"),
        (facts(9.3, RCE_V4), "takeover"),
        (facts(8.7, DOS_V4.replace("SC:N", "SC:H")), "takeover"),
        (facts(8.6, RCE.replace("I:H", "I:N").replace("A:H", "A:N")), "takeover"),
        # The providers disagree: one takeover vector is enough, with its own score or, without one, the CVE's.
        (facts(7.5, DOS, (9.8, RCE)), "takeover"),
        (facts(8.1, CLICK, (None, RCE)), "takeover"),
        (facts(8.1, CLICK, osv=[RCE_V4]), "takeover"),
        # An incomplete lookup takes nothing away from what was read.
        (facts(9.8, RCE, complete=False), "takeover"),
        (facts(None, points={"Automatable": "yes", "Technical Impact": "total"}), "takeover"),
        (facts(9.1, LOCAL, epss=0.10), "epss"),
        (facts(9.9, RCE, ssvc="active"), "ssvc"),
    ],
)
def test_what_is_critical(fact, expected):
    assert level(fact) == ("critical", expected)
    assert level(fact, known=False) == ("critical", expected)
    assert level(fact, kev=True) == ("critical", "kev")


def test_a_login_counts_only_when_the_setting_says_so():
    assert level(facts(9.9, ACCOUNT)) == ("warning", None)
    assert level(facts(9.9, ACCOUNT), rule=LOGIN) == ("critical", "login")
    assert level(facts(8.9, ACCOUNT), rule=LOGIN) == ("warning", None)
    assert level(facts(9.9, ACCOUNT.replace("PR:L", "PR:H")), rule=LOGIN) == ("warning", None)


def test_the_vector_bars_do_not_follow_critical_cvss():
    strict = Thresholds(critical_cvss=10.0, level_rule="takeover")
    loose = Thresholds(critical_cvss=5.0, level_rule="takeover")
    assert level(facts(8.0, RCE), rule=strict) == ("critical", "takeover")
    assert level(facts(7.9, RCE), rule=loose) == ("warning", None)


@pytest.mark.parametrize(
    ("fact", "detail"),
    [
        (facts(7.9, RCE), "remote attack scored below 8.0"),
        (facts(9.9, ACCOUNT), "needs a login"),
        (facts(8.8, CLICK), "needs user interaction"),
        (facts(8.8, CLICK.replace("PR:N", "PR:H")), "needs a login and user interaction"),
        (facts(8.8, RCE.replace("AV:N", "AV:A")), "adjacent network only"),
        (facts(7.8, LOCAL), "local access only"),
        # A low score does not hide a High impact, and the vector with the fewest obstacles speaks.
        (facts(3.9, LOCAL), "local access only"),
        (facts(7.5, DOS, (5.0, LOCAL), (6.0, CLICK)), "needs user interaction"),
        (facts(7.5, DOS, osv=[CLICK]), "needs user interaction"),
        (facts(None), "not scored yet"),
        (facts(None, osv=[RCE]), "not scored yet"),
        (facts(None, osv=[DOS]), "not scored yet"),
        (facts(7.5, ""), "no readable CVSS vector"),
        (facts(7.5), "no readable CVSS vector"),
    ],
)
def test_what_is_a_warning_and_why(fact, detail):
    assert level(fact) == ("warning", None)
    assert core.level_detail(fact, True, thresholds=TAKEOVER) == detail


@pytest.mark.parametrize(
    ("fact", "detail"),
    [
        (facts(7.5, DOS), "denial of service only"),
        (facts(8.7, DOS_V4), "denial of service only"),
        (facts(8.7, DOS_V4 + "/E:A/S:N/AU:Y/U:Amber"), "denial of service only"),
        (facts(6.5, MINOR), "low impact"),
        (facts(7.5, DOS, MINOR, osv=[DOS_V4]), "denial of service only"),
        (facts(3.9, ""), "score below 4"),
        (facts(2.1, "AV:L/AC:L/Au:N/C:P/I:N/A:N"), "score below 4"),
    ],
)
def test_what_is_suppressed_and_why(fact, detail):
    assert level(fact) == ("suppressed", None)
    assert core.level_detail(fact, True, thresholds=TAKEOVER) == detail
    # The same facts, not measured in full or without the catalogue, are unknown.
    assert level(fact, known=False) == ("warning", None)
    assert level(core.replace(fact, complete=False)) == ("warning", None)


@pytest.mark.parametrize(
    "vector",
    [
        "AV:N/AC:L/Au:N/C:N/I:N/A:C",  # v2 has other names, so nothing is missing from it
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H/E:…",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/C:L/I:N/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:X/I:N/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:HL/I:N/A:H",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H",
        "CVSS:9.9/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        DOS.lower(),
        DOS + "/",
        DOS + "\n",
        " " + DOS,
        DOS.replace("CVSS:3.1/", ""),
        "/",
        "A:B:C/" * 50,
        None,
        17,
        [DOS],
    ],
)
def test_a_vector_that_was_not_understood_never_suppresses(vector):
    assert level(facts(7.5, vector)) == ("warning", None)
    assert level(facts(7.5, DOS, vector)) == ("warning", None), "nor beside one that was"
    assert core.level_detail(facts(7.5, DOS, vector), True, thresholds=TAKEOVER) == "no readable CVSS vector"


@pytest.mark.parametrize("vector", [RCE + "/PR:H", RCE + "/AV:L", RCE + "/UI:R", RCE.replace("/PR:N", ""), "XAV:N"])
def test_a_contradictory_vector_is_no_takeover(vector):
    assert level(facts(9.8, vector)) == ("warning", None)


@pytest.mark.parametrize("rows", [None, "x", {}, [None], [[]], [["CNA", "3.1", 7.5]], [["CNA", "3.1", 7.5, DOS, 1]]])
def test_damaged_evidence_is_unknown(rows):
    fact = core.CveFacts(7.5, None, None, None, True, evidence={"cvss": rows})
    assert level(fact) == ("warning", None)


def test_a_list_that_may_have_been_cut_never_suppresses():
    rows = [(7.5, DOS + f"/E:{'X' * n}") for n in range(1, 7)] + [(n / 10, DOS) for n in range(40, 50)]
    assert len(rows) == core.MAX_EVIDENCE_ROWS
    assert level(facts(7.5, *rows[:-1])) == ("suppressed", None)
    assert level(facts(7.5, *rows)) == ("warning", None)


def test_facts_from_an_earlier_release_use_the_old_remote_test_and_are_never_suppressed_by_impact():
    def old(cvss, remote):
        return core.CveFacts(cvss, None, None, None, True, remote_unauth=remote)

    assert level(old(9.8, True)) == ("critical", "remote")
    assert level(old(9.8, False)) == level(old(8.5, True)) == level(old(7.5, True)) == ("warning", None)
    assert level(old(3.0, True)) == ("suppressed", None)


def test_an_osv_label_still_suppresses_a_low_cve_but_not_one_with_a_high_impact():
    assert level(facts(None), fallback=3.9) == ("suppressed", None)
    assert core.level_detail(facts(None), True, 3.9, thresholds=TAKEOVER) == "score below 4"
    assert level(facts(None, osv=[LOCAL]), fallback=3.9) == ("warning", None)
    assert level(facts(None, osv=[DOS]), fallback=6.9) == ("warning", None), "a label is no measured score"


def test_no_incomplete_measurement_is_ever_suppressed():
    vectors = [(), (DOS,), (MINOR,), (RCE,), ("",), (DOS, "junk")]
    for scores, rows, osv, complete, known in itertools.product(
        (None, 0.0, 3.9, 7.5, 10.0), vectors, vectors, (True, False), (True, False)
    ):
        for fact in (
            facts(scores, *rows, osv=osv, complete=complete),
            core.CveFacts(scores, None, None, None, complete),
        ):
            for rule in (TAKEOVER, LOGIN, DEFAULT_THRESHOLDS):
                if level(fact, known=known, rule=rule)[0] == "suppressed":
                    assert complete and known and scores is not None


# --- the cvss rule stays what it was -----------------------------------------------------------


def _former_level(fact, kev, kev_known, fallback, rule):
    """The decision as it was before ``level_rule`` existed, copied so that the two run on the same facts."""
    if kev:
        return "critical", "kev"
    if fact.ssvc == "active":
        return "critical", "ssvc"
    if fact.cvss is not None and fact.cvss >= rule.critical_cvss:
        if fact.remote_unauth:
            return "critical", "remote"
        if fact.epss is not None and fact.epss >= rule.critical_epss:
            return "critical", "epss"
    cvss = fact.cvss if fact.cvss is not None else fallback
    if fact.complete and kev_known and cvss is not None and cvss < rule.suppress_below_cvss:
        return "suppressed", None
    return "warning", None


def test_the_cvss_rule_ignores_the_vectors():
    points = {"Automatable": "yes", "Technical Impact": "total"}
    for rule in (DEFAULT_THRESHOLDS, Thresholds(7.0, 0.5, 2.0, include_login_required=True)):
        for cvss, epss, ssvc, vector, complete, kev, known, fallback in itertools.product(
            (None, 1.0, 3.9, 4.0, 7.5, 8.0, 9.0, 10.0),
            (None, 0.05, 0.6),
            (None, "active"),
            (RCE, DOS, ACCOUNT, "junk"),
            (True, False),
            (True, False),
            (True, False),
            (None, 3.9),
        ):
            fact = facts(
                cvss,
                vector,
                epss=epss,
                ssvc=ssvc,
                complete=complete,
                points=points,
                remote=core.remote_unauth(vector),
            )
            expected = _former_level(fact, kev, known, fallback, rule)
            assert core.level_of(fact, kev, known, fallback, thresholds=rule) == expected
            verdict = core.judge([CVE], {CVE: fact}, frozenset({CVE} if kev else ()), known, None, thresholds=rule)
            assert verdict.why == ""
            assert verdict.decider.reason == expected[1]


# --- the configuration -------------------------------------------------------------------------


def load(tmp_path, body=""):
    path = tmp_path / "config.yml"
    path.write_text(f"sources: []\nnotifiers: []\nstate_path: {tmp_path / 'state.json'}\n{body}")
    return load_config(path, {})


def test_a_configuration_that_states_nothing_gets_the_takeover_rule(tmp_path):
    assert load(tmp_path).thresholds == TAKEOVER
    assert load(tmp_path, "include_login_required: 'yes'\n").thresholds == LOGIN
    assert load(tmp_path, "level_rule: cvss\n").thresholds == DEFAULT_THRESHOLDS


def test_a_source_block_inherits_the_rule(tmp_path):
    path = tmp_path / "config.yml"
    path.write_text(
        "sources:\n  - {id: vendor, type: rss, url: 'https://feeds.example.com/a', thresholds: {critical_cvss: 7}}\n"
        "notifiers: []\ninclude_login_required: true\n"
    )
    assert load_config(path, {}).thresholds_for("vendor") == Thresholds(7.0, 0.1, 4.0, "takeover", True)


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("level_rule: strict\n", "level_rule must be one of takeover, cvss"),
        ("level_rule: [cvss]\n", "level_rule must be one of takeover, cvss"),
        ("level_rule:\n", "level_rule must be one of takeover, cvss"),
        ("thresholds: {level_rule: cvss}\n", "thresholds: unknown keys ['level_rule']"),
    ],
)
def test_an_invalid_rule_is_refused(tmp_path, body, message):
    with pytest.raises(ConfigError) as caught:
        load(tmp_path, body)
    assert str(caught.value) == message
    with pytest.raises(ConfigError, match="include_login_required"):
        load(tmp_path, "include_login_required: maybe\n")


def test_a_snapshot_records_the_rule():
    assert Thresholds(7.0, 0.2, 3.0, include_login_required=True).snapshot() == [7.0, 0.2, 3.0]
    assert LOGIN.snapshot() == [9.0, 0.1, 4.0, "takeover", True]
    for rule in (TAKEOVER, LOGIN, DEFAULT_THRESHOLDS):
        assert Thresholds.from_snapshot(json.loads(json.dumps(rule.snapshot()))) == rule
    for damaged in (
        [9.0, 0.1, 4.0, "takeover"],
        [9.0, 0.1, 4.0, "cvss", False],
        [9.0, 0.1, 4.0, "takeover", 1],
        [9.0, 0.1, 4.0, ["takeover"], True],
        ["9", 0.1, 4.0, "takeover", True],
        [9.0, 0.1, 4.0, "takeover", True, None],
    ):
        assert Thresholds.from_snapshot(damaged) == DEFAULT_THRESHOLDS


# --- new advisories ----------------------------------------------------------------------------


def network(*, cna=(), nvd=None, ghsa=None, epss=()):
    """CVE.org, NVD, EPSS and OSV for one CVE. ``cna`` and ``nvd`` are ``(score, vector)`` rows; NVD None is a 403."""

    def metric(row):
        return {"baseScore": row[0], "vectorString": row[1]}

    def http(method, url, headers, body):
        if url.startswith(core.CVE_ORG_URL):
            metrics = [{"cvssV3_1": metric(row)} for row in cna]
            document = {"cveMetadata": {"cveId": CVE}, "containers": {"cna": {"metrics": metrics}}}
        elif url.startswith(core.NVD_URL):
            if nvd is None:
                return 403, {}, b"{}"
            metrics = {"cvssMetricV31": [{"type": "Primary", "cvssData": metric(row)} for row in nvd]}
            document = {"vulnerabilities": [{"cve": {"id": CVE, "metrics": metrics}}]}
        elif url.startswith(core.EPSS_URL):
            document = {"data": list(epss)}
        else:
            if ghsa is None:
                return 404, {}, b""
            document = {"id": GHSA, **ghsa}
        return 200, {}, json.dumps(document).encode()

    return http


def classify(state, http, *, text=CVE, now=NOW, rule=TAKEOVER, kev=(), known=True):
    intel = core.Intel(http, state["cache"], lambda: float(now), lambda seconds: None)
    item = core.Item("g1", "Vendor note", "https://vendor.example.com/a", text, now, core.extract_ids(text))
    policy = Policy((), (), ())
    assert (
        core.classify_new(
            state, [item], intel, frozenset(kev), known, now, "", policy, thresholds=rule, source_id="vendor"
        )
        == []
    )


def again(state, http, *, now, rule=TAKEOVER, kev=(), known=True, unscored=False):
    intel = core.Intel(http, state["cache"], lambda: float(now), lambda seconds: None)
    core.reevaluate(state, intel, frozenset(kev), known, now, "", thresholds=rule, unscored=unscored)


def deliver(state, now):
    [entry] = state["pending"]
    state["pending"] = []
    core._delivered(state, entry, now, "delivered", ("chat",))
    return entry


@pytest.mark.parametrize(
    ("row", "reason"),
    [((7.5, DOS), "denial of service only"), ((5.3, MINOR), "low impact"), ((3.1, "junk"), "score below 4")],
)
def test_a_suppressed_advisory_says_why(row, reason):
    state = core.new_state()
    classify(state, network(cna=[row]))
    assert state["pending"] == [] and state["watch"][CVE]["level"] == "suppressed"
    assert state["watch"][CVE]["thresholds"] == TAKEOVER.snapshot()
    assert core.unsent_note(state, CVE)["reason"] == f"{reason}: CVSS {row[0]} · EPSS none · SSVC none"


def test_the_cvss_rule_keeps_its_reason():
    state = core.new_state()
    classify(state, network(cna=[(3.1, DOS)]), rule=DEFAULT_THRESHOLDS)
    assert core.unsent_note(state, CVE)["reason"] == "below CVSS 4: CVSS 3.1 · EPSS none · SSVC none"


@pytest.mark.parametrize("nvd", [None, []])
def test_a_refused_or_empty_nvd_answer_is_a_warning(nvd):
    """A rejected NVD key answers like the ``None`` case: no score is known, whatever OSV's vector says."""
    state = core.new_state()
    ghsa = {"aliases": [CVE], "severity": [{"score": DOS}], "database_specific": {"severity": "HIGH"}}
    classify(state, network(nvd=nvd, ghsa=ghsa), text=f"{CVE} {GHSA}")
    assert [entry["tag"] for entry in state["pending"]] == ["warning"]


def test_the_vector_of_an_aliasing_ghsa_counts_for_the_cve():
    aliased = {"aliases": [CVE], "severity": [{"score": RCE_V4}], "database_specific": {"severity": "CRITICAL"}}
    state = core.new_state()
    classify(state, network(cna=[(8.6, DOS)], ghsa=aliased), text=f"{CVE} {GHSA}")
    [entry] = state["pending"]
    assert entry["tag"] == "critical" and "remote takeover risk, no login needed" in entry["title"]
    assert len(state["cache"][CVE]["evidence"]["cvss"]) == 1, "the record keeps what its own providers said"


@pytest.mark.parametrize(
    ("label", "vector", "tag"),
    [
        ("HIGH", RCE, "critical"),
        ("HIGH", DOS, "suppressed"),
        ("CRITICAL", ACCOUNT, "warning"),
        ("MODERATE", RCE, "warning"),
        ("LOW", LOCAL, "warning"),
        # Without a readable vector the label decides, as before.
        ("CRITICAL", None, "critical"),
        ("CRITICAL", "junk", "critical"),
        ("HIGH", None, "warning"),
        ("HIGH", "junk", "warning"),
        ("LOW", None, "suppressed"),
        (None, DOS, "warning"),
        (None, RCE, "warning"),
    ],
)
def test_an_advisory_without_a_cve_is_judged_by_its_vector_and_label(label, vector, tag):
    state = core.new_state()
    ghsa = {"severity": [{"score": vector}] if vector else [], "database_specific": {"severity": label}}
    classify(state, network(ghsa=ghsa), text=GHSA)
    assert [entry["tag"] for entry in state["pending"]] == ([] if tag == "suppressed" else [tag])
    assert state["seen"].get(GHSA, {}).get("outcome") == ("suppressed" if tag == "suppressed" else None)


def test_a_total_impact_rated_by_cisa_prevents_suppression():
    for vector, score in ((DOS, 7.5), (MINOR, 3.1)):
        assert level(facts(score, vector))[0] == "suppressed"
        fact = facts(score, vector, points={"Technical Impact": "total", "Automatable": "no"})
        assert level(fact) == ("warning", None)
        assert "total impact" in core.level_detail(fact, True, thresholds=TAKEOVER)


def test_an_advisory_without_a_cve_beside_a_harmless_cve_still_decides():
    harmless = {CVE: facts(7.5, DOS)}

    def verdict(*advisories, **options):
        return core.judge(
            [CVE], harmless, frozenset(), True, None, independent_ghsas=advisories, thresholds=TAKEOVER, **options
        )

    def rows(vector):
        return {"cvss": [["GHSA/OSV", "", None, vector]]}

    assert verdict((8.9, rows(DOS))).tag == "suppressed"
    assert verdict((8.9, rows(MINOR))).why == "denial of service only, low impact"
    assert verdict((8.9, rows(DOS)), (6.9, rows(CLICK))).tag == "warning"
    assert verdict((8.9, rows(DOS)), (8.9, rows(RCE))).tag == "critical"
    assert verdict((8.9, rows(DOS)), osv_complete=False).tag == "warning"


# --- the watch list ----------------------------------------------------------------------------


@pytest.mark.parametrize("row", [(9.8, RCE), (8.2, RCE), (7.5, DOS), (3.0, LOCAL), (9.9, ACCOUNT)])
@pytest.mark.parametrize("rule", [TAKEOVER, LOGIN])
def test_an_upgrade_sends_nothing(row, rule):
    state, http = core.new_state(), network(cna=[row])
    classify(state, http, rule=DEFAULT_THRESHOLDS)
    if state["pending"]:
        deliver(state, NOW)
    told = state["watch"][CVE]["level"]
    for day in range(1, 5):
        again(state, http, now=NOW + day * DAY, rule=rule)
        assert state["pending"] == []
    assert state["watch"][CVE]["level"] == told
    assert state["watch"][CVE]["thresholds"] == rule.snapshot()
    assert state["watch"][CVE]["judged"] == level(facts(row[0], row[1]), rule=rule)[0]
    # Observed exploitation is no change of rule.
    again(state, http, now=NOW + 5 * DAY, rule=rule, kev={CVE})
    assert [entry["tag"] for entry in state["pending"]] == ([] if told == "critical" else ["critical"])


@pytest.mark.parametrize("unscored", [False, True])
def test_a_first_takeover_vector_escalates_once(unscored):
    """Also after an upgrade: the first look under the new rule finds no score, and the score comes later."""
    state, silent = core.new_state(), network(nvd=[])
    classify(state, silent, rule=DEFAULT_THRESHOLDS)
    assert deliver(state, NOW)["tag"] == "warning"
    now = NOW + (3 * 3600 if unscored else DAY)
    again(state, silent, now=now, unscored=unscored)
    assert state["pending"] == [] and state["watch"][CVE]["thresholds"] == TAKEOVER.snapshot()

    scored = network(cna=[(8.1, RCE)])
    now += 3 * 3600 if unscored else DAY
    again(state, scored, now=now, unscored=unscored)
    again(state, scored, now=now + DAY)
    entry = deliver(state, now + DAY)
    assert entry["tag"] == "critical" and entry["title"].startswith("NOW CRITICAL: ")
    assert "remote takeover risk, no login needed" in entry["title"]
    for day in range(2, 6):
        again(state, scored, now=now + day * DAY)
        again(state, scored, now=now + day * DAY + 3 * 3600, unscored=True)
    assert state["pending"] == []


@pytest.mark.parametrize("unscored", [False, True])
def test_a_first_score_found_by_the_first_look_after_an_upgrade_is_not_lost(unscored):
    state = core.new_state()
    classify(state, network(nvd=[]), rule=DEFAULT_THRESHOLDS)
    assert deliver(state, NOW)["tag"] == "warning"
    scored, now = network(cna=[(9.8, RCE)]), NOW + (3 * 3600 if unscored else DAY)
    again(state, scored, now=now, unscored=unscored)
    assert deliver(state, now)["tag"] == "critical"
    for day in range(1, 4):
        again(state, scored, now=now + day * DAY)
    assert state["pending"] == []


@pytest.mark.parametrize(
    ("before", "after", "tag"),
    [
        ({"cna": [(9.8, CLICK)]}, {"cna": [(9.8, CLICK)], "epss": [{"cve": CVE, "epss": "0.6"}]}, "critical"),
        ({"cna": [(7.0, CLICK)]}, {"cna": [(9.8, RCE)]}, "critical"),
        ({"cna": [(3.0, LOCAL)]}, {"cna": [(7.0, LOCAL)]}, "warning"),
    ],
)
def test_facts_that_change_in_the_look_that_changes_the_rule_are_news(before, after, tag):
    state = core.new_state()
    classify(state, network(**before), rule=DEFAULT_THRESHOLDS)
    if state["pending"]:
        deliver(state, NOW)
    again(state, network(**after), now=NOW + DAY)
    assert deliver(state, NOW + DAY)["tag"] == tag
    for day in range(2, 5):
        again(state, network(**after), now=NOW + day * DAY)
    assert state["pending"] == []


def test_a_change_that_only_the_former_rule_reports_is_recorded_and_not_sent():
    state = core.new_state()
    classify(state, network(cna=[(3.0, LOCAL)]), rule=DEFAULT_THRESHOLDS)
    for day in range(1, 4):
        again(state, network(cna=[(7.5, DOS)]), now=NOW + day * DAY)
    assert state["pending"] == [] and state["watch"][CVE]["judged"] == "suppressed"


def test_an_upgrade_does_not_send_what_was_known_of_an_unscored_cve():
    """CISA's points alone make it critical under the new rule. They were there before, and no score came."""

    class Known:
        def cves(self, cves, **ignored):
            return {cve: facts(None, points={"Automatable": "yes", "Technical Impact": "total"}) for cve in cves}

    state = core.new_state()
    classify(state, network(nvd=[]), rule=DEFAULT_THRESHOLDS)
    deliver(state, NOW)
    for day in range(1, 4):
        core.reevaluate(state, Known(), frozenset(), True, NOW + day * DAY, "", thresholds=TAKEOVER)
        assert state["pending"] == []


def test_an_escalation_of_the_upgrade_that_was_dropped_is_queued_again():
    state, scored = core.new_state(), network(cna=[(9.8, RCE)])
    classify(state, network(nvd=[]), rule=DEFAULT_THRESHOLDS)
    deliver(state, NOW)
    again(state, scored, now=NOW + DAY)
    [entry] = state["pending"]
    state["pending"] = []
    core._delivered(state, entry, NOW + DAY, outcome="dropped")
    again(state, scored, now=NOW + 2 * DAY)
    assert deliver(state, NOW + 2 * DAY)["tag"] == "critical"
    again(state, scored, now=NOW + 3 * DAY)
    assert state["pending"] == []


@pytest.mark.parametrize(
    ("rule", "row", "low"), [(TAKEOVER, (9.8, DOS), False), (DEFAULT_THRESHOLDS, (3.0, LOCAL), True)]
)
def test_a_late_kev_entry_calls_only_a_low_score_low(rule, row, low):
    state = core.new_state()
    classify(state, network(cna=[row]), rule=rule)
    assert state["pending"] == []
    core.sweep_kev(state, {CVE: (NOW + DAY) // DAY}, NOW + DAY, thresholds=rule)
    [entry] = state["pending"]
    assert "not sent" in entry["body"] and ("recorded as LOW" in entry["body"]) is low


def test_a_high_score_is_not_called_low_after_the_rule_was_changed_back():
    state = core.new_state()
    classify(state, network(cna=[(7.5, DOS)]))
    core.sweep_kev(state, {CVE: (NOW + DAY) // DAY}, NOW + DAY, thresholds=Thresholds())
    body = deliver(state, NOW + DAY)["body"]
    assert "recorded and not sent" in body and "LOW" not in body


def test_a_second_provider_with_a_takeover_vector_escalates_once():
    state, first = core.new_state(), network(cna=[(9.1, ACCOUNT)])
    classify(state, first)
    assert deliver(state, NOW)["tag"] == "warning"
    again(state, first, now=NOW + DAY)
    assert state["pending"] == []
    both = network(cna=[(9.1, ACCOUNT), (9.8, RCE)])
    again(state, both, now=NOW + 2 * DAY)
    assert deliver(state, NOW + 2 * DAY)["tag"] == "critical", "though its score was above the bar from the start"
    again(state, both, now=NOW + 3 * DAY)
    again(state, first, now=NOW + 4 * DAY)
    again(state, both, now=NOW + 5 * DAY)
    assert state["pending"] == []


def test_a_suppressed_cve_is_raised_by_a_new_vector_and_not_by_an_unread_catalogue():
    state, harmless = core.new_state(), network(cna=[(7.5, DOS)])
    classify(state, harmless)
    again(state, harmless, now=NOW + DAY, known=False)
    again(state, harmless, now=NOW + 2 * DAY)
    assert state["pending"] == [], "the catalogue's outage is no news about the CVE"
    again(state, network(cna=[(7.5, DOS), (7.8, LOCAL)]), now=NOW + 3 * DAY, known=False)
    assert deliver(state, NOW + 3 * DAY)["tag"] == "warning"
    again(state, network(cna=[(7.5, DOS), (7.8, LOCAL)]), now=NOW + 4 * DAY)
    assert state["pending"] == []


@pytest.mark.parametrize(
    ("after", "queued"),
    [
        (facts(3.9, LOCAL), True),
        (facts(3.9, MINOR, points={"Technical Impact": "total"}), True),
        (facts(None, LOCAL), True),
        (facts(3.9, MINOR), False),
        (facts(None), False),
    ],
)
def test_a_suppressed_cve_is_raised_by_a_high_impact_and_not_by_an_unknown_score(after, queued):
    class Known:
        def cves(self, cves, **ignored):
            return dict.fromkeys(cves, after)

    state = core.new_state()
    classify(state, network(cna=[(3.1, MINOR)]))
    assert state["pending"] == [] and state["watch"][CVE]["level"] == "suppressed"
    core.reevaluate(state, Known(), frozenset(), True, NOW + DAY, "", thresholds=TAKEOVER)
    assert [entry["tag"] for entry in state["pending"]] == (["warning"] if queued else [])


def test_a_rise_on_facts_without_vectors_escalates_too():
    """An earlier release cached them. The CVE was judged lower, so its known score does not hold it back."""

    class Cached:
        def cves(self, cves, **ignored):
            return {cve: core.CveFacts(9.8, None, None, None, True, remote_unauth=True) for cve in cves}

    state = core.new_state()
    classify(state, network(cna=[(9.1, ACCOUNT)]))
    deliver(state, NOW)
    core.reevaluate(state, Cached(), frozenset(), True, NOW + DAY, "", thresholds=TAKEOVER)
    assert deliver(state, NOW + DAY)["tag"] == "critical"


def test_a_setting_the_rule_does_not_read_is_no_change_of_rules():
    state = core.new_state()
    rule = Thresholds(include_login_required=True)
    classify(state, network(nvd=[]), rule=DEFAULT_THRESHOLDS)
    deliver(state, NOW)
    again(state, network(cna=[(9.8, RCE)]), now=NOW + DAY, rule=rule)
    assert deliver(state, NOW + DAY)["tag"] == "critical"


# --- the pages ---------------------------------------------------------------------------------


def client(tmp_path, body="", state=None):
    path = tmp_path / "config.yml"
    path.write_text(f"sources: []\nnotifiers: []\nstate_path: {tmp_path / 'state.json'}\n{body}")
    env = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}
    runtime = Runtime.build(path, env, clock=lambda: float(NOW))
    save_state(runtime.cfg.state_path, state or core.new_state())
    browser = TestClient(create_app(runtime, env, clock=lambda: float(NOW)))
    signed_in = browser.post("/login", data={"token": TOKEN}, follow_redirects=False)
    browser.cookies.set("advisory_radar_session", signed_in.cookies["advisory_radar_session"])
    return browser


def test_the_dashboard_notice_shows_after_an_upgrade_only(tmp_path):
    changed = "The rule that decides the level of an advisory changed."
    http = network(cna=[(7.5, DOS)])
    fresh = core.new_state()
    classify(fresh, http)
    assert changed not in client(tmp_path, state=fresh).get("/").text

    old = core.new_state()
    classify(old, http, rule=DEFAULT_THRESHOLDS)
    deliver(old, NOW)
    assert changed in client(tmp_path, state=old).get("/").text
    again(old, http, now=NOW + DAY)
    assert changed in client(tmp_path, state=old).get("/").text, "one pass must not take it away"
    for stated in ("level_rule: cvss\n", "level_rule: takeover\n"):
        assert changed not in client(tmp_path, stated, state=old).get("/").text
    core._prune(old, NOW + 15 * DAY)
    assert changed not in client(tmp_path, state=old).get("/").text


def test_the_configuration_page_describes_the_rule_in_force(tmp_path):
    page = client(tmp_path).get("/config").text
    assert "Level rule in force: <b>takeover</b>" in page and "a score of 8.0 or more" in page
    assert "no-interaction vector" not in page and "is on: the same attack with a login" not in page
    page = client(tmp_path, "include_login_required: true\n").get("/config").text
    assert "is on: the same attack with a login is critical from a score of 9.0" in page
    page = client(tmp_path, "level_rule: cvss\n").get("/config").text
    assert "Level rule in force: <b>cvss</b>" in page and "no-interaction vector" in page


def test_the_preview_judges_the_vector_under_the_rule_in_force(tmp_path):
    browser = client(tmp_path)

    def preview(**query):
        response = browser.get("/thresholds", params={"preview": "1", **query})
        assert response.status_code == 200
        return response.text

    page = preview(cvss="8.1", vector=RCE)
    assert ">Critical<" in page and "over the network with no login and no user action" in page
    assert "name='vector'" in page and "name='remote'" not in page and "assumes that no other provider" in page
    page = preview(cvss="7.5", vector=DOS)
    assert ">Suppressed<" in page and "(denial of service only), so it is recorded and watched" in page
    page = preview(cvss="9.8", remote="1")
    assert ">Warning<" in page and "no readable CVSS vector" in page and "does not read the <code>remote=1" in page
    assert ">Warning<" in preview(cvss="7.5", vector=DOS, kev="unknown")
    assert "No escalation" in preview(cvss="7.5", vector=DOS, kev="unknown", kind="escalation", ids=CVE)
    assert "is escalated as a warning" in preview(cvss="7.8", vector=LOCAL, kind="escalation", ids=CVE)
    assert "is escalated as a warning" in preview(cvss="3.9", vector=LOCAL, kind="escalation", ids=CVE)
    assert "<script>" not in preview(cvss="9.8", vector="'><script>")


def test_the_preview_under_the_cvss_rule_keeps_its_input(tmp_path):
    page = client(tmp_path, "level_rule: cvss\n").get("/thresholds?preview=1&cvss=9.8&remote=1").text
    assert ">Critical<" in page and "name='remote'" in page and "name='vector'" not in page


# --- what the message says about each kind of evidence -----------------------------------------


def labelled(label="HIGH", vector=""):
    """No provider scores the CVE. Its GHSA has a label and perhaps a vector."""
    severity = [{"type": "CVSS_V3", "score": vector}] if vector else []
    advisory = {"aliases": [CVE], "database_specific": {"severity": label}, "severity": severity}
    return network(nvd=[], ghsa=advisory)


def with_ssvc(http, **options):
    """``http`` with the SSVC decision points of CISA in the CVE.org record."""
    content = {"options": [{name: value} for name, value in options.items()]}
    adp = {"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"other": {"type": "ssvc", "content": content}}]}

    def answer(method, url, headers, body):
        status, fields, raw = http(method, url, headers, body)
        if url.startswith(core.CVE_ORG_URL):
            record = json.loads(raw)
            record["containers"]["adp"] = [adp]
            raw = json.dumps(record).encode()
        return status, fields, raw

    return answer


@pytest.mark.parametrize(
    ("vector", "why"),
    [("", "no readable CVSS vector"), (LOCAL, "local access only"), (RCE, "remote attack, no login needed")],
)
def test_the_score_of_a_ghsa_and_the_reason_do_not_contradict_each_other(vector, why):
    state = core.new_state()
    classify(state, labelled(vector=vector), text=f"{CVE} {GHSA}")
    message = deliver(state, NOW)
    assert message["title"].endswith(f" - {why}") and "CVSS 8.9 (approximate)" in message["body"]


@pytest.mark.parametrize("signal", ["kev", "ssvc"])
def test_a_critical_ghsa_without_a_cve_does_not_hide_a_known_attack(signal):
    advisory = {"aliases": [], "database_specific": {"severity": "CRITICAL"}}
    http = with_ssvc(network(cna=[(7.8, LOCAL)], ghsa=advisory), Exploitation="active" if signal == "ssvc" else "none")
    state = core.new_state()
    classify(state, http, text=f"{CVE} {GHSA}", kev=(CVE,) if signal == "kev" else ())
    message = deliver(state, NOW)
    assert message["title"].startswith("EXPLOITED: ")
    assert f"{CVE} (+1 more) - CVSS 7.8 - exploited" in message["body"]


def test_the_bar_is_about_the_score_of_the_remote_vector():
    state = core.new_state()
    classify(state, network(cna=[(9.8, LOCAL), (7.5, RCE)]))
    assert "remote attack scored below 8.0" in deliver(state, NOW)["title"]


@pytest.mark.parametrize("days", [1, 40])
def test_a_ghsa_about_a_cve_that_was_sent_shows_its_score(days):
    state, late = core.new_state(), NOW + days * DAY
    classify(state, network(cna=[(9.8, RCE)]))
    deliver(state, NOW)
    core._prune(state, late)
    classify(state, labelled("CRITICAL"), text=GHSA, now=late)
    message = deliver(state, late)
    assert "not scored" not in message["title"] and "CVSS 9.0 (approximate)" in message["body"]
