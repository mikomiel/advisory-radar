"""``warnings: panel``: a warning is recorded and not sent, a later rise to critical is sent once, and what nothing can
measure again is sent all the same.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest
from test_level_rule import (
    ACCOUNT,
    CVE,
    DAY,
    DOS,
    GHSA,
    LOCAL,
    NOW,
    RCE,
    TAKEOVER,
    client,
    load,
    network,
)
from test_level_rule import (
    deliver as deliver_one,
)

from advisory_radar import cli, core, pipeline
from advisory_radar.config import DEFAULT_THRESHOLDS, ConfigError, load_config
from advisory_radar.sources import RssSource
from advisory_radar.state import save_state
from advisory_radar.watchlist import Policy

GHSA_2 = "GHSA-dddd-eeee-ffff"
SENT_NOTHING = "Previously recorded in the panel and not sent"


def intel(state, http, now):
    return core.Intel(http, state["cache"], lambda: float(now), lambda seconds: None)


def classify(state, http, text=CVE, *, now=NOW, rule=TAKEOVER, kev=(), panel=True):
    item = core.Item(f"g:{text}", "Vendor note", "https://vendor.example.com/a", text, now, core.extract_ids(text))
    policy = Policy((), (), ())
    core.classify_new(
        state,
        [item],
        intel(state, http, now),
        frozenset(kev),
        True,
        now,
        "",
        policy,
        thresholds=rule,
        source_id="vendor",
        panel=panel,
    )


def again(state, http, now, *, rule=TAKEOVER, kev=(), panel=True):
    core.reevaluate(state, intel(state, http, now), frozenset(kev), True, now, "", thresholds=rule, panel=panel)


def outcome(state, identifier=CVE):
    return state["seen"].get(identifier, {}).get("outcome")


def in_panel(row=(7.8, LOCAL)):
    state = core.new_state()
    classify(state, network(cna=[row] if row else [], nvd=[]))
    assert state["pending"] == [] and outcome(state) == "panel"
    return state


# --- the setting -------------------------------------------------------------------------------


def test_the_panel_is_the_default_and_an_unknown_value_is_refused(tmp_path):
    assert load(tmp_path).warnings == "panel"
    assert load(tmp_path, "warnings: immediately\n").warnings == "immediately"
    for value in ("weekly", "[panel]", "", "PANEL"):
        with pytest.raises(ConfigError, match="warnings must be one of panel, immediately"):
            load(tmp_path, f"warnings: {value}\n")
    chosen = load_config(tmp_path / "config.yml", {}, settings={"warnings": "immediately"})
    assert chosen.warnings == "immediately", "the panel's choice wins over the file"


# --- the record --------------------------------------------------------------------------------


def test_a_warning_is_recorded_with_its_reason_and_the_reader_was_told_nothing():
    state = in_panel()
    assert core.unsent_note(state, CVE) == {
        "at": NOW,
        "ids": [CVE],
        "title": "Vendor note",
        "link": "https://vendor.example.com/a",
        "reason": "local access only: CVSS 7.8 · EPSS none · SSVC none",
        "vectors": [LOCAL],
    }
    assert (state["watch"][CVE]["level"], state["watch"][CVE]["judged"]) == ("suppressed", "warning")
    again(state, network(cna=[(7.8, LOCAL)]), NOW + DAY)
    assert state["pending"] == [], "the level it already has is no news"


def test_the_reason_names_the_cves_that_are_warnings_and_falls_back_to_the_note():
    state = core.new_state()
    other = "CVE-2099-0002"  # Its lookup fails, so it is the warning beside a CVE that can only stop a service.
    classify(state, network(cna=[(7.5, DOS)]), f"{CVE} {other}")
    assert core.unsent_note(state, other)["reason"].startswith("not fully measured: ")
    assert (state["watch"][CVE]["judged"], state["watch"][other]["judged"]) == ("suppressed", "warning")
    state = core.new_state()
    classify(state, network(cna=[(7.8, LOCAL)]), rule=DEFAULT_THRESHOLDS)
    assert core.unsent_note(state, CVE)["reason"].startswith("a warning under the cvss rule: CVSS 7.8")
    state = core.new_state()
    classify(state, network(nvd=None), rule=DEFAULT_THRESHOLDS)
    assert core.unsent_note(state, CVE)["reason"].startswith("Incomplete severity data; treated as unknown.: ")


@pytest.mark.parametrize("row", [(7.8, LOCAL), None], ids=["scored", "unscored"])
@pytest.mark.parametrize("change", ["vector", "kev", "ssvc", "epss"])
def test_a_rise_to_critical_is_sent_once_and_says_that_nothing_was_sent_before(row, change):
    state = in_panel(row)
    http, kev = network(cna=[(9.8, RCE)]), ()
    if change == "kev":
        http, kev = network(cna=[(7.8, LOCAL)]), (CVE,)
    elif change == "epss":
        http = network(cna=[(9.1, LOCAL)], epss=[{"cve": CVE, "epss": "0.5", "percentile": "0.9"}])
    elif change == "ssvc":
        inner = network(cna=[(7.8, LOCAL)])

        def http(method, url, headers, body):
            status, meta, raw = inner(method, url, headers, body)
            if url.startswith(core.CVE_ORG_URL):
                document = json.loads(raw)
                active = {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}]}}
                document["containers"]["adp"] = [
                    {"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"other": active}]}
                ]
                raw = json.dumps(document).encode()
            return status, meta, raw

    again(state, http, NOW + DAY, kev=kev)
    again(state, http, NOW + 2 * DAY, kev=kev)
    entry = deliver_one(state, NOW + 2 * DAY)
    assert (entry["tag"], entry["cves"]) == ("critical", [CVE])
    assert f"{SENT_NOTHING} (2099-05-14)" in entry["body"]
    again(state, http, NOW + 3 * DAY, kev=kev)
    core.sweep_kev(state, {CVE: (NOW + DAY) // DAY} if kev else {}, NOW + 3 * DAY, thresholds=TAKEOVER)
    assert state["pending"] == []


def test_a_vector_that_arrives_later_is_news_under_the_cvss_rule_too():
    """There the remote test holds back a CVE whose score a message told. Here no message told it."""
    state = core.new_state()
    classify(state, network(cna=[(9.8, LOCAL)]), rule=DEFAULT_THRESHOLDS)
    again(state, network(cna=[(9.8, RCE)]), NOW + DAY, rule=DEFAULT_THRESHOLDS)
    assert deliver_one(state, NOW + DAY)["tag"] == "critical"


def test_a_late_kev_addition_reports_what_was_sent_before_it():
    never, once = in_panel(), in_panel()
    again(once, network(cna=[(9.8, RCE)]), NOW + DAY)
    deliver_one(once, NOW + DAY)
    late = NOW + 60 * DAY
    for state, before in (
        (never, f"{SENT_NOTHING} (2099-05-14)"),
        (once, "Previously sent as critical (2099-05-15)"),
    ):
        core._prune(state, late)
        assert not state["watch"]
        core.sweep_kev(state, {CVE: late // DAY}, late, thresholds=TAKEOVER)
        assert before in deliver_one(state, late)["body"]
        core.sweep_kev(state, {CVE: late // DAY}, late + DAY, thresholds=TAKEOVER)
        assert state["pending"] == []


@pytest.mark.parametrize(
    ("language", "line"),
    [("en", "Previously sent as critical (2099-05-15)"), ("pl", "Wcześniej wysłane jako krytyczne (2099-05-15)")],
)
@pytest.mark.parametrize("first", [(7.8, LOCAL), (7.5, DOS)], ids=["warning", "suppressed"])
def test_a_late_kev_addition_reports_the_critical_message_that_followed_the_first_sight(language, line, first):
    state = core.new_state()
    classify(state, network(cna=[first]), panel=False)
    if state["pending"]:
        assert deliver_one(state, NOW)["tag"] == "warning"
    again(state, network(cna=[(9.8, RCE)]), NOW + DAY, panel=False)
    assert deliver_one(state, NOW + DAY)["tag"] == "critical"
    late = NOW + 3 * DAY
    core.sweep_kev(state, {CVE: late // DAY}, late, thresholds=TAKEOVER, language=language)
    assert line in deliver_one(state, late)["body"]


def test_a_late_kev_addition_keeps_the_title_and_the_link_of_the_panel():
    state = in_panel()
    late = NOW + 40 * DAY
    core._prune(state, late)
    assert not state["watch"]
    core.sweep_kev(state, {CVE: late // DAY}, late, thresholds=TAKEOVER)
    message = deliver_one(state, late)
    assert "Vendor note" in message["title"] and "https://vendor.example.com/a" in message["body"]


def test_a_message_about_another_cve_of_the_advisory_told_nothing_about_this_one(tmp_path):
    state, other = in_panel(), "CVE-2099-0999"

    def http(method, url, headers, body):
        if other not in url:
            return network(cna=[(7.8, LOCAL)], nvd=[])(method, url, headers, body)
        status, replied, answer = network(cna=[(9.8, RCE)], nvd=[])(method, url, headers, body)
        return status, replied, answer.replace(CVE.encode(), other.encode())

    classify(state, http, f"{CVE} {other}", now=NOW + DAY)
    sent = deliver_one(state, NOW + DAY)
    assert sent["cves"] == [other] and CVE not in sent["title"] + sent["body"]
    # The delivery names both identifiers, and the page of this CVE still says what will send a message about it.
    assert [event["ids"] for event in state["deliveries"].values()] == [[CVE, other]]
    page = client(tmp_path, state=state).get("/advisories/" + core_token(CVE)).text
    assert "What happened later is listed below." in page and "one message is sent" in page
    late = NOW + 40 * DAY
    core._prune(state, late)
    core.sweep_kev(state, {CVE: late // DAY}, late, thresholds=TAKEOVER)
    assert SENT_NOTHING in deliver_one(state, late)["body"]


def test_a_rise_from_suppressed_to_warning_is_a_record_and_the_next_rise_is_sent():
    state = core.new_state()
    classify(state, network(cna=[(7.5, DOS)]))
    assert outcome(state) == "suppressed"
    worse = network(cna=[(7.5, DOS), (7.8, LOCAL)])
    again(state, worse, NOW + DAY)
    again(state, worse, NOW + 2 * DAY)
    assert state["pending"] == [] and state["seen"][CVE] == {"at": NOW + DAY, "outcome": "panel", "first_at": NOW}
    assert [note["reason"].split(":")[0] for note in state["unsent"]] == ["denial of service only", "local access only"]
    assert core.unsent_note(state, CVE)["at"] == NOW + DAY, "the page shows the newer reason"
    # The day of the first sight still decides which KEV additions are owed.
    assert core.seen_claim_time(state["seen"][CVE], {}) == NOW
    again(state, network(cna=[(9.8, RCE)]), NOW + 3 * DAY)
    assert f"{SENT_NOTHING} (2099-05-15)" in deliver_one(state, NOW + 3 * DAY)["body"]


def test_a_cve_that_a_message_delivered_as_suppressed_keeps_that_record_when_it_rises():
    state = core.new_state()
    classify(state, network(cna=[(7.5, DOS)]))
    state["seen"][CVE] = {"at": NOW, "outcome": "delivered"}
    again(state, network(cna=[(7.8, LOCAL)]), NOW + DAY)
    assert state["pending"] == [] and outcome(state) == "delivered"
    assert core.unsent_note(state, CVE)["reason"].startswith("local access only")


# --- what is still sent ------------------------------------------------------------------------


@pytest.mark.parametrize(("row", "sent"), [((9.8, RCE), []), ((7.8, LOCAL), ["warning"])], ids=["critical", "panel"])
def test_a_late_advisory_about_a_cve_that_was_sent_as_critical_stays_in_the_panel(row, sent):
    """Its text would say "not scored yet" about a CVE that the reader was told everything about."""
    state = core.new_state()
    classify(state, network(cna=[row]))
    if state["pending"]:
        assert deliver_one(state, NOW)["tag"] == "critical"
    late = NOW + 20 * DAY
    core._prune(state, late)
    assert not state["watch"]
    classify(state, network(cna=[row]), f"{CVE} {GHSA}", now=late)
    assert [entry["tag"] for entry in state["pending"]] == sent
    assert outcome(state, GHSA) == (None if sent else "panel")


def test_an_advisory_that_nothing_can_measure_again_is_sent():
    def sent(text, http, state=None):
        state = state or core.new_state()
        classify(state, http, text)
        return [entry["tag"] for entry in state["pending"]]

    assert sent("A note without any identifier", network()) == ["warning"]
    assert sent(GHSA, network()) == ["warning"], "OSV does not know it"
    assert sent(GHSA, network(ghsa={})) == ["warning"], "OSV knows it and gives no severity"
    assert sent(f"{CVE} {GHSA} {GHSA_2}", network(cna=[(7.8, LOCAL)])) == ["warning"], "a GHSA beside the CVE's own"
    # A measured one, or one whose CVE is watched, stays in the panel.
    assert sent(GHSA, network(ghsa={"database_specific": {"severity": "HIGH"}})) == []
    assert sent(CVE, network(nvd=None)) == []
    assert sent(f"{CVE} {GHSA}", network(cna=[(7.8, LOCAL)])) == []
    # The CVE belongs to an earlier record: its watch entry answers for the new identifier, and only while it lasts.
    known = in_panel()
    assert sent(f"{CVE} {GHSA}", network(), known) == [] and outcome(known, GHSA) == "panel"
    known["watch"] = {}
    assert sent(f"{CVE} PSA-2099-00001-1", network(), known) == ["warning"]
    # Its watch is about to end, so the next daily evaluation does not come.
    for left, tags in ((2 * DAY, []), (DAY // 2, ["warning"])):
        ending = in_panel()
        ending["watch"][CVE]["since"] = NOW - core.REEVAL_WINDOW + left
        assert sent(f"{CVE} {GHSA}", network(), ending) == tags


@pytest.mark.parametrize("named", [(), (GHSA,)], ids=["no id", "a scored GHSA"])
def test_a_page_that_stays_unreadable_is_sent(named):
    """Its CVE list is unknown, so a score of something else that the item names does not measure it."""
    state = core.new_state()
    http = network(ghsa={"database_specific": {"severity": "HIGH"}})
    item = core.Item(
        "d1", "DSA-9999-1 widget - security update", "https://www.example.com/d", "", NOW, ("DSA-9999-1", *named)
    )

    def run(now):
        core.classify_new(
            state,
            [item],
            intel(state, lambda *r: (503, {}, b"") if r[1].startswith(core.DEBIAN_TRACKER_URL) else http(*r), now),
            frozenset(),
            True,
            now,
            "",
            Policy((), (), ()),
            thresholds=TAKEOVER,
            panel=True,
            trusted=("d1",),
        )

    run(NOW)
    assert state["pending"] == []
    run(NOW + core.ENRICH_RETRY_SECONDS)
    assert [entry["tag"] for entry in state["pending"]] == ["warning"]


def test_a_cve_that_nobody_ever_scores_stays_in_the_panel_and_a_kev_addition_is_sent_once(tmp_path):
    """It leaves its watch without a message, whether every lookup answered or none did."""
    for status in (200, 500):
        folder = tmp_path / str(status)
        folder.mkdir()
        rows, channel = {CVE: None} if status == 200 else {}, Channel()
        for day in (0, 1, 13, 31):
            _, state = passes(folder, [CVE], rows, channel, now=NOW + day * DAY)
        assert channel.sent == state["pending"] == [] and state["watch"] == {} and outcome(state) == "panel"
        assert core.unsent_note(state, CVE)["title"] == CVE and core.unsent_note(state, CVE)["reason"]
        late = NOW + 40 * DAY
        for now in (late, late + DAY):
            core.sweep_kev(state, {CVE: late // DAY}, now, thresholds=TAKEOVER)
        message = deliver_one(state, late + DAY)
        assert message["tag"] == "critical" and SENT_NOTHING in message["body"]


@pytest.mark.parametrize("fate", ["waiting", "dropped"])
def test_a_kev_message_says_what_one_channel_already_accepted(fate):
    state = in_panel()
    again(state, network(cna=[(9.8, RCE)]), NOW + DAY)
    [entry] = state["pending"]
    entry["sent_to"] = ["chat"]
    if fate == "dropped":
        state["pending"].clear()
        core._delivered(state, entry, NOW + DAY, "dropped", entry["sent_to"])
    late = NOW + 2 * DAY
    core.sweep_kev(state, {CVE: late // DAY}, late, thresholds=TAKEOVER)
    assert "Previously sent as critical (2099-05-15)" in state["pending"][-1]["body"]


@pytest.mark.parametrize("kev", [(), (CVE,)])
def test_a_message_that_comes_back_after_a_drop_says_what_one_channel_accepted(kev):
    state = in_panel()
    again(state, network(cna=[(9.8, RCE)]), NOW + DAY)
    core._delivered(state, state["pending"].pop(), NOW + DAY, "dropped", ["chat"])
    again(state, network(cna=[(9.8, RCE)]), NOW + 3 * DAY, kev=kev)
    [entry] = state["pending"]
    assert "Previously sent as critical (2099-05-15)" in entry["body"] and SENT_NOTHING not in entry["body"]


def unscored():
    """Providers that answer in full about any CVE and have no score for it."""

    def http(method, url, headers, body):
        if url.startswith(core.CVE_ORG_URL):
            document = {"cveMetadata": {"cveId": url.rsplit("/", 1)[1]}, "containers": {"cna": {"metrics": []}}}
            return 200, {}, json.dumps(document).encode()
        if url.startswith(core.EPSS_URL):
            return 200, {}, b'{"data": []}'
        cve = url.split("=")[1]
        return 200, {}, json.dumps({"vulnerabilities": [{"cve": {"id": cve, "metrics": {}}}]}).encode()

    return http


@pytest.mark.parametrize("label", ["HIGH", "MODERATE"])
def test_a_label_without_a_vector_is_not_called_a_low_score(label):
    state = core.new_state()
    classify(state, network(ghsa={"database_specific": {"severity": label}}), GHSA)
    assert outcome(state, GHSA) == "panel"
    reason = state["unsent"][0]["reason"]
    assert reason.startswith("no readable CVSS vector: ") and "score below" not in reason


def test_a_late_kev_addition_says_what_was_measured_long_after_the_watch():
    state = in_panel()
    late = NOW + 60 * DAY
    core._prune(state, late)
    assert not state["watch"]
    core.sweep_kev(state, {CVE: late // DAY}, late, thresholds=TAKEOVER)
    assert state["pending"][0]["scores"] == {CVE: 7.8}
    message = deliver_one(state, late)
    assert "CVSS 7.8" in message["body"] and "not known yet" not in message["title"]
    silent = in_panel()
    core._prune(silent, NOW + core.UNSENT_KEEP)
    assert CVE not in silent["cache"], "the evidence leaves with the note"


def test_the_evidence_kept_for_the_panel_is_bounded_and_the_newest_stays(monkeypatch):
    monkeypatch.setattr(core, "MAX_HELD_EVIDENCE", 2)
    state = core.new_state()
    cves = [f"CVE-2099-{number:04}" for number in range(1, 5)]
    for offset, cve in enumerate(cves):
        classify(state, unscored(), cve, now=NOW + offset)
    core._prune(state, NOW + 60 * DAY)
    assert not state["watch"] and set(state["cache"]) == set(cves[2:])


@pytest.mark.parametrize("panel", [True, False])
def test_the_bound_counts_cves_and_the_record_of_a_ghsa_stays_with_its_cve(monkeypatch, panel):
    monkeypatch.setattr(core, "MAX_HELD_EVIDENCE", 2)
    state, late = core.new_state(), NOW + 60 * DAY
    pairs = [(f"CVE-2099-{number:04}", f"GHSA-aaaa-bbbb-{number:04}") for number in range(1, 4)]
    for offset, (cve, ghsa) in enumerate(pairs):
        source = labelled(vector=RCE)

        def http(method, url, headers, body, *, source=source, cve=cve, ghsa=ghsa):
            status, fields, raw = source(method, url.replace(cve, CVE), headers, body)
            return status, fields, raw.replace(CVE.encode(), cve.encode()).replace(GHSA.encode(), ghsa.encode())

        classify(state, http, f"{cve} {ghsa}", now=NOW + offset, panel=panel)
        if not panel:
            deliver_one(state, NOW + offset)
    core._prune(state, late)
    assert not state["watch"] and set(state["cache"]) == {*pairs[1], *pairs[2]}
    core.sweep_kev(state, {pairs[1][0]: late // DAY}, late, thresholds=TAKEOVER)
    message = deliver_one(state, late)
    assert "CVSS 8.9 (approximate)" in message["body"] and "remote takeover risk" in message["title"]


def test_the_records_of_the_ghsas_that_name_one_cve_are_bounded_and_the_newest_stay(monkeypatch):
    monkeypatch.setattr(core, "MAX_HELD_GHSAS", 2)
    state, late = in_panel(), NOW + 60 * DAY
    for number in range(5):
        state["cache"][f"GHSA-aaaa-bbbb-{number:04}"] = {"at": NOW + number, "cves": [CVE], "cvss": 7.0}
    core._prune(state, NOW + 2 * DAY)
    assert len(state["cache"]) == 6, "all of them while the CVE is watched"
    core._prune(state, late)
    assert set(state["cache"]) == {CVE, "GHSA-aaaa-bbbb-0003", "GHSA-aaaa-bbbb-0004"}


@pytest.mark.parametrize("change", ["lower", "withdrawn"])
@pytest.mark.parametrize("swept", [True, False])
def test_the_latest_record_of_a_ghsa_gives_the_score(change, swept):
    state, later = core.new_state(), NOW + 2 * DAY
    classify(state, labelled("HIGH"), f"{CVE} {GHSA}")
    advisory = {"aliases": [CVE], "database_specific": {"severity": "LOW" if change == "lower" else "HIGH"}}
    if change == "withdrawn":
        advisory["withdrawn"] = "2099-05-15T00:00:00Z"
    http = network(nvd=[], ghsa=advisory)
    classify(state, http, f"{GHSA} CVE-2099-0002", now=later)
    state["pending"].clear()
    if swept:
        state["watch"].clear()
        core.sweep_kev(state, {CVE: later // DAY}, later, thresholds=TAKEOVER)
    else:
        again(state, http, later + DAY, kev=(CVE,))
    message = deliver_one(state, later + DAY)
    assert "8.9" not in message["body"]
    assert ("CVSS 3.9 (approximate)" in message["body"]) is (change == "lower")


def test_a_ghsa_speaks_for_a_cve_whose_own_lookup_never_ended():
    state, late = core.new_state(), NOW + 60 * DAY
    answers = labelled(vector=RCE)

    def http(method, url, headers, body):
        return (503, {}, b"") if url.startswith(core.CVE_ORG_URL) else answers(method, url, headers, body)

    classify(state, http, f"{CVE} {GHSA}")
    core._prune(state, late)
    assert not state["watch"] and CVE not in state["cache"]
    core.sweep_kev(state, {CVE: late // DAY}, late, thresholds=TAKEOVER)
    message = deliver_one(state, late)
    assert "CVSS 8.9 (approximate)" in message["body"] and "remote takeover risk" in message["title"]


def test_the_cves_that_are_watched_take_no_room_from_the_evidence_of_the_others(monkeypatch):
    monkeypatch.setattr(core, "MAX_HELD_EVIDENCE", 2)
    state, late = core.new_state(), NOW + 20 * DAY
    classify(state, unscored(), "CVE-2099-0001")
    for number in range(2, 6):
        classify(state, unscored(), f"CVE-2099-{number:04}", now=late - 2 * DAY)
    core._prune(state, late)
    assert "CVE-2099-0001" not in state["watch"] and len(state["watch"]) == 4
    assert "CVE-2099-0001" in state["cache"]


def test_the_first_score_replaces_the_reason_on_the_page_and_outlasts_the_watch():
    state = in_panel(None)
    assert core.unsent_note(state, CVE)["reason"].startswith("not scored yet")
    scored = network(cna=[(7.8, LOCAL)])
    again(state, scored, NOW + DAY)
    again(state, scored, NOW + 2 * DAY)
    end = NOW + core.REEVAL_WINDOW + 1
    core._prune(state, end)
    assert state["pending"] == [] and state["watch"] == {} and len(state["unsent"]) == 1
    note = core.unsent_note(state, CVE)
    assert note["reason"].startswith("local access only: CVSS 7.8") and note["vectors"] == [LOCAL]


def test_a_cve_of_a_larger_advisory_gets_a_reason_of_its_own_once():
    state, other = core.new_state(), "CVE-2099-0002"
    classify(state, network(nvd=[]), f"{CVE} {other}")
    for day in range(1, 4):
        again(state, network(cna=[(7.8, LOCAL)]), NOW + day * DAY)
    assert [note["ids"] for note in state["unsent"]] == [[CVE, other], [CVE]]
    assert core.unsent_note(state, CVE)["reason"].startswith("local access only")
    assert not core.unsent_note(state, other)["reason"].startswith("local"), "its own lookup still fails"


def test_a_measurement_that_ends_later_replaces_the_reason_of_a_failed_one():
    state, measured = core.new_state(), network(cna=[(7.8, LOCAL)], nvd=[])

    def fails(method, url, headers, body):
        return (500, {}, b"") if url.startswith(core.EPSS_URL) else measured(method, url, headers, body)

    classify(state, fails, f"{CVE} CVE-2099-0002")
    assert core.unsent_note(state, CVE)["reason"].startswith("not fully measured")
    again(state, measured, NOW + DAY)
    assert core.unsent_note(state, CVE)["reason"].startswith("local access only")


def test_a_cve_that_only_its_ghsa_scored_keeps_that_score_in_its_reason():
    state = core.new_state()
    advisory = {"aliases": [CVE], "database_specific": {"severity": "HIGH"}}
    classify(state, network(nvd=[], ghsa=advisory), f"{CVE} {GHSA}")
    assert state["pending"] == [] and "CVSS 8.9" in core.unsent_note(state, CVE)["reason"]
    again(state, network(nvd=[], ghsa=advisory), NOW + DAY)
    assert "CVSS 8.9" in core.unsent_note(state, CVE)["reason"], "a missing score does not replace the known one"


def labelled(label="HIGH", vector=""):
    """No provider scores the CVE. Its GHSA has a label and perhaps a vector."""
    severity = [{"type": "CVSS_V3", "score": f"CVSS:3.1/{vector}"}] if vector else []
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
    text = f"{CVE} {GHSA}"
    state = core.new_state()
    classify(state, labelled(vector=vector), text)
    assert core.unsent_note(state, CVE)["reason"].startswith(f"{why}: CVSS 8.9")
    state = core.new_state()
    classify(state, labelled(vector=vector), text, panel=False)
    message = deliver_one(state, NOW)
    assert message["title"].endswith(f" - {why}") and "CVSS 8.9 (approximate)" in message["body"]


@pytest.mark.parametrize("days", [1, 60])
def test_a_kev_addition_keeps_the_measurement_of_the_ghsa(days):
    state, late = core.new_state(), NOW + days * DAY
    classify(state, labelled(vector=RCE), f"{CVE} {GHSA}")
    if days == 1:
        again(state, labelled(vector=RCE), late, kev=(CVE,))
    else:
        core._prune(state, late)
        assert not state["watch"]
        core.sweep_kev(state, {CVE: late // DAY}, late, thresholds=TAKEOVER)
    message = deliver_one(state, late)
    assert "CVSS 8.9 (approximate)" in message["body"]
    assert "remote takeover risk, no login needed" in message["title"]


def test_a_message_that_only_a_ghsa_rated_keeps_its_score_for_a_late_kev_addition():
    state, late = core.new_state(), NOW + 60 * DAY
    classify(state, labelled(vector=RCE), f"{CVE} {GHSA}", panel=False)
    deliver_one(state, NOW)
    core._prune(state, late)
    assert not state["watch"]
    core.sweep_kev(state, {CVE: late // DAY}, late, thresholds=TAKEOVER)
    message = deliver_one(state, late)
    assert "CVSS 8.9 (approximate)" in message["body"] and "remote takeover risk" in message["title"]


@pytest.mark.parametrize("signal", ["kev", "ssvc"])
def test_a_critical_ghsa_without_a_cve_does_not_hide_a_known_attack(signal):
    advisory = {"aliases": [], "database_specific": {"severity": "CRITICAL"}}
    http = with_ssvc(network(cna=[(7.8, LOCAL)], ghsa=advisory), Exploitation="active" if signal == "ssvc" else "none")
    state = core.new_state()
    classify(state, http, f"{CVE} {GHSA}", kev=(CVE,) if signal == "kev" else ())
    message = deliver_one(state, NOW)
    assert message["title"].startswith("EXPLOITED: ")
    assert f"{CVE} (+1 more) - CVSS 7.8 - exploited" in message["body"]


@pytest.mark.parametrize("panel", [True, False])
def test_the_bar_is_about_the_score_of_the_remote_vector(panel):
    state = core.new_state()
    classify(state, network(cna=[(9.8, LOCAL), (7.5, RCE)]), panel=panel)
    said = core.unsent_note(state, CVE)["reason"] if panel else deliver_one(state, NOW)["title"]
    assert "remote attack scored below 8.0" in said


@pytest.mark.parametrize("broken", ["cve.org", "nvd"])
@pytest.mark.parametrize("label", [None, "HIGH"])
def test_a_failed_lookup_does_not_take_the_score_from_a_kev_message(broken, label):
    advisory = {"aliases": [CVE], "database_specific": {"severity": label}} if label else None
    row = [(7.8, LOCAL)]
    text = f"{CVE} {GHSA}" if label else CVE
    state = core.new_state()
    classify(state, network(cna=row if broken == "cve.org" else (), nvd=row, ghsa=advisory), text)
    fails = network(ghsa=advisory)  # Nobody at CVE.org scores it, and NVD refuses.

    def http(method, url, headers, body):
        if broken == "cve.org" and url.startswith(core.CVE_ORG_URL):
            return 503, {}, b""
        return fails(method, url, headers, body)

    again(state, http, NOW + DAY, kev=(CVE,))
    message = deliver_one(state, NOW + DAY)
    assert message["title"].endswith(" - local access only")
    assert "CVSS 7.8 - " in message["body"]


@pytest.mark.parametrize("days", [1, 40])
def test_a_ghsa_about_a_cve_that_was_sent_shows_its_score(days):
    state, late = core.new_state(), NOW + days * DAY
    classify(state, network(cna=[(9.8, RCE)]))
    deliver_one(state, NOW)
    core._prune(state, late)
    classify(state, labelled("CRITICAL"), GHSA, now=late, panel=False)
    message = deliver_one(state, late)
    assert "not scored" not in message["title"] and "CVSS 9.0 (approximate)" in message["body"]


def test_the_reason_and_the_score_of_a_note_are_about_the_same_cve():
    other = "CVE-2099-0002"
    harmless, local = network(cna=[(9.8, DOS)]), network(cna=[(5.0, LOCAL)])

    def http(method, url, headers, body):
        if other not in url or url.startswith(core.EPSS_URL):
            return harmless(method, url, headers, body)
        status, fields, answer = local(method, url.replace(other, CVE), headers, body)
        return status, fields, answer.replace(CVE.encode(), other.encode())

    state = core.new_state()
    classify(state, http, f"{CVE} {other}")
    assert core.unsent_note(state, other)["reason"].startswith(f"local access only: {other}: CVSS 5.0")


def test_a_cve_below_the_warning_level_is_not_recorded_as_a_warning_of_its_advisory():
    state, other, late = core.new_state(), "CVE-2099-0002", NOW + 60 * DAY  # The lookup of the other one fails.
    advisory = {"aliases": [CVE], "database_specific": {"severity": "LOW"}}
    classify(state, network(cna=[(7.5, DOS)], ghsa=advisory), f"{CVE} {other} {GHSA}")
    assert (outcome(state), outcome(state, GHSA), outcome(state, other)) == ("suppressed", "suppressed", "panel")
    reason = core.unsent_note(state, CVE)["reason"]
    assert reason.startswith("denial of service only: CVSS 7.5") and other not in reason
    assert core.unsent_note(state, other)["reason"].startswith("not fully measured")
    core.sweep_kev(state, {CVE: late // DAY}, late, thresholds=TAKEOVER)
    body = deliver_one(state, late)["body"]
    assert "Previously recorded" in body and SENT_NOTHING not in body


def test_a_withdrawn_ghsa_stays_a_warning_beside_its_suppressed_cve():
    state, other = core.new_state(), "CVE-2099-0002"  # The lookup of the other one fails.
    withdrawn = {"aliases": [CVE], "withdrawn": "2099-05-15T00:00:00Z", "database_specific": {"severity": "LOW"}}
    classify(state, network(cna=[(7.5, DOS)], ghsa=withdrawn), f"{CVE} {other} {GHSA}")
    assert (outcome(state), outcome(state, GHSA), outcome(state, other)) == ("suppressed", "panel", "panel")
    assert core.unsent_note(state, GHSA)["reason"].startswith("not fully measured")


def test_suppressed_cves_keep_their_outcome_beside_a_ghsa_that_gave_no_answer():
    state, text = core.new_state(), f"{CVE} {GHSA}"
    classify(state, network(cna=[(7.5, DOS)]), text)  # OSV does not know the GHSA.
    assert (outcome(state), outcome(state, GHSA)) == ("suppressed", "panel")
    assert core.unsent_note(state, CVE)["reason"].startswith("denial of service only: CVSS 7.5")
    assert core.unsent_note(state, GHSA)["reason"].startswith("Incomplete severity data")
    again(state, network(cna=[(7.8, LOCAL)]), NOW + DAY)
    assert state["pending"] == [] and outcome(state) == "panel", "a later rise is recorded"
    sent = core.new_state()
    classify(sent, network(cna=[(7.5, DOS)]), text, panel=False)
    assert (sent["pending"][0]["tag"], sent["pending"][0]["levels"]) == ("warning", {CVE: "warning"})


def test_a_rise_in_the_panel_keeps_the_score_of_the_ghsa():
    state = core.new_state()
    classify(state, labelled("LOW"), f"{CVE} {GHSA}")
    assert outcome(state) == "suppressed"
    again(state, with_ssvc(labelled("LOW"), **{"Technical Impact": "total"}), NOW + DAY)
    assert outcome(state) == "panel"
    reason = core.unsent_note(state, CVE)["reason"]
    assert reason.startswith("total impact by CISA") and "CVSS 3.9" in reason


def test_a_rise_inside_a_larger_advisory_writes_one_note():
    state, other = core.new_state(), "CVE-2099-0002"  # The lookup of the other one fails.
    classify(state, network(cna=[(7.5, DOS)]), f"{CVE} {other}")
    again(state, network(cna=[(7.8, LOCAL)]), NOW + DAY)
    assert [note["ids"] for note in state["unsent"]] == [[other], [CVE], [CVE]]


def test_a_capped_cve_in_the_panel_is_still_owed_its_measurement():
    state = core.new_state()
    cves = [f"CVE-2099-{number:04}" for number in range(1, core.MAX_ITEM_CVE_LOOKUPS + 3)]
    classify(state, network(cna=[(7.8, LOCAL)]), " ".join(cves))
    assert state["pending"] == [] and set(state["watch"]) == set(cves)
    assert [cve for cve in cves if state["watch"][cve].get("kev_only")] == cves[core.MAX_ITEM_CVE_LOOKUPS :]
    again(state, network(), NOW + 60, kev=(cves[-1],))
    assert deliver_one(state, NOW + 60)["cves"] == [cves[-1]]


# --- the setting changes -----------------------------------------------------------------------


@pytest.mark.parametrize("row", [(7.8, LOCAL), None])
def test_a_change_of_the_setting_sends_nothing_by_itself(row):
    http = network(cna=[(7.8, LOCAL)])
    state = in_panel(row)
    again(state, http, NOW + DAY, panel=False)
    assert state["pending"] == [], "no backlog"

    state = core.new_state()
    classify(state, http, panel=False)
    assert deliver_one(state, NOW)["tag"] == "warning"
    again(state, http, NOW + DAY)
    assert state["pending"] == [] and outcome(state) == "delivered"
    again(state, network(cna=[(9.8, RCE)]), NOW + 2 * DAY)
    assert "Previously sent as a warning" in deliver_one(state, NOW + 2 * DAY)["body"]


# --- whole passes ------------------------------------------------------------------------------


class Channel:
    id = "chat"

    def __init__(self, status=200):
        self.status = status
        self.sent = []

    def send(self, message, http):
        if self.status == 200:
            self.sent.append(dict(message))
        return self.status


@pytest.mark.parametrize("rule", [TAKEOVER, DEFAULT_THRESHOLDS], ids=["takeover", "cvss"])
@pytest.mark.parametrize("row", [(7.8, LOCAL), None], ids=["scored", "unscored"])
def test_a_rise_in_the_same_look_as_a_change_of_the_numbers_is_sent(rule, row):
    state = core.new_state()
    classify(state, network(cna=[row] if row else [], nvd=[]), rule=rule)
    assert state["pending"] == []
    changed = replace(rule, suppress_below_cvss=5.0)
    for day in (1, 2):
        again(state, network(cna=[(9.8, RCE)]), NOW + day * DAY, rule=changed)
    assert [entry["tag"] for entry in state["pending"]] == ["critical"]


def test_a_change_of_the_numbers_alone_still_sends_nothing():
    state = core.new_state()
    row = network(cna=[(9.9, ACCOUNT)])
    classify(state, row)
    assert outcome(state) == "panel"
    for day in (1, 2):
        again(state, row, NOW + day * DAY, rule=replace(TAKEOVER, include_login_required=True))
    assert state["pending"] == [] and state["watch"][CVE]["judged"] == "critical"


@pytest.mark.parametrize("back", [False, True], ids=["kept", "taken back"])
def test_a_real_rise_after_a_silent_change_of_the_settings_is_sent_once(back):
    state, login = in_panel((9.9, ACCOUNT)), replace(TAKEOVER, include_login_required=True)
    for day in (1, 2):
        again(state, network(cna=[(9.9, ACCOUNT)]), NOW + day * DAY, rule=login)
    rule = TAKEOVER if back else login
    if back:
        again(state, network(cna=[(9.9, ACCOUNT)]), NOW + 3 * DAY, rule=rule)
    assert state["pending"] == []
    for day in (4, 5):
        again(state, network(cna=[(10.0, RCE)]), NOW + day * DAY, rule=rule)
    assert f"{SENT_NOTHING} (2099-05-14)" in deliver_one(state, NOW + 5 * DAY)["body"]
    again(state, network(cna=[(10.0, RCE)]), NOW + 6 * DAY, rule=rule)
    assert state["pending"] == []


def passes(tmp_path, texts, rows, channel, *, now=NOW, extra=""):
    path = tmp_path / "config.yml"
    path.write_text(
        "sources:\n  - id: vendor\n    type: rss\n    url: https://feeds.example.com/a\n"
        f"notifiers:\n  - id: chat\n    type: log\nstate_path: {tmp_path / 'state.json'}\n{extra}"
    )
    entries = "".join(
        f"<item><title>{text}</title><guid>{text}</guid><link>https://vendor.example.com/a</link></item>"
        for text in texts
    )

    def http(method, url, headers, body):
        if url == core.KEV_URL:
            return 200, {}, b'{"vulnerabilities": [{"cveID": "CVE-2098-0001", "dateAdded": "2098-01-01"}]}'
        if url.startswith("https://feeds.example.com/"):
            page = f"<rss version='2.0'><channel><title>Vendor</title>{entries}</channel></rss>"
            return 200, {}, page.encode()
        cve = url.rsplit("/", 1)[1]
        if url.startswith(core.CVE_ORG_URL) and cve in rows:
            row = rows[cve]
            metrics = [{"cvssV3_1": {"baseScore": row[0], "vectorString": row[1]}}] if row else []
            document = {"cveMetadata": {"cveId": cve}, "containers": {"cna": {"metrics": metrics}}}
            return 200, {}, json.dumps(document).encode()
        if url.startswith(core.EPSS_URL):
            return 200, {}, b'{"data": []}'
        return 404, {}, b""

    cfg = load_config(path, {})
    source = RssSource("vendor", "https://feeds.example.com/a")
    code = pipeline.run_pass(
        cfg, [source], [channel], http=http, clock=lambda: float(now), sleep=lambda seconds: None, lock_blocking=False
    )
    return code, json.loads((tmp_path / "state.json").read_text())


@pytest.mark.parametrize(("status", "sent"), [(200, 4), (500, 0)])
def test_every_advisory_of_a_mixed_pass_is_in_exactly_one_place(tmp_path, status, sent):
    rows = {
        "CVE-2099-0001": (9.8, RCE),
        "CVE-2099-0002": (7.8, LOCAL),
        "CVE-2099-0003": (9.9, ACCOUNT),
        "CVE-2099-0004": (7.5, DOS),
        "CVE-2099-0005": None,
        "CVE-2099-0006": (9.1, RCE),
    }
    texts = [*rows, GHSA, "A note without any identifier"]
    channel = Channel(status)
    code, state = passes(tmp_path, texts, rows, channel)
    assert code == (status != 200)
    seen = {identifier: record["outcome"] for identifier, record in state["seen"].items()}
    places = {
        "sent": [name for name, found in seen.items() if found == "delivered"],
        "panel": [name for name, found in seen.items() if found == "panel"],
        "suppressed": [name for name, found in seen.items() if found == "suppressed"],
        "waiting": [name for entry in state["pending"] for name in entry["fresh"]],
        "carried": [row["title"] for rows in (state.get("carry") or {}).values() for row in rows],
        "parked": [name for entry in state["parked"] for name in entry["fresh"]],
    }
    assert {place: len(names) for place, names in places.items()} == {
        "sent": sent,
        "panel": 3,
        "suppressed": 1,
        "waiting": 4 - sent,
        "carried": 0,
        "parked": 0,
    }
    assert sum(map(len, places.values())) == len(texts)
    assert len({name for names in places.values() for name in names}) == len(texts), "nothing is in two places"
    assert places["panel"] == ["CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0005"]
    assert all(core.unsent_note(state, cve)["reason"] for cve in (*places["panel"], *places["suppressed"]))
    told = channel.sent or state["pending"]
    assert sorted(entry["tag"] for entry in told) == ["critical", "critical", "warning", "warning"]


def test_a_pass_that_only_fills_the_panel_succeeds(tmp_path):
    channel = Channel()
    code, state = passes(tmp_path, [CVE], {CVE: (7.8, LOCAL)}, channel)
    assert (code, channel.sent, state["runs"][-1]["sent"], state["runs"][-1]["code"]) == (0, [], 0, 0)


def test_a_warning_that_was_queued_before_the_upgrade_is_delivered(tmp_path):
    code, state = passes(tmp_path, [CVE], {CVE: (7.8, LOCAL)}, Channel(500), extra="warnings: immediately\n")
    assert code == 1 and len(state["pending"]) == 1 and "panel_since" not in state
    channel = Channel()
    code, state = passes(tmp_path, [CVE], {CVE: (7.8, LOCAL)}, channel, now=NOW + 60)
    assert code == 0 and [entry["tag"] for entry in channel.sent] == ["warning"] and outcome(state) == "delivered"


# --- the pages ---------------------------------------------------------------------------------


def test_the_pages_show_what_the_panel_keeps(tmp_path):
    state = in_panel()
    old = dict(state["seen"][CVE], at=NOW - 8 * DAY)
    state["seen"]["CVE-2099-0009"] = old
    browser = client(tmp_path, state=state)
    page = browser.get("/advisories/" + core_token(CVE)).text
    for text in ("Vendor note", "https://vendor.example.com/a", "local access only", LOCAL, "2099-05-14"):
        assert text in page
    listing = browser.get("/inbox", params={"state": "panel"}).text
    assert "Vendor note" in listing and "a warning in the panel, not sent" in listing and "CVE-2099-0009" in listing
    assert CVE in browser.get("/alerts", params={"outcome": "panel"}).text
    dashboard = browser.get("/").text
    link = "/inbox?state=panel&amp;since=2099-05-08"
    assert f"1 <a class='small' href='{link}'" in dashboard
    week = browser.get(link.replace("&amp;", "&")).text
    assert CVE in week and "CVE-2099-0009" not in week, "the count is the number of rows behind its link"


@pytest.mark.parametrize("place", ["pending", "parked"])
def test_a_message_that_waits_for_its_second_channel_is_no_warning_without_a_message(tmp_path, place):
    state = in_panel()
    again(state, network(cna=[(9.8, RCE)]), NOW + DAY)
    entry = state["pending"].pop()
    state.setdefault(place, []).append(entry)
    for sent_to, listed in (([], True), (["chat"], False)):
        entry["sent_to"] = sent_to
        browser = client(tmp_path, state=state)
        assert (CVE in browser.get("/inbox", params={"state": "panel"}).text) is listed
        assert ("0 <a class='small' href='/inbox?state=panel" in browser.get("/").text) is not listed


def test_a_message_from_before_the_panel_record_counts_as_told(tmp_path):
    state = core.new_state()
    classify(state, network(cna=[(7.5, DOS)]))
    again(state, network(cna=[(9.8, RCE)]), NOW + DAY)
    core._delivered(state, state["pending"].pop(), NOW + DAY, "dropped", ["chat"])
    again(state, network(cna=[(7.8, LOCAL)]), NOW + 2 * DAY)
    assert outcome(state) == "panel"
    browser = client(tmp_path, state=state)
    assert CVE not in browser.get("/inbox", params={"state": "panel"}).text
    assert "0 <a class='small' href='/inbox?state=panel" in browser.get("/").text


@pytest.mark.parametrize("fate", ["delivered", "dropped"])
def test_the_pages_say_when_a_panel_cve_was_sent_after_all(tmp_path, fate):
    state = in_panel()
    again(state, network(cna=[(9.8, RCE)]), NOW + DAY)
    if fate == "delivered":
        assert deliver_one(state, NOW + DAY)["tag"] == "critical"
    else:  # One channel has it, and the operator dropped the rest.
        core._delivered(state, state["pending"].pop(), NOW + DAY, "dropped", ["chat"])
    browser = client(tmp_path, state=state)
    page = browser.get("/advisories/" + core_token(CVE)).text
    assert "What happened later is listed below." in page and "one message is sent" not in page
    assert CVE not in browser.get("/inbox", params={"state": "panel"}).text
    assert CVE in browser.get("/inbox", params={"state": fate}).text
    assert "0 <a class='small' href='/inbox?state=panel" in browser.get("/").text


def core_token(identifier):
    from advisory_radar.web import _advisory_token

    return _advisory_token(identifier)


def test_the_upgrade_notice_names_both_settings_and_ends_for_each(tmp_path):
    rule, warned = "The rule that decides the level", "A warning no longer sends a message"

    def notices(state, body=""):
        page = client(tmp_path, body, state=state).get("/").text
        assert page.count("no longer sends a message") <= 1
        return rule in page, warned in page

    new = {**in_panel(), "panel_since": NOW}
    assert notices(core.new_state()) == notices(new) == (False, False)
    quiet = core.new_state()
    classify(quiet, network(cna=[(7.5, DOS)]))
    assert notices({**quiet, "panel_since": NOW + 1}) == (False, True), "whatever the level of the older entry"
    old = core.new_state()
    classify(old, network(cna=[(7.8, LOCAL)]), rule=DEFAULT_THRESHOLDS, panel=False)
    deliver_one(old, NOW - DAY)
    assert notices(old) == (True, True)
    assert "<code>warnings: immediately</code>" in client(tmp_path, state=old).get("/").text
    assert notices(old, "level_rule: cvss\n") == notices(old, "level_rule: takeover\n") == (False, True)
    assert notices(old, "warnings: panel\n") == notices(old, "warnings: immediately\n") == (True, False)
    assert notices(old, "level_rule: cvss\nwarnings: immediately\n") == (False, False)
    old["panel_since"] = NOW + 1
    assert notices(old, "level_rule: cvss\n") == (False, True)
    old["panel_since"] = NOW - 2 * DAY
    assert notices(old, "level_rule: cvss\n") == (False, False), "a warning that the panel mode itself sent is no sign"
    core._prune(old, NOW + 15 * DAY)
    assert notices(old) == (False, False)


def test_a_warning_that_waited_during_the_upgrade_still_brings_the_notice(tmp_path):
    state = core.new_state()
    classify(state, network(cna=[(7.8, LOCAL)]), panel=False)
    state["panel_since"] = NOW + 3600
    deliver_one(state, NOW + 7200)
    assert "A warning no longer sends a message" in client(tmp_path, state=state).get("/").text


def test_the_configuration_page_and_the_preview_say_what_happens_to_a_warning(tmp_path):
    query = {"preview": "1", "cvss": "7.8", "vector": LOCAL, "ids": CVE}
    panel = client(tmp_path)
    assert "Warnings in force: <b>panel</b>" in panel.get("/config").text
    page = panel.get("/thresholds", params=query).text
    assert "so it is recorded in the panel and no message is sent" in page and "nothing is routed" in page
    assert (
        "is recorded in the panel, and no escalation"
        in panel.get("/thresholds", params={**query, "kind": "escalation"}).text
    )
    assert "is sent as a warning" in panel.get("/thresholds", params={"preview": "1"}).text
    page = client(tmp_path, "level_rule: cvss\n").get("/thresholds", params={**query, "vector": ""}).text
    assert "the suppression floor, so it is recorded in the panel" in page
    now = client(tmp_path, "warnings: immediately\n")
    assert "Warnings in force: <b>immediately</b>" in now.get("/config").text
    assert "so it is sent as a warning" in now.get("/thresholds", params=query).text


@pytest.mark.parametrize(("extra", "noted"), [("", True), ("warnings: immediately\n", False)])
def test_check_says_that_a_warning_route_gets_almost_nothing(tmp_path, capsys, extra, noted):
    path = tmp_path / "config.yml"
    path.write_text(
        "sources: []\nnotifiers:\n  - id: chat\n    type: log\nroutes:\n  - match: {tag: warning}\n"
        f"    notifiers: [chat]\nstate_path: {tmp_path / 'state.json'}\n{extra}"
    )
    save_state(tmp_path / "state.json", core.new_state())
    assert cli.main(["check", "--config", str(path)], env={"ADVISORY_RADAR_AUTH_TOKEN": "t" * 32}) == 0
    assert ("a route with tag warning gets only" in capsys.readouterr().out) is noted
