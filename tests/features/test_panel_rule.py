"""The rule set in the web panel: the overlay keys, the configuration form, and the preview against a real pass."""

from __future__ import annotations

import html
import json
import re
from dataclasses import replace

import pytest
from test_level_rule import (
    ACCOUNT,
    CLICK,
    CVE,
    DAY,
    DOS,
    LOCAL,
    MINOR,
    NOW,
    RCE,
    RCE_V4,
    TAKEOVER,
    classify,
    client,
    deliver,
    network,
)

from advisory_radar import cli, core, pipeline
from advisory_radar.config import DEFAULT_THRESHOLDS, ConfigError, load_config
from advisory_radar.runtime import Runtime
from advisory_radar.settings import load_settings, save_settings, settings_path
from advisory_radar.sources import RssSource
from advisory_radar.state import save_state
from advisory_radar.watchlist import Policy

RULE_KEYS = ("level_rule", "include_login_required", "warnings")


def overlay_file(tmp_path):
    return settings_path(tmp_path / "state.json")


def panel(tmp_path, overlay, body="", state=None):
    """A signed-in browser on an instance whose panel already saved ``overlay``."""
    save_settings(overlay_file(tmp_path), overlay, now=NOW)
    return client(tmp_path, body, state=state)


def form_state(browser) -> dict[str, str]:
    page = browser.get("/config").text
    form = page.split('action="/config/thresholds">')[1].split("</form>")[0]
    fields = dict(re.findall(r"name=['\"](csrf|revision|fingerprint)['\"] value=['\"]([0-9a-f]+)['\"]", form))
    fields.update(re.findall(r"type='text' name='(threshold:\w+)' size='5' value='([^']*)'", form))
    fields.update(re.findall(r"type='radio' name='(\w+)' value='([^']*)' checked", form))
    return fields


def submit(browser, fields):
    return browser.post("/config/thresholds", data=fields, follow_redirects=False)


# --- the overlay --------------------------------------------------------------------------------


def test_the_overlay_states_the_rule_over_the_yaml_with_the_yaml_errors(tmp_path):
    path = tmp_path / "config.yml"
    path.write_text("sources: []\nnotifiers: []\nlevel_rule: cvss\nwarnings: immediately\n")
    cfg = load_config(
        path, {}, settings={"level_rule": "takeover", "include_login_required": True, "warnings": "panel"}
    )
    assert (cfg.thresholds.level_rule, cfg.thresholds.include_login_required, cfg.warnings) == (
        "takeover",
        True,
        "panel",
    )
    for key, message in (
        ("level_rule", "level_rule must be one of takeover, cvss"),
        ("include_login_required", "include_login_required"),
        ("warnings", "warnings must be one of panel, immediately"),
    ):
        for value in ("sometimes", None, ["panel"]):
            with pytest.raises(ConfigError, match=message):
                load_config(path, {}, settings={key: value})


def test_the_form_saves_the_choices_keeps_them_and_removes_them(tmp_path):
    browser = client(tmp_path, "level_rule: cvss\n")
    page = browser.get("/config").text
    assert "Level rule in force: <b>cvss</b> (from config.yml)" in page
    assert "Warnings in force: <b>panel</b> (the default)" in page
    assert "Use the YAML value: cvss</b>" in page and "Use the YAML value: panel (the default)</b>" in page
    assert page.count("<fieldset><legend>") == 3
    fields = form_state(browser)
    assert [fields[key] for key in RULE_KEYS] == ["", "", ""]

    assert submit(browser, fields).status_code == 303
    assert set(load_settings(overlay_file(tmp_path))) == {"thresholds"}, "an untouched choice states nothing"

    chosen = {"level_rule": "takeover", "include_login_required": "true", "warnings": "immediately"}
    assert submit(browser, {**form_state(browser), **chosen}).status_code == 303
    saved = load_settings(overlay_file(tmp_path))
    assert [saved[key] for key in RULE_KEYS] == ["takeover", True, "immediately"]
    page = browser.get("/config").text
    assert "Level rule in force: <b>takeover</b> (set in this panel)" in page
    assert "Use the YAML value: cvss</b>" in page
    fields = form_state(browser)
    assert {key: fields[key] for key in RULE_KEYS} == chosen
    assert submit(browser, fields).status_code == 303
    assert load_settings(overlay_file(tmp_path)) == saved, "saving what is shown changes nothing"

    without = {name: value for name, value in form_state(browser).items() if name not in RULE_KEYS}
    assert submit(browser, without).status_code == 303
    assert load_settings(overlay_file(tmp_path)) == saved, "a submission without the fields leaves them alone"

    assert submit(browser, {**form_state(browser), **dict.fromkeys(RULE_KEYS, "")}).status_code == 303
    assert set(load_settings(overlay_file(tmp_path))) == {"thresholds"}
    assert "Level rule in force: <b>cvss</b> (from config.yml)" in browser.get("/config").text


def test_the_choices_have_the_protection_of_the_thresholds_form(tmp_path):
    browser = client(tmp_path)
    fields = {**form_state(browser), "warnings": "immediately"}
    assert submit(browser, {**fields, "csrf": "0" * 64}).status_code == 403
    refused = submit(browser, {**fields, "level_rule": "sometimes"})
    assert refused.status_code == 400 and "level_rule must be one of takeover, cvss" in refused.text
    assert not overlay_file(tmp_path).exists()
    assert submit(browser, fields).status_code == 303
    assert submit(browser, {**fields, "warnings": "panel"}).status_code == 409
    assert load_settings(overlay_file(tmp_path))["warnings"] == "immediately"
    browser.cookies.clear()
    assert submit(browser, fields).headers["location"] == "/login"


def test_a_damaged_saved_choice_refuses_a_start_and_is_replaced_by_the_next_save(tmp_path):
    browser = client(tmp_path)
    save_settings(overlay_file(tmp_path), {"level_rule": "sometimes"}, now=NOW)
    with pytest.raises(ConfigError, match="level_rule must be one of takeover, cvss"):
        Runtime.build(tmp_path / "config.yml", {"ADVISORY_RADAR_AUTH_TOKEN": "t" * 32})
    assert "sometimes" not in browser.get("/config").text
    fields = form_state(browser)
    assert fields["level_rule"] == ""
    assert submit(browser, fields).status_code == 303
    assert "level_rule" not in load_settings(overlay_file(tmp_path))


@pytest.mark.parametrize("damaged", [["takeover"], {"a": 1}])
@pytest.mark.parametrize("key", RULE_KEYS)
def test_a_choice_that_is_no_text_leaves_the_page_readable(tmp_path, key, damaged):
    browser = client(tmp_path)
    save_settings(overlay_file(tmp_path), {key: damaged}, now=NOW)
    assert form_state(browser)[key] == ""
    overlay_file(tmp_path).unlink()
    path = tmp_path / "config.yml"
    path.write_text(path.read_text() + f"{key}: {json.dumps(damaged)}\n")
    assert browser.get("/config").status_code == 200


@pytest.mark.parametrize("login", [True, False])
def test_a_first_score_in_the_same_look_as_the_login_setting_is_still_sent(login):
    state = core.new_state()
    before, after = (replace(TAKEOVER, include_login_required=value) for value in (not login, login))
    classify(state, network(nvd=[]), rule=before)
    deliver(state, NOW)
    for day in (1, 2):
        intel = core.Intel(
            network(cna=[(9.8, RCE)]), state["cache"], lambda day=day: float(NOW + day * DAY), lambda seconds: None
        )
        core.reevaluate(state, intel, frozenset(), True, NOW + day * DAY, "", thresholds=after)
    assert [entry["tag"] for entry in state["pending"]] == ["critical"]


def test_a_key_set_in_the_panel_ends_its_half_of_the_upgrade_notice(tmp_path):
    old = core.new_state()
    classify(old, network(cna=[(7.8, LOCAL)]), rule=DEFAULT_THRESHOLDS)
    deliver(old, NOW - DAY)

    def halves(overlay):
        page = panel(tmp_path, overlay, state=old).get("/").text
        return "The rule that decides the level" in page, "A warning no longer sends a message" in page

    assert halves({}) == (True, True)
    assert client(tmp_path, state=old).get("/").text.count("configuration page</a>") == 2, "one link per half"
    assert halves({"level_rule": "takeover"}) == (False, True)
    assert halves({"warnings": "panel"}) == (True, False)
    assert halves({"level_rule": "cvss", "warnings": "immediately"}) == (False, False)


def test_check_prints_the_values_in_force(tmp_path, capsys):
    path = tmp_path / "config.yml"
    path.write_text(f"sources: []\nnotifiers: []\nstate_path: {tmp_path / 'state.json'}\n")
    save_state(tmp_path / "state.json", core.new_state())
    save_settings(overlay_file(tmp_path), {"level_rule": "cvss", "include_login_required": True}, now=NOW)
    assert cli.main(["check", "--config", str(path)], env={"ADVISORY_RADAR_AUTH_TOKEN": "t" * 32}) == 0
    out = capsys.readouterr().out
    assert "level rule: cvss\ninclude login required: true\nwarnings: panel\n" in out


# --- the real pass ------------------------------------------------------------------------------


class Channel:
    id = "chat"

    def __init__(self):
        self.sent = []

    def send(self, entry, http):
        self.sent.append(entry)
        return 200


def test_a_changed_choice_sends_nothing_by_itself(tmp_path):
    rows = {
        "CVE-2099-1001": (9.8, RCE),
        "CVE-2099-1002": (7.8, LOCAL),
        "CVE-2099-1003": (7.5, DOS),
        "CVE-2099-1004": (9.9, ACCOUNT),
    }
    path = tmp_path / "config.yml"
    path.write_text(
        "sources:\n  - id: vendor\n    type: rss\n    url: https://feeds.example.com/a\n"
        f"notifiers:\n  - id: chat\n    type: log\nstate_path: {tmp_path / 'state.json'}\n"
    )
    items = "".join(
        f"<item><title>{cve}</title><guid>{cve}</guid><link>https://vendor.example.com/a</link></item>" for cve in rows
    )

    def http(method, url, headers, body):
        if url == core.KEV_URL:
            return 200, {}, b'{"vulnerabilities": [{"cveID": "CVE-2098-0001", "dateAdded": "2098-01-01"}]}'
        if url.startswith("https://feeds.example.com/"):
            return 200, {}, f"<rss version='2.0'><channel><title>V</title>{items}</channel></rss>".encode()
        if url.startswith(core.EPSS_URL):
            return 200, {}, b'{"data": []}'
        if url.startswith(core.NVD_URL):
            return 200, {}, b'{"vulnerabilities": []}'
        cve = url.rsplit("/", 1)[1]
        if url.startswith(core.CVE_ORG_URL) and cve in rows:
            metrics = [{"cvssV3_1": {"baseScore": rows[cve][0], "vectorString": rows[cve][1]}}]
            document = {"cveMetadata": {"cveId": cve}, "containers": {"cna": {"metrics": metrics}}}
            return 200, {}, json.dumps(document).encode()
        return 404, {}, b""

    channel = Channel()

    def run(now, overlay):
        cfg = load_config(path, {}, settings=overlay)
        source = RssSource("vendor", "https://feeds.example.com/a")
        clock = lambda: float(now)  # noqa: E731
        assert pipeline.run_pass(cfg, [source], [channel], http=http, clock=clock, sleep=lambda seconds: None) == 0
        return json.loads((tmp_path / "state.json").read_text())

    state = run(NOW, {})
    assert [entry["cves"] for entry in channel.sent] == [["CVE-2099-1001"]]
    changes = (
        {"warnings": "immediately"},
        {"warnings": "immediately", "include_login_required": True},
        {"warnings": "immediately", "level_rule": "cvss"},
        {"warnings": "panel"},
    )
    for day, overlay in enumerate(changes, 1):
        state = run(NOW + day * DAY, overlay)
        cfg = load_config(path, {}, settings=overlay)
        assert state["watch"]["CVE-2099-1002"]["thresholds"] == cfg.thresholds.snapshot(), "judged again"
        assert len(channel.sent) == 1 and state["pending"] == []


# --- the preview against a real pass ------------------------------------------------------------

#: name, CVSS row, SSVC points, KEV ("yes", "" or "unknown"), lookup failed, login switch, level, fate, reason
ROWS = [
    ("kev", (3.1, LOCAL), {}, "yes", False, False, "critical", "sent", "kev"),
    ("ssvc-active", (7.8, LOCAL), {"Exploitation": "active"}, "", False, False, "critical", "sent", "ssvc"),
    ("takeover-8.0", (8.0, RCE), {}, "", False, False, "critical", "sent", "takeover"),
    ("takeover-v4", (9.3, RCE_V4), {}, "", False, False, "critical", "sent", "takeover"),
    ("just-below", (7.9, RCE), {}, "", False, False, "warning", "panel", "remote attack scored below 8.0"),
    (
        "automatable-total",
        (7.8, LOCAL),
        {"Automatable": "yes", "Technical Impact": "total"},
        "",
        False,
        False,
        "critical",
        "sent",
        "takeover",
    ),
    ("login-on", (9.0, ACCOUNT), {}, "", False, True, "critical", "sent", "login"),
    ("login-off", (9.0, ACCOUNT), {}, "", False, False, "warning", "panel", "needs a login"),
    ("not-scored", None, {}, "", False, False, "warning", "panel", "not scored yet"),
    ("kev-unknown", (7.5, DOS), {}, "unknown", False, False, "warning", "panel", "KEV catalogue not read"),
    ("lookup-failed", None, {}, "", True, False, "warning", "panel", "not fully measured"),
    ("local", (7.8, LOCAL), {}, "", False, False, "warning", "panel", "local access only"),
    ("user-interaction", (8.8, CLICK), {}, "", False, False, "warning", "panel", "needs user interaction"),
    ("denial-only", (7.5, DOS), {}, "", False, False, "suppressed", "suppressed", "denial of service only"),
    ("low-impact", (5.3, MINOR), {}, "", False, False, "suppressed", "suppressed", "low impact"),
]

DECISIONS = {
    "kev": "the CVE is in the CISA KEV catalog",
    "ssvc": "CISA records active exploitation",
    "takeover": "with a high impact on confidentiality or integrity, and the score is at or above 8.0",
    "login": "anyone with a login",
}


@pytest.mark.parametrize(
    ("name", "row", "points", "kev", "failed", "login", "level", "fate", "reason"), ROWS, ids=[r[0] for r in ROWS]
)
def test_the_preview_answers_as_a_real_pass_does(tmp_path, name, row, points, kev, failed, login, level, fate, reason):
    base = network(cna=[row] if row else [], nvd=[])

    def http(method, url, headers, body):
        if failed and url.startswith(core.NVD_URL):
            return 500, {}, b"{}"
        status, headers, payload = base(method, url, headers, body)
        if points and url.startswith(core.CVE_ORG_URL):
            document = json.loads(payload)
            options = [{key: value} for key, value in points.items()]
            document["containers"]["adp"] = [
                {
                    "providerMetadata": {"shortName": "CISA-ADP"},
                    "metrics": [{"other": {"type": "ssvc", "content": {"options": options}}}],
                }
            ]
            payload = json.dumps(document).encode()
        return status, headers, payload

    browser = panel(tmp_path, {"include_login_required": login})
    rule = load_config(tmp_path / "config.yml", {}, settings={"include_login_required": login}).thresholds
    state = core.new_state()
    item = core.Item("g1", "Vendor note", "https://vendor.example.com/a", CVE, NOW, (CVE,))
    intel = core.Intel(http, state["cache"], lambda: float(NOW), lambda seconds: None)
    listed = frozenset({CVE} if kev == "yes" else ())
    core.classify_new(
        state,
        [item],
        intel,
        listed,
        kev != "unknown",
        NOW,
        "",
        Policy((), (), ()),
        thresholds=rule,
        source_id="vendor",
        panel=True,
    )

    query = {"preview": "1", "ids": CVE, "kev": kev}
    if row:
        query.update(cvss=str(row[0]), vector=row[1])
    if "Exploitation" in points:
        query["ssvc"] = points["Exploitation"]
    if "Automatable" in points:
        query.update(automatable=points["Automatable"], impact=points["Technical Impact"])
    if failed:
        query["lookup_failed"] = "1"
    page = browser.get("/thresholds", params=query)
    assert page.status_code == 200
    result = html.unescape(page.text.split("<h2>Result</h2>")[1])
    assert f">{level.capitalize()}<" in result

    if fate == "sent":
        [entry] = state["pending"]
        assert entry["tag"] == level
        assert core.critical_reason(intel.cves([CVE])[CVE], CVE in listed, thresholds=rule) == reason
        expected = "CISA rates it automatable with total impact" if "Automatable" in points else DECISIONS[reason]
        assert expected in result and "Routing:" in result
        assert f"CVSS {row[0]:.1f} - " in entry["body"] and f"CVSS {row[0]:.1f} " in result
    else:
        assert state["pending"] == []
        assert core._in_panel(state, CVE) is (fate == "panel")
        why, line = core.unsent_note(state, CVE)["reason"].split(": ", 1)
        assert why == reason
        assert f"({why})" in result and f"<code>{line}</code>" in result
        assert ("recorded in the panel and no message" in result) is (fate == "panel")
        assert ("recorded and watched and no message" in result) is (fate == "suppressed")


def test_the_preview_of_an_advisory_without_a_cve_answers_as_a_real_pass_does(tmp_path):
    browser = client(tmp_path)
    ghsa, other = "GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"
    for severity, score, ids, tag in (
        ("CRITICAL", "9.0", ghsa, "critical"),
        ("HIGH", "8.9", ghsa, None),
        ("HIGH", "8.9", f"{ghsa} {other}", "warning"),
    ):
        state = core.new_state()
        base = network(ghsa={"database_specific": {"severity": severity}})

        def http(method, url, headers, body, base=base):
            return (503, {}, b"") if other in url else base(method, url, headers, body)

        intel = core.Intel(http, state["cache"], lambda: float(NOW), lambda seconds: None)
        item = core.Item("g1", "Note", "https://vendor.example.com/a", ids, NOW, tuple(ids.split()))
        core.classify_new(
            state, [item], intel, frozenset(), True, NOW, "", Policy((), (), ()), thresholds=TAKEOVER, panel=True
        )
        assert [entry["tag"] for entry in state["pending"]] == ([tag] if tag else [])
        query = {"preview": "1", "ids": ids, "cvss": score} | ({"lookup_failed": "1"} if other in ids else {})
        result = browser.get("/thresholds", params=query).text.split("<h2>Result</h2>")[1]
        condition = "it names no CVE" + (" and no other id is rated higher" if other in ids else "")
        assert f">{(tag or 'warning').capitalize()}, if {condition}<" in result
        assert ("no message is sent" in result) is (tag is None) and "CVEs unscored" not in result


@pytest.mark.parametrize("rule", ["takeover", "cvss"])
@pytest.mark.parametrize(
    ("ids", "score", "severity", "extra", "sent"),
    [
        ("GHSA-aaaa-bbbb-cccc", "3.9", "LOW", {"kev": "yes"}, False),
        ("GHSA-aaaa-bbbb-cccc", "3.9", "LOW", {"ssvc": "active", "epss": "0.95"}, False),
        ("GHSA-aaaa-bbbb-cccc", "3.9", "LOW", {"automatable": "yes", "impact": "total", "vector": DOS}, False),
        ("GHSA-aaaa-bbbb-cccc", "9.0", "", {"lookup_failed": "1"}, True),
        ("PSA-2099-00001-1", "3.0", "", {}, True),
        ("PSA-2099-00001-1", "8.9", "", {}, True),
        ("PSA-2099-00001-1", "9.8", "", {"kev": "yes"}, True),
    ],
)
def test_the_preview_of_ids_without_a_cve_uses_only_what_a_pass_can_know(
    tmp_path, ids, score, severity, extra, sent, rule
):
    record = {"database_specific": {"severity": severity}}
    if "vector" in extra:
        record["severity"] = [{"type": "CVSS_V3", "score": extra["vector"]}]
    base = network(ghsa=record)

    def http(method, url, headers, body):
        return (503, {}, b"") if "lookup_failed" in extra else base(method, url, headers, body)

    numbers = TAKEOVER if rule == "takeover" else DEFAULT_THRESHOLDS
    state = core.new_state()
    intel = core.Intel(http, state["cache"], lambda: float(NOW), lambda seconds: None)
    item = core.Item("g1", "Note", "https://vendor.example.com/a", ids, NOW, (ids,))
    core.classify_new(
        state, [item], intel, frozenset({CVE}), True, NOW, "", Policy((), (), ()), thresholds=numbers, panel=True
    )
    assert [entry["tag"] for entry in state["pending"]] == (["warning"] if sent else [])
    assert state["watch"] == {}

    query = {"preview": "1", "ids": ids, "cvss": score} | extra
    browser = client(tmp_path, f"level_rule: {rule}\n")
    result = browser.get("/thresholds", params=query).text.split("<h2>Result</h2>")[1]
    assert f">{'Warning' if sent else 'Suppressed'}, if it names no CVE<" in result
    assert ("sent as a warning" in result) is sent
    assert ("so it is recorded and no message is sent" in result) is not sent
    assert not any(word in result for word in ("KEV catalog", "KEV: yes", "active", "95"))


@pytest.mark.parametrize("failed", [False, True])
def test_the_preview_of_a_ghsa_says_that_the_cve_in_its_record_decides(tmp_path, failed):
    ghsa = "GHSA-aaaa-bbbb-cccc"
    record = {"id": ghsa, "aliases": [CVE], "database_specific": {"severity": "HIGH" if failed else "CRITICAL"}}
    base = network(cna=[(7.8, LOCAL)], nvd=[])

    def http(method, url, headers, body):
        if ghsa in url:
            return 200, {}, json.dumps(record).encode()
        return (503, {}, b"") if failed else base(method, url, headers, body)

    state = core.new_state()
    intel = core.Intel(http, state["cache"], lambda: float(NOW), lambda seconds: None)
    item = core.Item("g1", "Note", "https://vendor.example.com/a", ghsa, NOW, (ghsa,))
    core.classify_new(
        state, [item], intel, frozenset(), True, NOW, "", Policy((), (), ()), thresholds=TAKEOVER, panel=True
    )
    assert state["pending"] == []  # the CVE in the record is a warning in the panel

    browser = client(tmp_path)
    query = {"preview": "1", "ids": ghsa, "cvss": "8.9" if failed else "9.0"} | (
        {"lookup_failed": "1"} if failed else {}
    )
    result = browser.get("/thresholds", params=query).text.split("<h2>Result</h2>")[1]
    assert f">{'Warning' if failed else 'Critical'}, if it names no CVE<" in result
    assert "a pass judges that CVE by its own score and vector" in result

    # With the id and the numbers of that CVE the page answers as the pass did, without the condition.
    query |= {"ids": f"{CVE} {ghsa}"} if failed else {"ids": f"{CVE} {ghsa}", "cvss": "7.8", "vector": LOCAL}
    result = browser.get("/thresholds", params=query).text.split("<h2>Result</h2>")[1]
    assert ">Warning, if no other id is rated higher<" in result
    assert "recorded in the panel and no message is sent" in result
    assert "names no CVE" not in result


@pytest.mark.parametrize("rule", ["takeover", "cvss"])
@pytest.mark.parametrize("first", ["GHSA-aaaa-bbbb-cccc", CVE])
def test_the_preview_of_several_ids_says_that_the_highest_level_decides(tmp_path, first, rule):
    other = "GHSA-dddd-eeee-ffff"
    base = network(cna=[(3.9, DOS)], ghsa={"database_specific": {"severity": "LOW"}})

    def http(method, url, headers, body):
        if other in url:
            return 200, {}, json.dumps({"id": other, "database_specific": {"severity": "CRITICAL"}}).encode()
        return base(method, url, headers, body)

    numbers = TAKEOVER if rule == "takeover" else DEFAULT_THRESHOLDS
    browser = client(tmp_path, f"level_rule: {rule}\n")

    def sent(*ids):
        state = core.new_state()
        intel = core.Intel(http, state["cache"], lambda: float(NOW), lambda seconds: None)
        item = core.Item("g1", "Note", "https://vendor.example.com/a", " ".join(ids), NOW, ids)
        core.classify_new(
            state, [item], intel, frozenset(), True, NOW, "", Policy((), (), ()), thresholds=numbers, panel=True
        )
        return [entry["tag"] for entry in state["pending"]]

    def shown(score, *ids):
        query = {"preview": "1", "ids": " ".join(ids), "cvss": score} | ({"vector": DOS} if score == "3.9" else {})
        return browser.get("/thresholds", params=query).text.split("<h2>Result</h2>")[1]

    assert sent(first) == [] and "no other id" not in shown("3.9", first)
    assert sent(first, other) == ["critical"]
    result = shown("3.9", first, other)
    assert "no other id is rated higher<" in result and "the highest level decides" in result
    # A critical result needs no such condition: nothing is rated higher.
    if first != CVE:
        result = shown("9.0", first, other)
        assert ">Critical, if it names no CVE<" in result


def test_the_preview_states_both_outcomes_when_one_of_several_ghsa_lookups_may_fail(tmp_path):
    browser = client(tmp_path)
    ghsa, other = "GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"
    base = network(cna=[(7.8, LOCAL)], nvd=[], ghsa={"database_specific": {"severity": "HIGH"}})

    def http(method, url, headers, body):
        return (503, {}, b"") if other in url else base(method, url, headers, body)

    for ids, sent in ((f"{CVE} {ghsa} {other}", ["warning"]), (f"{CVE} {other}", [])):
        state = core.new_state()
        intel = core.Intel(http, state["cache"], lambda: float(NOW), lambda seconds: None)
        item = core.Item("g1", "Note", "https://vendor.example.com/a", ids, NOW, tuple(ids.split()))
        core.classify_new(
            state, [item], intel, frozenset(), True, NOW, "", Policy((), (), ()), thresholds=TAKEOVER, panel=True
        )
        assert [entry["tag"] for entry in state["pending"]] == sent
        query = {"preview": "1", "ids": ids, "cvss": "7.8", "vector": LOCAL, "lookup_failed": "1"}
        result = browser.get("/thresholds", params=query).text.split("<h2>Result</h2>")[1]
        assert ("sent as a warning if a GHSA lookup failed" in result) is bool(sent)
        assert ("Routing:" in result) is bool(sent)
        assert "recorded in the panel" in result


@pytest.mark.parametrize("rule", ["takeover", "cvss"])
@pytest.mark.parametrize(("row", "label"), [((7.8, LOCAL), "HIGH"), ((3.0, MINOR), "LOW")], ids=["high", "low"])
@pytest.mark.parametrize(("count", "sent"), [(5, []), (6, ["warning"])])
def test_the_preview_knows_that_a_pass_asks_for_a_limited_number_of_ghsas(tmp_path, count, sent, row, label, rule):
    names = [CVE, *(f"GHSA-aaaa-bbbb-ccc{digit}" for digit in "23456789"[:count])]
    base = network(cna=[row], nvd=[])

    def http(method, url, headers, body):
        if "GHSA-" in url:
            record = {"id": url.rsplit("/", 1)[1], "database_specific": {"severity": label}}
            return 200, {}, json.dumps(record).encode()
        return base(method, url, headers, body)

    state = core.new_state()
    intel = core.Intel(http, state["cache"], lambda: float(NOW), lambda seconds: None)
    item = core.Item("g1", "Note", "https://vendor.example.com/a", " ".join(names), NOW, tuple(names))
    numbers = TAKEOVER if rule == "takeover" else DEFAULT_THRESHOLDS
    core.classify_new(
        state, [item], intel, frozenset(), True, NOW, "", Policy((), (), ()), thresholds=numbers, panel=True
    )
    assert [entry["tag"] for entry in state["pending"]] == sent
    query = {"preview": "1", "ids": " ".join(names), "cvss": str(row[0]), "vector": row[1]}
    browser = client(tmp_path, f"level_rule: {rule}\n")
    result = browser.get("/thresholds", params=query).text.split("<h2>Result</h2>")[1]
    assert ("sent as a warning" in result) is bool(sent)
    assert ("No message is sent, so nothing is routed." in result) is not bool(sent)


def test_the_preview_queues_no_escalation_after_a_failed_lookup(tmp_path):
    query = {"preview": "1", "ids": CVE, "cvss": "7.8", "vector": LOCAL, "kind": "escalation", "lookup_failed": "1"}
    for body in ("warnings: immediately\n", "warnings: immediately\nlevel_rule: cvss\n"):
        page = client(tmp_path, body).get("/thresholds", params=query).text
        assert "No escalation" in page and "No escalation is queued for these facts" in page


@pytest.mark.parametrize("field", ["automatable", "impact"])
def test_the_preview_refuses_an_unknown_ssvc_value(tmp_path, field):
    assert client(tmp_path).get("/thresholds", params={"preview": "1", field: "maybe"}).status_code == 400
