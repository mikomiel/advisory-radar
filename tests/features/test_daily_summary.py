"""``warnings: daily``: whole passes over several local days, with one summary a day of what went to the panel."""

from __future__ import annotations

import datetime
import json
import re
import time

import pytest
from test_level_rule import DOS, LOCAL, RCE, client, load
from test_panel_rule import form_state, overlay_file, submit
from test_warnings_panel import Channel, core_token

from advisory_radar import cli, core, pipeline, routing
from advisory_radar.config import DEFAULT_THRESHOLDS, ConfigError, load_config
from advisory_radar.http import MESSAGE_LIMIT
from advisory_radar.notifiers import DiscordWebhookNotifier
from advisory_radar.settings import load_settings
from advisory_radar.sources import RssSource
from advisory_radar.web import inbox_rows

LOGIN = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"
GHSA = "GHSA-aaaa-bbbb-cccc"
HIGH = {"database_specific": {"severity": "HIGH"}}


@pytest.fixture(autouse=True)
def _central_europe(monkeypatch):
    """A POSIX ``TZ`` string with a DST rule needs no tz database."""
    if not hasattr(time, "tzset"):
        pytest.skip("needs time.tzset")
    monkeypatch.setenv("TZ", "CET-1CEST,M3.5.0,M10.5.0/3")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def cve(number: int) -> str:
    return f"CVE-2099-{number:04}"


class World:
    """One installation: a feed, the scores and the KEV catalogue it reads, one channel, and a clock per pass."""

    def __init__(self, tmp_path, *notifiers):
        self.path = tmp_path / "config.yml"
        self.state_path = tmp_path / "state.json"
        self.notifiers = list(notifiers) or [Channel()]
        self.texts: list[str] = []
        self.rows: dict[str, tuple[float, str] | None] = {}
        self.ghsa: dict[str, dict] = {}
        self.kev = {"CVE-2098-0001": "2098-01-01"}
        self.active: set[str] = set()
        self.down: set[str] = set()  # The addresses that answer with an error.
        self.extra = ""

    @property
    def sent(self):
        return self.notifiers[0].sent

    @property
    def state(self):
        return json.loads(self.state_path.read_text())

    def add(self, *numbers, row=(7.8, LOCAL), title=""):
        for number in numbers:
            self.rows[cve(number)] = row
            self.texts.append(f"{title or f'Widget {number}'} {cve(number)}")

    def http(self, method, url, headers, body):
        if any(url.startswith(address) for address in self.down):
            return 503, {}, b""
        if url == core.KEV_URL:
            listed = [{"cveID": name, "dateAdded": day} for name, day in self.kev.items()]
            return 200, {}, json.dumps({"vulnerabilities": listed}).encode()
        if url.startswith("https://feeds.example.com/"):
            items = "".join(
                f"<item><title><![CDATA[{text}]]></title><guid>{index}</guid><link>https://vendor.example.com/a</link></item>"
                for index, text in enumerate(self.texts)
            )
            return 200, {}, f"<rss version='2.0'><channel><title>Vendor</title>{items}</channel></rss>".encode()
        name = url.rsplit("/", 1)[1]
        if url.startswith(core.CVE_ORG_URL) and name in self.rows:
            row = self.rows[name]
            metrics = [{"cvssV3_1": {"baseScore": row[0], "vectorString": row[1]}}] if row else []
            containers = {"cna": {"metrics": metrics}}
            if name in self.active:
                active = {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}]}}
                metric = {"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"other": active}]}
                containers["adp"] = [metric]
            return 200, {}, json.dumps({"cveMetadata": {"cveId": name}, "containers": containers}).encode()
        if url.startswith(core.EPSS_URL):
            return 200, {}, b'{"data": []}'
        if name in self.ghsa:
            return 200, {}, json.dumps({"id": name, **self.ghsa[name]}).encode()
        return 404, {}, b""

    def run(self, when: str | int, warnings="daily", **options):
        """One pass at a local time (``2099-05-14 08:00``) or an epoch; returns its exit code."""
        now = when if isinstance(when, int) else epoch(when)
        self.path.write_text(
            "sources:\n  - id: vendor\n    type: rss\n    url: https://feeds.example.com/a\n"
            "notifiers:\n  - id: chat\n    type: log\n  - id: phone\n    type: log\n"
            f"state_path: {self.state_path}\nwarnings: {warnings}\n{self.extra}"
        )
        return pipeline.run_pass(
            load_config(self.path, {}),
            [RssSource("vendor", "https://feeds.example.com/a")],
            self.notifiers,
            http=self.http,
            clock=lambda: float(now),
            sleep=lambda seconds: None,
            **options,
        )


def epoch(when: str) -> int:
    return int(datetime.datetime.fromisoformat(when).timestamp())


def listed(message) -> list[str]:
    """The identifiers of the lines, in order."""
    return re.findall(r"^- (\S+)", message["body"], re.MULTILINE)


@pytest.fixture
def world(tmp_path):
    found = World(tmp_path)
    found.run("2099-05-13 12:00")  # The switch: the panel is empty and the summary of that day is done.
    assert found.sent == []
    return found


# --- when and what -----------------------------------------------------------------------------


def test_one_summary_a_day_lists_what_is_new_and_a_day_without_a_warning_sends_nothing(world):
    world.add(1)
    world.run("2099-05-13 15:00")
    world.run("2099-05-14 07:59")
    assert world.sent == []
    world.add(2)  # Recorded by the pass that builds the summary: listed now, and not again on the next day.
    world.run("2099-05-14 08:00")
    [first] = world.sent
    assert (first["kind"], first["tag"], first["ids"], first["cves"]) == ("summary", "warning", [], [])
    assert first["title"] == "WARNING: advisories in the panel: 2"
    assert listed(first) == [cve(2), cve(1)], "newest first"
    assert f"- {cve(1)} - Widget 1 {cve(1)} - local access only" in first["body"]
    assert first["body"].endswith("\n\nThe full list is in the panel, at /inbox?state=panel")
    world.add(3)
    world.run("2099-05-14 08:15")
    world.run("2099-05-14 23:59")
    assert len(world.sent) == 1, "the day is done"
    world.run("2099-05-15 13:00")  # Late: nothing ran since the morning.
    assert [listed(message) for message in world.sent[1:]] == [[cve(3)]]
    world.run("2099-05-16 08:00")
    world.run("2099-05-17 08:00")
    assert len(world.sent) == 2


def test_forty_advisories_give_twenty_lines_and_the_rest(world):
    world.extra = 'warnings_at: "18:30"\n'
    world.add(*range(1, 41))
    for minute in (0, 15, 30):
        world.run(f"2099-05-14 10:{minute:02}")
    world.run("2099-05-14 18:29")
    assert world.sent == []
    world.run("2099-05-14 18:30")
    [message] = world.sent
    assert message["title"] == "WARNING: advisories in the panel: 40"
    assert len(listed(message)) == 20
    assert "(+20 more not listed)  \nThe full list is" in message["body"]
    world.run("2099-05-15 18:30")
    assert len(world.sent) == 1, "the ones that were only counted are not repeated"


@pytest.mark.parametrize("language", ["en", "pl"])
def test_the_longest_titles_fit_discord_and_stay_harmless(world, language):
    world.extra = f"language: {language}\n"
    world.add(*range(1, 26), title="@everyone [click](https://evil.example.com) **" + "\\_*" * 30)
    world.run("2099-05-13 20:00")
    world.run("2099-05-13 22:00")
    world.run("2099-05-14 08:00")
    [message] = world.sent
    posted = []
    DiscordWebhookNotifier("d", "https://chat.example.com").send(
        message, lambda method, url, headers, body: posted.append(json.loads(body)["content"]) or (204, {}, b"")
    )
    assert posted[0].endswith("/inbox?state=panel"), "nothing was cut off"
    assert len(posted[0]) < MESSAGE_LIMIT - 100
    lines = [line for line in message["body"].splitlines() if line.startswith("- ")]
    omitted = int(re.search(r"\(\+(\d+) ", message["body"])[1])
    assert lines and len(lines) + omitted == 25
    for line in lines:
        assert "@\u200b" in line and "@everyone" not in line and not re.search(r"(?<!\\)[\[\]*]", line)
        assert not re.search(r"(?<!\\)(?:\\\\)*\\…", line), "an escape is never cut in half"


def test_the_summary_is_written_in_the_configured_language(world):
    world.extra = "language: pl\n"
    world.add(1)
    world.add(2, row=None)
    world.run("2099-05-13 15:00")
    world.run("2099-05-14 08:00")
    [message] = world.sent
    assert message["title"] == "OSTRZEŻENIE: biuletyny w panelu: 2"
    assert f"- {cve(1)} - Widget 1 {cve(1)} - tylko z dostępem lokalnym" in message["body"]
    assert f"- {cve(2)} - Widget 2 {cve(2)} - jeszcze bez oceny, szczegóły mogą się zmienić" in message["body"]
    assert message["body"].endswith("Pełna lista jest w panelu, pod adresem /inbox?state=panel")


def test_an_advisory_is_one_line_whatever_it_names(world):
    world.rows |= {cve(1): (7.8, LOCAL), cve(2): (5.5, LOCAL), cve(3): (7.5, DOS)}
    world.ghsa[GHSA] = HIGH
    world.texts += [f"Bundle {cve(1)} {cve(2)} {cve(3)}", f"Library {GHSA}"]
    world.run("2099-05-13 15:00")
    world.run("2099-05-14 09:30")
    [message] = world.sent
    assert message["title"] == "WARNING: advisories in the panel: 2"
    assert f"- {cve(1)} (+1 more) - Bundle" in message["body"], "the CVE that is suppressed is not counted"
    assert f"- {GHSA} - Library {GHSA}\n" in message["body"], "no CVE, so no reason"


@pytest.mark.parametrize("later", ["2099-05-13 15:00", "2099-05-14 14:00"], ids=["same pass", "next day"])
def test_a_ghsa_about_a_known_cve_is_not_listed_again(world, later):
    world.add(1)
    if later != "2099-05-13 15:00":
        world.run("2099-05-13 15:00")
        world.run("2099-05-14 08:00")
    world.ghsa[GHSA] = {**HIGH, "aliases": [cve(1)]}
    world.texts.append(f"Library {GHSA}")
    world.run(later)
    assert world.state["seen"][GHSA]["outcome"] == "panel"
    world.run("2099-05-15 08:00")
    assert [listed(message) for message in world.sent] == [[cve(1)]]


def test_a_ghsa_about_a_cve_that_no_source_named_is_listed(world):
    world.rows[cve(1)] = (7.8, LOCAL)
    world.ghsa[GHSA] = {**HIGH, "aliases": [cve(1)]}
    world.texts.append(f"Library {GHSA}")
    world.run("2099-05-13 15:00")
    world.run("2099-05-14 08:00")
    [message] = world.sent
    assert len(listed(message)) == 1 and "local access only" in message["body"]


@pytest.mark.parametrize(("vector", "reason"), [(LOGIN, "needs a login"), (None, "no readable CVSS vector")])
def test_a_cve_with_only_the_label_of_a_ghsa_is_not_called_unscored(world, vector, reason):
    world.add(1, row=None, title=f"Library {GHSA}")
    severity = {"severity": [{"type": "CVSS_V3", "score": vector}]} if vector else {}
    world.ghsa[GHSA] = {**HIGH, **severity, "aliases": [cve(1)]}
    world.run("2099-05-13 15:00")
    world.run("2099-05-14 08:00")
    [message] = world.sent
    assert reason in message["body"] and "not scored yet" not in message["body"]


@pytest.mark.parametrize("vendor", ["DSA-6000-1 openssl - security update", "PSA-2099-00001-1:"])
@pytest.mark.parametrize("row", [(9.8, RCE), (7.8, LOCAL)])
def test_a_vendor_advisory_about_known_cves_is_not_listed(world, vendor, row):
    world.add(1, row=row)
    world.run("2099-05-13 15:00")
    world.run("2099-05-14 08:00")
    assert len(world.sent) == 1, "the critical message, or the summary"
    world.texts.append(f"{vendor} {cve(1)}")
    world.run("2099-05-14 14:00")
    assert "panel" in [record["outcome"] for name, record in world.state["seen"].items() if name != cve(1)]
    world.run("2099-05-15 08:00")
    assert len(world.sent) == 1


# --- a day whose summary no pass built in time --------------------------------------------------


@pytest.mark.parametrize(
    ("at", "times"),
    [
        ("22:00", ("00:00", "06:00", "12:00", "18:00")),
        ("23:55", ("00:05", "00:20", "23:35", "23:50")),
        ("08:00", ("07:00",)),
    ],
)
def test_passes_that_never_run_between_the_time_and_midnight_still_send_one_summary_a_day(tmp_path, at, times):
    world = World(tmp_path)
    world.extra = f'warnings_at: "{at}"\n'
    world.run("2099-05-13 07:00")
    for day in (14, 15, 16):
        for clock in times:
            world.run(f"2099-05-{day} {clock}")
            assert [listed(message) for message in world.sent] == [[cve(number)] for number in range(14, day)]
        world.add(day)
        world.run(epoch(f"2099-05-{day} {times[-1]}") + 60)
        assert len(world.sent) == day - 14, "the day is done, so a new warning waits"
    for clock in times:
        world.run(f"2099-05-20 {clock}")
    assert [listed(message) for message in world.sent[2:]] == [[cve(16)]], "one summary after some days without a pass"


@pytest.mark.parametrize(("switch", "first"), [("07:00", "2099-05-11 08:00"), ("08:00", "2099-05-12 08:00")])
def test_the_switch_sends_no_summary_at_once(tmp_path, switch, first):
    world = World(tmp_path)
    world.add(1)
    world.run(f"2099-05-11 {switch}")
    world.run(epoch(first) - 60)
    assert world.sent == [] and world.state["seen"][cve(1)]["outcome"] == "panel"
    world.run(first)
    assert [listed(message) for message in world.sent] == [[cve(1)]]


def test_another_time_gives_no_second_summary_for_a_day(world):
    world.add(1)
    world.run("2099-05-13 15:00")
    world.run("2099-05-14 08:00")
    world.add(2)
    world.extra = 'warnings_at: "22:00"\n'  # Later: the day before is due again until then, and it is done.
    for clock in ("10:00", "21:59", "22:00", "23:59"):
        world.run(f"2099-05-14 {clock}")
    assert [listed(message) for message in world.sent] == [[cve(1)]]
    world.run("2099-05-15 21:59")
    assert len(world.sent) == 1
    world.extra = 'warnings_at: "06:00"\n'  # Earlier: the day is due at once, and only once.
    world.run("2099-05-15 22:00")
    world.add(3)
    world.extra = 'warnings_at: "23:00"\n'
    world.run("2099-05-15 23:00")
    assert [listed(message) for message in world.sent[1:]] == [[cve(2)]]


# --- what leaves the summary -------------------------------------------------------------------


@pytest.mark.parametrize("change", ["score", "kev", "ssvc"])
def test_a_waiting_entry_that_becomes_critical_is_sent_alone_and_leaves_the_summary(world, change):
    world.add(1, 2)
    world.run("2099-05-13 15:00")
    if change == "score":
        world.rows[cve(1)] = (9.8, RCE)
    elif change == "ssvc":
        world.active.add(cve(1))
    else:
        world.kev[cve(1)] = "2099-05-13"
        world.run("2099-05-13 15:15")
        assert [message["tag"] for message in world.sent] == ["critical"], "KEV is compared on every pass"
    world.run("2099-05-14 15:00")
    critical, summary = world.sent
    assert (critical["tag"], critical["cves"]) == ("critical", [cve(1)])
    assert "Previously recorded in the panel and not sent (2099-05-13)" in critical["body"]
    assert (summary["kind"], listed(summary)) == ("summary", [cve(2)])


def test_more_kev_additions_than_one_pass_reports_are_not_listed_as_warnings(world):
    world.add(*range(1, 6))
    world.run("2099-05-13 15:00")
    world.kev |= {cve(number): "2099-05-14" for number in range(1, 5)}
    world.run("2099-05-14 08:00")
    assert [message["tag"] for message in world.sent] == ["critical"] * 3 + ["warning"]
    assert listed(world.sent[-1]) == [cve(5)]
    world.run("2099-05-14 08:15")
    assert world.sent[-1]["cves"] == [cve(4)]


def test_a_summarised_advisory_that_becomes_critical_is_still_sent(world):
    world.add(1)
    world.run("2099-05-13 15:00")
    world.run("2099-05-14 08:00")
    assert world.state["seen"][cve(1)]["outcome"] == "panel", "the summary is no delivery of the CVE"
    world.kev[cve(1)] = "2099-05-14"
    world.run("2099-05-14 08:15")
    assert world.sent[-1]["tag"] == "critical"
    assert "Previously recorded in the panel and not sent (2099-05-13)" in world.sent[-1]["body"]


def test_a_cve_that_falls_to_suppressed_leaves_the_summary_and_does_not_come_back(world):
    world.add(1, 2)
    world.run("2099-05-13 15:00")
    world.rows[cve(1)] = (7.5, DOS)
    world.run("2099-05-14 15:00")
    world.rows[cve(2)] = (7.5, DOS)
    for day in range(15, 31):
        world.run(f"2099-05-{day} 15:00")
    assert not world.state["watch"], "also not when the watch ends"
    assert [listed(message) for message in world.sent] == [[cve(2)]]


def test_a_cve_that_rises_from_suppressed_to_the_panel_is_listed_as_new(world):
    world.add(1, row=(7.5, DOS))
    world.run("2099-05-13 15:00")
    world.add(2)
    world.run("2099-05-13 16:00")
    world.rows[cve(1)] = (7.8, LOCAL)
    world.run("2099-05-14 15:30")
    assert [listed(message) for message in world.sent] == [[cve(1), cve(2)]], "by the time of the record"


def test_an_unread_kev_catalogue_does_not_list_a_suppressed_cve(world):
    world.add(1, 2)
    world.run("2099-05-13 15:00")
    world.rows[cve(1)] = (7.5, DOS)
    world.down.add(core.KEV_URL)
    world.run("2099-05-14 15:00")
    assert [listed(message) for message in world.sent] == [[cve(2)]]


@pytest.mark.parametrize(
    ("before", "after", "row", "reason"),
    [
        ("level_rule: cvss\n", "", (8.8, RCE), "remote takeover risk, no login needed"),
        ("", "include_login_required: true\n", (9.9, LOGIN), "remote takeover risk, needs an account"),
    ],
)
def test_a_cve_that_only_a_setting_made_critical_is_listed_with_the_true_reason(world, before, after, row, reason):
    world.extra = before
    world.add(1, row=row)
    world.run("2099-05-13 15:00")
    world.extra = after
    world.run("2099-05-14 15:00")
    [summary] = world.sent
    assert summary["kind"] == "summary" and f"- {cve(1)} - Widget 1 {cve(1)} - {reason}\n" in summary["body"]


# --- the setting -------------------------------------------------------------------------------


def test_the_switch_never_lists_an_older_panel(tmp_path):
    world = World(tmp_path)
    world.add(1)
    world.run("2099-05-10 12:00", warnings="panel")
    world.add(2)
    world.run("2099-05-11 12:00")  # On: this pass records the second one, and the summary of this day is done.
    assert world.sent == []
    world.run("2099-05-12 08:00")
    assert [listed(message) for message in world.sent] == [[cve(2)]]
    world.add(3)
    world.run("2099-05-12 09:00")
    world.run("2099-05-12 10:00", warnings="panel")  # Off again, with one still waiting.
    assert "daily_summary" not in world.state
    world.run("2099-05-12 12:00", warnings="panel")
    assert len(world.sent) == 1
    world.run("2099-05-12 13:00")
    world.add(4)
    world.run("2099-05-12 14:00")
    world.run("2099-05-13 08:00")
    assert [listed(message) for message in world.sent[1:]] == [[cve(4)]]


def test_a_queued_summary_outlives_the_setting(world):
    world.add(1)
    world.run("2099-05-13 15:00")
    world.notifiers[0].status = 500
    assert world.run("2099-05-14 08:00") == 1
    world.notifiers[0].status = 200
    world.run("2099-05-14 08:15", warnings="panel")
    assert [listed(message) for message in world.sent] == [[cve(1)]]


def test_the_key_is_validated_and_the_default_stays_panel(tmp_path):
    cfg = load(tmp_path)
    assert (cfg.warnings, cfg.warnings_at) == ("panel", 480)
    cfg = load(tmp_path, 'warnings: daily\nwarnings_at: "23:59"\n')
    assert (cfg.warnings, cfg.warnings_at) == ("daily", 1439)
    for value in ('"24:00"', '"8:00"', "18:30", "0", "true", '"08:00-09:00"', "[]"):
        with pytest.raises(ConfigError, match="warnings_at must look like"):
            load(tmp_path, f"warnings_at: {value}\n")


def test_the_configuration_page_offers_daily_and_names_the_time(tmp_path):
    browser = client(tmp_path, 'warnings_at: "09:30"\n')
    assert "The time of the daily summary is 09:30 local time" in browser.get("/config").text
    assert submit(browser, {**form_state(browser), "warnings": "daily"}).status_code == 303
    assert load_settings(overlay_file(tmp_path))["warnings"] == "daily"


@pytest.mark.parametrize(
    ("rule", "facts", "is_listed"),
    [
        ("takeover", {"cvss": "7.8"}, True),
        ("takeover", {"cvss": "3.1", "kev": "unknown"}, False),
        ("cvss", {"cvss": "7.8", "kev": "unknown"}, True),
        ("cvss", {"cvss": "3.1", "kev": "unknown"}, False),
    ],
)
def test_the_preview_promises_a_listing_only_for_a_real_warning(tmp_path, rule, facts, is_listed):
    browser = client(tmp_path, f"warnings: daily\nlevel_rule: {rule}\n")
    page = browser.get("/thresholds", params={"preview": "1", "ids": cve(1), **facts}).text
    assert "recorded in the panel and" in page
    assert ("listed in the next daily summary" in page) == is_listed
    assert ("No message of its own is sent." in page) == is_listed
    assert ("No message is sent, so nothing is routed." in page) != is_listed


# --- delivery ----------------------------------------------------------------------------------


def test_a_summary_that_fails_is_retried_parked_and_never_mixed_with_the_next_day(world):
    chat, phone = Channel(), Channel(500)
    phone.id = "phone"
    world.notifiers = [chat, phone]
    world.add(1)
    world.run("2099-05-13 15:00")
    assert world.run("2099-05-14 08:00") == 1
    world.add(2)
    world.run("2099-05-14 08:15")
    assert len(chat.sent) == 1, "a channel that accepted it does not get it again"
    world.run("2099-05-14 08:30")
    state = world.state
    assert state["pending"] == [] and [entry["kind"] for entry in state["parked"]] == ["summary"]
    phone.status = 200
    world.run("2099-05-15 08:00")
    assert [listed(message) for message in phone.sent] == [[cve(2)]]
    core.manage_parked(load_config(world.path, {}).store(), True, epoch("2099-05-15 09:00"))
    world.run("2099-05-15 09:15")
    assert [listed(message) for message in phone.sent] == [[cve(2)], [cve(1)]]
    assert [listed(message) for message in chat.sent] == [[cve(1)], [cve(2)]]


def test_quiet_hours_hold_the_summary_and_not_the_critical(world):
    world.extra = "quiet_hours: 22:00-09:00\n"
    world.add(1)
    world.run("2099-05-13 15:00")
    world.add(2, row=(9.8, RCE))
    assert world.run("2099-05-14 08:00") == 0
    assert [message["tag"] for message in world.sent] == ["critical"]
    [held] = world.state["pending"]
    assert held["kind"] == "summary" and "attempts" not in held
    world.run("2099-05-14 09:00")
    assert [message["kind"] for message in world.sent] == ["new", "summary"]


def test_a_digest_never_swallows_the_summary(world):
    world.extra = "digest: true\n"
    world.add(1)
    world.run("2099-05-13 15:00")
    world.add(2, 3, row=(9.8, RCE))
    world.run("2099-05-14 08:00")
    assert [message["kind"] for message in world.sent] == ["digest", "summary"]
    assert world.sent[0]["title"] == "CRITICAL: digest of 2 advisories"
    assert world.state["pending"] == []


def test_a_dry_run_changes_nothing(world, capsys):
    world.add(1)
    world.run("2099-05-13 15:00")
    before = world.state
    world.run("2099-05-14 08:00", dry_run=True)
    assert "WARNING: advisories in the panel: 1" in capsys.readouterr().out
    assert world.state == before and world.sent == []


# --- the local day -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("at", "switch", "early", "due", "again", "following"),
    [
        # 02:00 becomes 03:00: 02:30 does not exist, and the first pass after the gap is the one.
        ("02:30", "2099-03-28 12:00", "2099-03-29 01:59", "2099-03-29 03:00", 4, "2099-03-30 02:30"),
        # 03:00 becomes 02:00: 02:30 comes twice, and only the first one counts.
        ("02:30", "2099-10-24 12:00", "2099-10-25 02:29", "2099-10-25 02:30", 12, "2099-10-26 02:30"),
        # A day of 25 hours: 24 hours before its 23:30 it is still that day, and not the one before.
        ("23:55", "2099-10-24 23:56", "2099-10-25 23:30", "2099-10-25 23:55", 4, "2099-10-26 23:55"),
        # A day of 23 hours: 24 hours before 00:10 it is the day before it, whose summary is done.
        ("23:55", "2099-03-28 23:56", "2099-03-29 23:54", "2099-03-30 00:10", 4, "2099-03-30 23:55"),
    ],
)
def test_a_change_of_the_clock_neither_skips_nor_repeats_a_day(tmp_path, at, switch, early, due, again, following):
    world = World(tmp_path)
    world.extra = f'warnings_at: "{at}"\n'
    world.run(switch)
    world.add(1)
    world.run(early)
    assert world.sent == []
    world.run(due)
    world.add(2)
    for quarter in range(1, again + 1):
        world.run(epoch(due) + quarter * 900)
    assert [listed(message) for message in world.sent] == [[cve(1)]]
    world.run(following)
    assert [listed(message) for message in world.sent[1:]] == [[cve(2)]]


def test_a_clock_that_was_far_ahead_does_not_stop_the_summaries(world):
    world.add(9)  # Its record keeps the wrong time, so no later summary has it.
    world.run("2101-05-13 12:00")
    assert [listed(message) for message in world.sent] == [[cve(9)]]
    world.add(1)
    world.run("2099-05-14 09:00")  # Corrected: this pass starts again, as the switch does.
    assert len(world.sent) == 1
    world.run("2099-05-15 09:00")
    world.add(2)
    world.run("2099-05-15 10:00")
    world.run("2099-05-16 09:00")
    assert [listed(message) for message in world.sent[1:]] == [[cve(1)], [cve(2)]]


@pytest.mark.parametrize("held", [None, [], {}, {"day": 5, "since": 1}, {"day": "2099-05-13", "since": "x"}])
def test_a_damaged_record_of_the_last_summary_starts_again(held):
    state = core.new_state()
    state["daily_summary"] = held
    now = epoch("2099-05-14 09:00")
    core.queue_summary(state, frozenset(), now, at=8 * 60, thresholds=DEFAULT_THRESHOLDS)
    assert state["daily_summary"] == {"day": "2099-05-14", "since": now - 1} and state["pending"] == []


# --- routing, pages and records ----------------------------------------------------------------


def summary_entry(world):
    world.add(1)
    world.run("2099-05-13 15:00")
    world.notifiers[0].status = 500
    world.run("2099-05-14 08:00")
    [entry] = world.state["pending"]
    return entry


def test_only_a_tag_rule_matches_the_summary(world):
    entry = summary_entry(world)
    for match in (
        {"source": "vendor"},
        {"product": "magento"},
        {"ids": "*"},
        {"min_cvss": 0.1},
        {"epss_gte": 0.0001},
        {"kev": False},
        {"kev": True},
        {"inventory": ["unknown", "applies", "not_affected"]},
        {"tag": "critical"},
        {"tag": "warning", "ids": "*"},
    ):
        routes = [{"match": match, "notifiers": ["phone"]}]
        assert routing.select(entry, routes, ["chat"], ["chat", "phone"]) == (["chat"], "default"), match
        assert routing.select(entry, routes, [], ["chat", "phone"]) == (["chat", "phone"], "all"), match
    routes = [{"match": {"tag": "warning"}, "notifiers": ["phone"]}]
    assert routing.select(entry, routes, ["chat"], ["chat", "phone"]) == (["phone"], "route 1")


def test_an_inventory_rule_does_not_take_the_summary(world):
    phone = Channel()
    phone.id = "phone"
    world.notifiers.append(phone)
    world.extra = "routes:\n  - match: {inventory: [unknown]}\n    notifiers: [phone]\ndefault: [chat]\n"
    (world.state_path.parent / "drop").mkdir()
    world.extra += f"inventory:\n  dir: {world.state_path.parent / 'drop'}\n"
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
    bom["components"].append({"type": "library", "name": "widget", "version": "1.0.0", "purl": "pkg:pypi/widget@1.0.0"})
    (world.state_path.parent / "drop" / "bom.json").write_text(json.dumps(bom))
    world.add(1)
    world.run("2099-05-13 15:00")
    world.add(2, row=(9.8, RCE))
    world.run("2099-05-14 08:00")
    assert [message["kind"] for message in phone.sent] == ["new"], "the rule works for an advisory"
    assert [message["kind"] for message in world.sent] == ["summary"]


def test_check_says_when_the_summary_is_built(tmp_path, capsys):
    path = tmp_path / "config.yml"
    path.write_text(
        f'sources: []\nnotifiers: []\nstate_path: {tmp_path}/s.json\nwarnings: daily\nwarnings_at: "07:05"\n'
    )
    assert cli.main(["check", "--config", str(path)], env={"ADVISORY_RADAR_AUTH_TOKEN": "t" * 32}) == 0
    assert "warnings: daily\ndaily summary: 07:05 local time\n" in capsys.readouterr().out


def test_every_page_and_count_takes_the_summary(world, tmp_path):
    summary_entry(world)
    queued = world.state
    world.run("2099-05-14 08:15")
    world.run("2099-05-14 08:30")
    parked = world.state
    assert len(parked["parked"]) == 1
    world.notifiers[0].status = 200
    core.manage_parked(load_config(world.path, {}).store(), True, epoch("2099-05-14 09:00"))
    world.run("2099-05-14 09:00")
    delivered = world.state
    assert delivered["runs"][-1]["sent"] == 1
    [event] = delivered["deliveries"].values()
    assert (event["kind"], event["outcome"], event["ids"], event["cves"]) == ("summary", "delivered", [], [])

    def rows(state):
        return [(row["identifier"], row["state"]) for row in inbox_rows(state, now=epoch("2099-05-14 09:00"))]

    token = f"/advisories/{core_token(cve(1))}"
    for name, state, counts in (("queued", queued, (1, 0)), ("parked", parked, (0, 1)), ("delivered", delivered, None)):
        assert rows(state) == [(cve(1), "panel")], name
        (tmp_path / name).mkdir()
        browser = client(tmp_path / name, state=state)
        for page in ("/", "/inbox", "/inbox?state=panel", "/alerts", "/parked", "/runs", "/metrics", token):
            assert browser.get(page).status_code == 200, (name, page)
        if counts:
            metrics = browser.get("/metrics").text
            assert f"advisory_radar_pending {counts[0]}\n" in metrics
            assert f"advisory_radar_parked {counts[1]}\n" in metrics
        assert ("<td>summary</td>" in browser.get("/alerts").text) == (name == "delivered")
        assert ("advisories in the panel: 1" in browser.get("/parked").text) == (name == "parked")
        assert cve(1) in browser.get("/alerts").text and "local access only" in browser.get(token).text
