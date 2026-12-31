"""What a pass records is what an operator reads.

``test_ui`` and ``test_web`` start from a state document built by hand, so a producer that stops writing a field
the pages read breaks none of them. These tests start from the producer instead: the real pass runs over a fake
feed (items parsed by the real RSS reader), stubbed enrichment services and a channel that refuses one message,
and then the signed-in web client reads the pages an operator reads.

Each test pins one link between what the pass wrote and what a page shows, and reads a row, a cell or a fact. A
word anywhere in the page proves nothing: the filter forms echo the query back, so a source id or an alias would
"appear" on a result that is empty.
"""

from __future__ import annotations

import html
import json
import re
import urllib.parse
from collections import defaultdict
from collections.abc import Iterable
from email.utils import formatdate

import pytest
from fastapi.testclient import TestClient

from advisory_radar import adobe, core, pipeline
from advisory_radar.config import load_config
from advisory_radar.sources import RssSource
from advisory_radar.state import save_state
from advisory_radar.web import create_app
from test_pipeline import WindowSource
from test_ui import DAY, INBOX_ROW_RE, NOW, TOKEN, RecordingNotifier, page_ids, sign_in

SOURCE_ID = "vendor-feed"
CHANNEL = "ops"
FEED_URL = "https://feeds.example.com/advisories.xml"
#: The advisory the channel accepts as a warning and, a day later, as an escalation.
CVE_A = "CVE-2026-31001"
#: Its alias. Only the item's description names it: the title does not, so the recorded identifiers are the one
#: route to it, and a text search that finds it has found the record the pass wrote.
GHSA_A = "GHSA-q3x7-9mwv-p2hc"
HEADING_A = "Parser library security update"
#: The advisory the channel keeps refusing until the pass parks it.
CVE_B = "CVE-2026-31002"
HEADING_B = "Network daemon security update"
#: The low-severity advisory the pass suppresses without sending a message.
CVE_LOW = "CVE-2026-31003"
HEADING_LOW = "Docs generator minor update"
#: The unscored advisory whose severity is unknown (sent as a warning, never 0 or critical).
CVE_UNKNOWN = "CVE-2026-31004"
HEADING_UNKNOWN = "Unscored helper advisory"
#: Adobe Commerce bulletins for the Adobe producer-to-UI test.
APSB_SEED = "APSB26-01"
APSB_NEW = "APSB26-02"
CVE_ADOBE = "CVE-2026-32001"
#: Legacy state identifiers for the backwards-compatibility test.
CVE_LEGACY_SEEN = "CVE-2025-90001"
CVE_LEGACY_PARKED = "CVE-2025-90002"
#: The dash the pages print in a cell that has no value. Written as an escape so this file holds no dash.
NO_VALUE = "\u2014"

CONFIG = """\
sources:
  - id: {source}
    type: rss
    url: {url}
notifiers:
  - id: {channel}
    type: webhook
    url: https://hooks.example.com/advisories
state_path: {state}
warnings: immediately
"""

FEED = f"""<?xml version="1.0"?><rss version="2.0"><channel><title>Vendor advisories</title>
<link>https://feeds.example.com/</link>
<item><title>{HEADING_A}</title><link>https://vendor.example.com/advisories/parser</link>
<guid>parser-1</guid><description>Fixes {CVE_A}, which GitHub tracks as {GHSA_A}.</description>
<pubDate>{formatdate(NOW - 7200, usegmt=True)}</pubDate></item>
<item><title>{HEADING_B}</title><link>https://vendor.example.com/advisories/daemon</link>
<guid>daemon-1</guid><description>Fixes {CVE_B}.</description>
<pubDate>{formatdate(NOW - 3600, usegmt=True)}</pubDate></item>
</channel></rss>""".encode()


class Upstream:
    """The enrichment services a pass calls, answered from fixed documents: CVE.org, EPSS, OSV and CISA KEV.

    Every CVE is a medium score with a low EPSS, so a message is a warning until the catalogue lists its CVE. The
    catalogue always lists a decoy, because an empty one is refused as unusable.
    """

    def __init__(self) -> None:
        self.kev = {"CVE-2020-0001"}

    def __call__(self, method, url, headers, payload):
        parts = urllib.parse.urlsplit(url)
        if parts.hostname == "cveawg.mitre.org":
            cve = parts.path.rsplit("/", 1)[-1]
            metric = {"baseScore": 6.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}
            document = {
                "cveMetadata": {"cveId": cve, "state": "PUBLISHED"},
                "containers": {"cna": {"metrics": [{"cvssV3_1": metric}]}},
            }
        elif parts.hostname == "api.first.org":
            requested = urllib.parse.parse_qs(parts.query)["cve"][0].split(",")
            document = {"data": [{"cve": cve, "epss": "0.01", "percentile": "0.40"} for cve in requested]}
        elif parts.hostname == "api.osv.dev":
            document = {"id": GHSA_A, "aliases": [CVE_A], "database_specific": {"severity": "MODERATE"}}
        elif parts.hostname == "www.cisa.gov":
            document = {"catalogVersion": "1", "vulnerabilities": [{"cveID": cve} for cve in sorted(self.kev)]}
        else:
            raise AssertionError(f"unexpected request {method} {url}")
        return 200, {}, json.dumps(document).encode()


class Channel(RecordingNotifier):
    """A channel that answers 503 to a message naming a refused identifier and 200 to every other."""

    def __init__(self, notifier_id: str, refuse: Iterable[str]) -> None:
        super().__init__(notifier_id)
        self.refuse = frozenset(refuse)

    def send(self, entry, http) -> int:
        self.status = 503 if self.refuse.intersection(entry["ids"]) else 200
        return super().send(entry, http)


def read_feed(body: bytes):
    """The items the real RSS source reads from ``body``: parsed from a feed, not built by hand."""
    source = RssSource(SOURCE_ID, FEED_URL)
    return source.fetch(lambda method, url, headers, payload: (200, {}, body), {}).items


@pytest.fixture
def operator(tmp_path):
    """A signed-in web client over the state four real passes left behind.

    1. ``NOW``: the feed carries two advisories. The channel takes the first, a warning that names a CVE and its
       GHSA alias, and refuses the second.
    2. and 3. Ten and twenty minutes on: the refused message is offered again and refused again. The third
       refusal parks it.
    4. A day later: CISA lists the first CVE, so the daily re-score escalates it and the channel takes the
       escalation.

    The feed lists neither advisory after the first pass, as a feed that rotates its items does. Everything
    later comes from the queue and the re-score, so a page can show an identifier only if the first pass
    recorded it: a second read of the feed cannot repair what the first pass lost.
    """
    config = tmp_path / "config.yml"
    config.write_text(
        CONFIG.format(source=SOURCE_ID, url=FEED_URL, channel=CHANNEL, state=tmp_path / "state.json"),
    )
    cfg = load_config(config, {})
    channel = Channel(CHANNEL, refuse=[CVE_B])
    upstream = Upstream()

    def run(at: int, window=()) -> None:
        source = WindowSource(SOURCE_ID, window, host="feeds.example.com")
        pipeline.run_pass(cfg, [source], [channel], http=upstream, clock=lambda: float(at), sleep=lambda seconds: None)

    run(NOW, read_feed(FEED))
    run(NOW + 600)
    run(NOW + 1200)
    upstream.kev.add(CVE_A)
    later = NOW + DAY + 3600
    run(later)
    # The scenario is the producer's to keep; a change that breaks it should fail here and not at a page.
    assert [(message["kind"], message["tag"], tuple(sorted(message["ids"]))) for message in channel.sent] == [
        ("new", "warning", (CVE_A, GHSA_A)),
        ("new", "warning", (CVE_B,)),
        ("new", "warning", (CVE_B,)),
        ("new", "warning", (CVE_B,)),
        ("escalation", "critical", (CVE_A,)),
    ]
    client = TestClient(create_app(cfg, {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}, clock=lambda: float(later)))
    sign_in(client)
    return client


# --- reading a page ----------------------------------------------------------------------------

TAGS = re.compile(r"<[^>]*>")
ROW = re.compile(r"<tr>(.*?)</tr>", re.S)
CELL = re.compile(r"<td[^>]*>(.*?)</td>", re.S)
FACT = re.compile(r"<div><dt>([^<]*)</dt><dd>(.*?)</dd></div>", re.S)


def words(markup: str) -> str:
    """What a reader sees in a piece of markup: the tags gone, the entities decoded, the spaces collapsed."""
    return " ".join(html.unescape(TAGS.sub(" ", markup)).split())


def body_rows(markup: str) -> list[list[str]]:
    """The cells of every table row in ``markup`` that has cells, as words. A header row has none."""
    return [[words(cell) for cell in CELL.findall(row)] for row in ROW.findall(markup) if "<td" in row]


def facts(page: str) -> defaultdict[str, str]:
    """The name and value of each fact on an advisory page, as words. A fact the page lacks reads as empty."""
    return defaultdict(str, {name: words(value) for name, value in FACT.findall(page)})


def section(page: str, heading: str) -> str:
    """The markup after ``<h2>heading</h2>``, or nothing when the page has no such section."""
    return page.partition(f"<h2>{heading}</h2>")[2]


def alert_table(page: str) -> str:
    """The seen identifiers of /alerts. "Recent notifications" below them is a second table of the same markup."""
    return page.partition("<h2>Recent notifications</h2>")[0]


def events(markup: str) -> list[list[str]]:
    """The delivery events a section lists: kind, outcome, tag, identifiers, accepted by and source id."""
    return [row[1:] for row in body_rows(markup)]


def link_to(page: str, identifier: str) -> str:
    """The link the page renders for ``identifier``: what an operator clicks, not a token the test computes."""
    found = re.findall(rf"<a href='(/advisories/[^']*)'>{re.escape(identifier)}</a>", page)
    assert found, f"the page links no advisory for {identifier}"
    return found[0]


# --- the configured source id ------------------------------------------------------------------


def test_the_configured_source_id_filters_the_delivered_alerts(operator):
    page = operator.get("/alerts", params={"source": SOURCE_ID}).text
    assert sorted(page_ids(alert_table(page))) == [CVE_A, GHSA_A]
    # The id is what the filter addresses: another id, or the advisory heading the pass also recorded, selects nothing.
    for wrong in ("other-feed", HEADING_A):
        selected = page_ids(alert_table(operator.get("/alerts", params={"source": wrong}).text))
        assert selected == [], f"source={wrong!r} selected {selected}"


def test_a_parked_message_keeps_the_configured_source_id(operator):
    page = operator.get("/inbox", params={"state": "parked", "source": SOURCE_ID}).text
    assert INBOX_ROW_RE.findall(page) == [CVE_B]
    # The advisory carries the id too: it is on the record, not only in the filter. The link comes from the
    # unfiltered list, so this check does not depend on the one above.
    parked = operator.get("/inbox", params={"state": "parked"}).text
    assert facts(operator.get(link_to(parked, CVE_B)).text)["Source id"] == SOURCE_ID


# --- the alias ---------------------------------------------------------------------------------


def test_an_alias_recorded_by_the_pass_is_found_by_text(operator):
    page = operator.get("/alerts", params={"q": GHSA_A}).text
    assert page_ids(alert_table(page)) == [GHSA_A]


def test_the_alias_opens_an_advisory_that_names_both_identifiers(operator):
    page = operator.get("/alerts", params={"q": GHSA_A}).text
    advisory = operator.get(link_to(page, GHSA_A))
    assert advisory.status_code == 200
    assert sorted(facts(advisory.text)["Identifiers"].split(", ")) == [CVE_A, GHSA_A]


# --- a warning, then its escalation ------------------------------------------------------------


def test_an_escalation_is_kept_beside_the_first_event(operator):
    escalation = ["escalation", "delivered", "critical", CVE_A, CHANNEL, NO_VALUE]
    page = operator.get("/alerts", params={"q": CVE_A}).text
    advisory = operator.get(link_to(page, CVE_A)).text
    # The first event is still what the advisory's own record says: the escalation did not overwrite it.
    first = facts(advisory)
    assert (first["Tag"], first["Message kind"], first["Source id"]) == ("warning", "new", SOURCE_ID)
    # The escalation is a second event, listed beside it on the advisory page and in the general history.
    assert events(section(advisory, "Notifications")) == [escalation]
    assert events(section(page, "Recent notifications")) == [escalation]
    # The inbox row carries the new level and still remembers the warning.
    inbox = body_rows(operator.get("/inbox", params={"q": CVE_A}).text)
    assert [(row[1].split()[0], row[2]) for row in inbox] == [("delivered", "critical")]
    assert "Also: delivered warning" in inbox[0][0]


# --- delivered and parked ----------------------------------------------------------------------


def test_a_delivered_advisory_renders_as_delivered(operator):
    alerts = operator.get("/alerts", params={"outcome": "delivered"}).text
    assert sorted(page_ids(alert_table(alerts))) == [CVE_A, GHSA_A]
    inbox = body_rows(operator.get("/inbox", params={"state": "delivered"}).text)
    states = {row[0].split()[0]: row[1].split()[0] for row in inbox}
    assert states == {CVE_A: "delivered", GHSA_A: "delivered"}


def test_a_message_the_channel_kept_refusing_is_parked(operator):
    parked = body_rows(operator.get("/parked").text)
    assert [(row[0], row[2]) for row in parked] == [("warning", CVE_B)]
    assert HEADING_B in parked[0][1]
    inbox = operator.get("/inbox", params={"state": "parked"}).text
    assert [(row[0].split()[0], row[1].split()[0]) for row in body_rows(inbox)] == [(CVE_B, "parked")]
    shown = facts(operator.get(link_to(inbox, CVE_B)).text)
    assert (shown["State"], shown["Delivery attempts"]) == ("parked", "3 (last HTTP 503)")
    # A refused message is owed, not delivered: it is no alert yet.
    assert CVE_B not in page_ids(alert_table(operator.get("/alerts").text))


# --- Adobe Commerce bulletins ------------------------------------------------------------------


class AdobeUpstream(Upstream):
    """``Upstream`` plus Adobe Commerce's CaaS list and one synthetic bulletin detail page."""

    def __init__(self) -> None:
        super().__init__()
        self.bulletins = [APSB_SEED]

    def __call__(self, method, url, headers, payload):
        if url == adobe.CAAS_URL:
            cards = [
                {
                    "contentArea": {
                        "detailText": adobe.COMMERCE_MNEMONIC,
                        "title": apsb,
                        "description": "Priority 2",
                        "url": f"https://helpx.example.com/{apsb.lower()}.html",
                    },
                    "search": {"search": CVE_ADOBE if apsb == APSB_NEW else ""},
                }
                for apsb in self.bulletins
            ]
            return 200, {}, json.dumps({"cards": cards}).encode()
        if url == adobe.detail_url(APSB_NEW):
            page = (
                '<div class="accordion">'
                f"<div><p>{CVE_ADOBE}</p></div>"
                "<div><p>Severity: Important</p>"
                "<p>Authentication required to exploit? Yes</p>"
                "<p>CVSS Base Score: 7.5</p></div>"
                "</div>"
                '<div class="table"><div><div>Product</div><div>Version</div></div>'
                "<div><div>Adobe Commerce</div><div>2.4.8-p9</div></div></div>"
                '<div class="table"><div><div>Product</div><div>Updated Version</div></div>'
                "<div><div>Adobe Commerce</div><div>2.4.8-p10</div></div></div>"
            ).encode()
            return 200, {}, page
        return super().__call__(method, url, headers, payload)


def test_adobe_bulletin_and_kev_followup_render_across_ui(tmp_path):
    config = tmp_path / "config.yml"
    config.write_text(
        CONFIG.format(source=SOURCE_ID, url=FEED_URL, channel=CHANNEL, state=tmp_path / "state.json")
        + "adobe_commerce: true\n"
    )
    cfg = load_config(config, {})
    channel = Channel(CHANNEL, refuse=())
    upstream = AdobeUpstream()

    def run(at: int) -> None:
        source = WindowSource(SOURCE_ID, (), host="feeds.example.com")
        pipeline.run_pass(cfg, [source], [channel], http=upstream, clock=lambda: float(at), sleep=lambda seconds: None)

    run(NOW)
    upstream.bulletins.append(APSB_NEW)
    run(NOW + 600)
    upstream.kev.add(CVE_ADOBE)
    later = NOW + 1200
    run(later)
    assert [(message["kind"], message["tag"], tuple(sorted(message["ids"]))) for message in channel.sent] == [
        ("adobe", "warning", (APSB_NEW,)),
        ("adobe-kev", "critical", (APSB_NEW,)),
    ]

    client = TestClient(create_app(cfg, {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}, clock=lambda: float(later)))
    sign_in(client)
    adobe_new = ["adobe", "delivered", "warning", APSB_NEW, CHANNEL, "adobe-commerce"]
    adobe_kev = ["adobe-kev", "delivered", "critical", APSB_NEW, CHANNEL, "adobe-commerce"]

    alerts = client.get("/alerts").text
    assert APSB_NEW not in page_ids(alert_table(alerts))
    recent = section(alerts, "Recent notifications")
    assert events(recent) == [adobe_kev, adobe_new]

    inbox = body_rows(client.get("/inbox", params={"q": APSB_NEW}).text)
    assert [(row[0].split()[0], row[1].split()[0], row[2]) for row in inbox] == [(APSB_NEW, "delivered", "critical")]
    assert "Also: delivered warning" in inbox[0][0]

    advisory = client.get(link_to(recent, APSB_NEW))
    assert advisory.status_code == 200
    shown = facts(advisory.text)
    assert (
        shown["Identifier"],
        shown["Outcome"],
        shown["Tag"],
        shown["Message kind"],
        shown["Source id"],
        shown["Accepted by"],
        shown["Identifiers"],
    ) == (APSB_NEW, "delivered", "critical", "adobe-kev", "adobe-commerce", CHANNEL, APSB_NEW)
    assert events(section(advisory.text, "Notifications")) == [adobe_kev, adobe_new]


# --- suppressed and unknown-severity evidence --------------------------------------------------


class MixedSeverityUpstream(Upstream):
    """``Upstream`` answering low severity for ``CVE_LOW`` and no score for ``CVE_UNKNOWN``."""

    def __call__(self, method, url, headers, payload):
        parts = urllib.parse.urlsplit(url)
        if parts.hostname == "cveawg.mitre.org":
            cve = parts.path.rsplit("/", 1)[-1]
            if cve == CVE_LOW:
                metric = {"baseScore": 2.5, "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}
                metrics = [{"cvssV3_1": metric}]
            elif cve == CVE_UNKNOWN:
                metrics = []
            else:
                return super().__call__(method, url, headers, payload)
            document = {
                "cveMetadata": {"cveId": cve, "state": "PUBLISHED"},
                "containers": {"cna": {"metrics": metrics}},
            }
            return 200, {}, json.dumps(document).encode()
        if parts.hostname == "services.nvd.nist.gov":
            cve = urllib.parse.parse_qs(parts.query)["cveId"][0]
            document = {"vulnerabilities": [{"cve": {"id": cve, "metrics": {}}}]}
            return 200, {}, json.dumps(document).encode()
        if parts.hostname == "api.first.org":
            requested = urllib.parse.parse_qs(parts.query)["cve"][0].split(",")
            rows = [
                {"cve": cve, "epss": "0.005" if cve == CVE_LOW else "0.01", "percentile": "0.20"}
                for cve in requested
                if cve != CVE_UNKNOWN
            ]
            return 200, {}, json.dumps({"data": rows}).encode()
        return super().__call__(method, url, headers, payload)


def test_suppressed_and_unknown_severity_stay_explicit(tmp_path):
    feed = f"""<?xml version="1.0"?><rss version="2.0"><channel><title>Vendor advisories</title>
<link>https://feeds.example.com/</link>
<item><title>{HEADING_LOW}</title><link>https://vendor.example.com/advisories/low</link>
<guid>low-1</guid><description>Fixes {CVE_LOW}.</description>
<pubDate>{formatdate(NOW - 7200, usegmt=True)}</pubDate></item>
<item><title>{HEADING_UNKNOWN}</title><link>https://vendor.example.com/advisories/unknown</link>
<guid>unknown-1</guid><description>Fixes {CVE_UNKNOWN}.</description>
<pubDate>{formatdate(NOW - 3600, usegmt=True)}</pubDate></item>
</channel></rss>""".encode()

    config = tmp_path / "config.yml"
    config.write_text(CONFIG.format(source=SOURCE_ID, url=FEED_URL, channel=CHANNEL, state=tmp_path / "state.json"))
    cfg = load_config(config, {})
    channel = Channel(CHANNEL, refuse=())
    source = WindowSource(SOURCE_ID, read_feed(feed), host="feeds.example.com")
    pipeline.run_pass(
        cfg, [source], [channel], http=MixedSeverityUpstream(), clock=lambda: float(NOW), sleep=lambda seconds: None
    )
    assert [(message["kind"], message["tag"], tuple(sorted(message["ids"]))) for message in channel.sent] == [
        ("new", "warning", (CVE_UNKNOWN,))
    ]

    client = TestClient(create_app(cfg, {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}, clock=lambda: float(NOW)))
    sign_in(client)

    suppressed_alerts = client.get("/alerts", params={"outcome": "suppressed"}).text
    assert page_ids(alert_table(suppressed_alerts)) == [CVE_LOW]
    assert [row[:5] for row in body_rows(alert_table(suppressed_alerts))] == [
        [CVE_LOW, NO_VALUE, NO_VALUE, NO_VALUE, "suppressed"]
    ]
    assert page_ids(alert_table(client.get("/alerts", params={"outcome": "delivered"}).text)) == [CVE_UNKNOWN]
    assert page_ids(alert_table(client.get("/alerts", params={"tag": "critical"}).text)) == []

    suppressed_inbox = body_rows(client.get("/inbox", params={"state": "suppressed"}).text)
    assert [(row[0].split()[0], row[1].split()[0], row[2]) for row in suppressed_inbox] == [
        (CVE_LOW, "suppressed", NO_VALUE)
    ]

    low_page = client.get(link_to(alert_table(suppressed_alerts), CVE_LOW)).text
    low_body = low_page.partition("<main")[2]
    assert facts(low_body)["Outcome"] == "suppressed"
    assert facts(low_body)["Tag"] == ""
    assert "not recorded" in low_body and "no message was delivered" in low_body
    assert "CVEs and levels" not in low_body
    assert "critical" not in words(low_body).lower()
    assert "2.5" in words(low_body)

    delivered_alerts = alert_table(client.get("/alerts", params={"outcome": "delivered"}).text)
    unknown_row = body_rows(delivered_alerts)[0]
    assert (unknown_row[0], unknown_row[1], unknown_row[2], unknown_row[4]) == (
        CVE_UNKNOWN,
        "warning",
        SOURCE_ID,
        "delivered",
    )
    assert HEADING_UNKNOWN in unknown_row[3]
    unknown_page = client.get(link_to(delivered_alerts, CVE_UNKNOWN)).text
    assert (facts(unknown_page)["Outcome"], facts(unknown_page)["Tag"]) == ("delivered", "warning")
    assert body_rows(section(unknown_page, "CVEs and levels")) == [[CVE_UNKNOWN, "warning", "unscored"]]


# --- legacy-state compatibility ----------------------------------------------------------------


def test_legacy_state_entries_survive_pass_and_render_cleanly(tmp_path):
    state_path = tmp_path / "state.json"
    state = core.new_state()
    state["seen"][CVE_LEGACY_SEEN] = {"at": NOW - 7200, "outcome": "delivered"}
    state["parked"] = [
        {
            "kind": "new",
            "tag": "warning",
            "title": f"WARNING: {CVE_LEGACY_PARKED} legacy item",
            "body": "BODY-MARKER: legacy body must not render",
            "ids": [CVE_LEGACY_PARKED],
            "source": "Legacy Vendor Feed",
            "link": f"https://vendor.example.com/advisories/{CVE_LEGACY_PARKED}",
            "attempts": 3,
            "first_attempt_at": NOW - 3600,
            "parked_at": NOW - 1800,
            "last_status": 502,
        }
    ]
    save_state(state_path, state)

    config = tmp_path / "config.yml"
    config.write_text(CONFIG.format(source=SOURCE_ID, url=FEED_URL, channel=CHANNEL, state=state_path))
    cfg = load_config(config, {})
    source = WindowSource(SOURCE_ID, (), host="feeds.example.com")
    pipeline.run_pass(cfg, [source], [], http=Upstream(), clock=lambda: float(NOW), sleep=lambda seconds: None)

    client = TestClient(create_app(cfg, {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}, clock=lambda: float(NOW)))
    sign_in(client)

    alerts = client.get("/alerts")
    assert alerts.status_code == 200
    assert [row[:5] for row in body_rows(alert_table(alerts.text))] == [
        [CVE_LEGACY_SEEN, NO_VALUE, NO_VALUE, NO_VALUE, "delivered"]
    ]
    assert page_ids(alert_table(client.get("/alerts", params={"source": SOURCE_ID}).text)) == []

    legacy_seen_page = client.get(link_to(alert_table(alerts.text), CVE_LEGACY_SEEN))
    assert legacy_seen_page.status_code == 200
    legacy_seen_body = legacy_seen_page.text.partition("<main")[2]
    assert facts(legacy_seen_body)["Outcome"] == "delivered"
    assert "not recorded" in legacy_seen_body and "older version" in legacy_seen_body
    assert "CVEs and levels" not in legacy_seen_body
    assert "critical" not in words(legacy_seen_body).lower()

    parked_page = client.get("/parked")
    assert parked_page.status_code == 200
    assert [(row[0], row[2]) for row in body_rows(parked_page.text)] == [("warning", CVE_LEGACY_PARKED)]

    inbox_parked = client.get("/inbox", params={"state": "parked"})
    assert inbox_parked.status_code == 200
    assert [(row[0].split()[0], row[1].split()[0]) for row in body_rows(inbox_parked.text)] == [
        (CVE_LEGACY_PARKED, "parked")
    ]

    legacy_parked_page = client.get(link_to(inbox_parked.text, CVE_LEGACY_PARKED))
    assert legacy_parked_page.status_code == 200
    shown = facts(legacy_parked_page.text)
    assert (shown["State"], shown["Source id"], shown["Delivery attempts"]) == (
        "parked",
        "not recorded",
        "3 (last HTTP 502)",
    )
    assert "BODY-MARKER" not in legacy_parked_page.text
