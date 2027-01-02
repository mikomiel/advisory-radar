"""The list pages, the advisory page, per-entry queue actions and the routes form.

Behaviour, not markup: the filters are requested through the URL a browser would send, pagination is
followed through the links the page renders, and the mutations are asserted against the state file.
"""

from __future__ import annotations

import base64
import html
import importlib.util
import json
import logging
import re
import sys
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from advisory_radar import core, products
from advisory_radar.config import DEFAULT_THRESHOLDS, ConfigError, load_config
from advisory_radar.delivery import QuietHours
from advisory_radar.http import RedactFilter
from advisory_radar.runtime import Runtime
from advisory_radar.settings import load_settings, load_settings_document, save_settings, settings_path
from advisory_radar.state import load_state_document, save_state, serialize_json, state_lock
from advisory_radar.storage import JsonStore
from advisory_radar.web import _advisory_token, _inbox_also, _parked_digest, create_app, inbox_rows

LOG = logging.getLogger("advisory_radar")
NOW = 1792600000  # 2026-10-21 16:26:40 UTC
DAY = 86400
#: 2026-10-21 00:00:00 UTC and the two midnights around it, for the inclusive day-range tests.
DAY_START = NOW - (16 * 3600 + 26 * 60 + 40)
TOKEN = "secret-token-0123456789abcdef"
CSRF_RE = re.compile(r'name="csrf" value="([0-9a-f]{64})"')
FINGERPRINT_RE = re.compile(r"name='fingerprint' value='([0-9a-f]{64})'")
REVISION_RE = re.compile(r"name='revision' value='(\d+)'")
ADVISORY_LINK_RE = re.compile(r"<td><a href='/advisories/[^']*'>([^<]+)</a></td>")
#: The identifier a rendered inbox row is about; related links are not rows and must never be counted.
#: A carried row may render its identifier as an external link or as plain text, so both forms are read.
INBOX_ROW_RE = re.compile(r"<tr><td class='nowrap'>(?:<a [^>]*>)?([^<]+)")
PAGER_RE = re.compile(r"href='(/alerts\?[^']*)'")
ROUTES_CONFIG = """\
sources: []
notifiers:
  - id: ops
    type: ntfy
    url: ${OPS_HOOK}
    topic: advisories
  - id: phone
    type: ntfy
    url: ${PHONE_HOOK}
    topic: alerts
routes:
  - match: {tag: critical}
    notifiers: [phone]
default: [ops]
"""
CHANNEL_ENV = {
    "OPS_HOOK": "https://ntfy.example.net/OPS-SECRET",
    "PHONE_HOOK": "https://ntfy.example.net/PHONE-SECRET",
}


@pytest.fixture(autouse=True)
def _detach_log_redaction():
    """A runtime installs a log filter; one test's secrets must not redact the next test's output."""
    yield
    for installed in list(LOG.filters):
        if isinstance(installed, RedactFilter):
            LOG.removeFilter(installed)


# --- helpers -----------------------------------------------------------------------------------


def make_client(
    tmp_path: Path,
    *,
    body: str = "sources: []\nnotifiers: []\n",
    state: dict | None = None,
    environment: dict[str, str] | None = None,
    clock: int = NOW,
    storage: str = "",
):
    """A signed-out client over a real Runtime, the token, and the runtime itself."""
    cfg_path = tmp_path / "config.yml"
    config = f"{body}\nstate_path: {tmp_path / 'state.json'}\n"
    if storage:
        config += f"storage: {storage}\n"
    cfg_path.write_text(config)
    env = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, **(environment or {})}
    runtime = Runtime.build(cfg_path, env, clock=lambda: float(clock))
    runtime.cfg.store().save(state if state is not None else core.new_state())
    client = TestClient(create_app(runtime, env, clock=lambda: float(clock)))
    return client, TOKEN, runtime


def sign_in(client: TestClient, token: str = TOKEN) -> str:
    """Log in and return the CSRF token every authenticated page carries."""
    response = client.post("/login", data={"token": token}, follow_redirects=False)
    assert response.status_code == 303
    client.cookies.set("advisory_radar_session", response.cookies.get("advisory_radar_session"))
    page = client.get("/")
    match = CSRF_RE.search(page.text)
    assert match, "an authenticated page must carry a form token"
    return match.group(1)


def config_form(client: TestClient, token: str = TOKEN) -> tuple[str, str]:
    """Log in and return the form token and the configuration fingerprint /config rendered."""
    csrf = sign_in(client, token)
    page = client.get("/config").text
    match = FINGERPRINT_RE.search(page)
    assert match, "every settings form must carry the configuration fingerprint"
    return csrf, match.group(1)


def config_write_forms(page: str) -> dict[str, str]:
    """The action -> body of every settings-overlay POST form /config renders."""
    return dict(re.findall(r'<form method="post" action="(/config/[^"]*)">(.*?)</form>', page, re.S))


def overlay_form(client: TestClient, token: str = TOKEN) -> tuple[str, str, int]:
    """Log in and return the form token, the fingerprint and the overlay revision /config rendered.

    Every write form is checked on its own: one shared hidden-input string is easy to leave off one form, and
    a form without the revision would take the unconditional-write compatibility path.
    """
    csrf = sign_in(client, token)
    page = client.get("/config").text
    forms = config_write_forms(page)
    assert set(forms) == {
        "/config/settings",
        "/config/thresholds",
        "/config/sources",
        "/config/sources/opml",
        "/config/notifiers",
        "/config/routes",
    }, "the configuration page must render all six overlay forms"
    revisions = set()
    for action, body in forms.items():
        assert FINGERPRINT_RE.search(body), f"{action} must carry the configuration fingerprint"
        revision = REVISION_RE.search(body)
        assert revision, f"{action} must carry the overlay revision it was rendered from"
        revisions.add(revision.group(1))
    assert len(revisions) == 1, f"every form must be rendered from one revision, got {sorted(revisions)}"
    fingerprint = FINGERPRINT_RE.search(page)
    assert fingerprint, "the configuration page must carry the configuration fingerprint"
    return csrf, fingerprint.group(1), int(revisions.pop())


def advisory_token(identifier: str) -> str:
    """The path segment the pages use for an identifier, which may contain slashes itself."""
    import base64

    return base64.urlsafe_b64encode(identifier.encode("utf-8")).decode("ascii").rstrip("=")


def page_ids(text: str) -> list[str]:
    """The identifiers in the order the alert table renders them."""
    return ADVISORY_LINK_RE.findall(text)


def pager_urls(text: str) -> dict[str, str]:
    """The ``cursor`` (older) and ``before`` (newer) links the page rendered, as real request paths."""
    found = {}
    for raw in PAGER_RE.findall(text):
        url = html.unescape(raw)
        found["next" if "cursor=" in url else "previous"] = url
    return found


def seen(at: int, outcome: str = "delivered", **extra) -> dict:
    return {"at": at, "outcome": outcome, **extra}


def snapshot(
    at: int,
    tag: str,
    source: str,
    title: str,
    cve: str,
    level: str,
    score: float,
    accepted,
    source_id: str = "",
):
    return {
        "at": at,
        "outcome": "delivered",
        "tag": tag,
        "source_id": source_id,
        "source": source,
        "title": title,
        "link": f"https://vendor.example.net/advisories/{cve}",
        "kind": "new",
        "levels": {cve: level},
        "scores": {cve: score},
        "delivered_to": list(accepted),
    }


def pending_entry(cve: str = "CVE-2026-50111", *, tag: str = "warning", **extra) -> dict:
    entry = {
        "kind": "new",
        "tag": tag,
        "title": f"{tag.upper()}: {cve} in nginx",
        "body": "BODY-MARKER: the rendered message is not retained",
        "ids": [cve],
        "cves": [cve],
        "levels": {cve: tag},
        "scores": {cve: 7.5},
        "kev_only": [],
        "source": "Vendor Feed",
        "link": f"https://vendor.example.net/advisories/{cve}",
        "attempts": 2,
        "first_attempt_at": NOW - 300,
        "last_status": 500,
        "sent_to": ["ops"],
    }
    entry.update(extra)
    return entry


def parked_entry(cve: str = "CVE-2026-4000", tag: str = "critical", **extra) -> dict:
    entry = pending_entry(cve, tag=tag, title=f"{tag.upper()}: {cve} in libxml2", attempts=3)
    entry.update({"queued_at": NOW - 1200, "first_attempt_at": NOW - 900, "parked_at": NOW - 600, "sent_to": []})
    entry.update(extra)
    return entry


class RecordingNotifier:
    """Accepts everything and remembers the messages it was given, with no network."""

    def __init__(self, notifier_id: str, status: int = 200) -> None:
        self.id = notifier_id
        self.status = status
        self.sent: list[dict] = []

    def send(self, entry, http) -> int:
        self.sent.append(entry)
        return self.status


def no_http(*args):
    raise AssertionError("the stub notifiers must not make a request")


# --- /alerts: URL filters ----------------------------------------------------------------------


def filter_state() -> dict:
    state = core.new_state()
    state["seen"]["CVE-2026-1000"] = snapshot(
        NOW,
        "critical",
        "Vendor A",
        "Remote code execution in widget",
        "CVE-2026-1000",
        "critical",
        9.8,
        ["ops"],
        source_id="vendor-a",
    )
    state["seen"]["CVE-2026-2000"] = snapshot(
        NOW - 3600,
        "warning",
        "Vendor B",
        "Denial of service in parser",
        "CVE-2026-2000",
        "warning",
        5.3,
        ["ops"],
        source_id="vendor-b",
    )
    state["seen"]["GHSA-abcd-efgh"] = seen(NOW - 7200, "suppressed")
    state["seen"]["CVE-2026-LEGACY"] = seen(NOW - 10800, "delivered")
    state["seen"]["APSB26-97"] = snapshot(
        NOW - 14400,
        "warning",
        "Vendor A",
        "Commerce bulletin",
        "APSB26-97",
        "warning",
        7.2,
        ["ops"],
        source_id="vendor-a",
    )
    return state


def test_each_alert_filter_narrows_the_list_and_survives_a_reload(tmp_path):
    client, token, _ = make_client(tmp_path, state=filter_state())
    sign_in(client, token)
    cases = (
        ({"tag": "critical"}, ["CVE-2026-1000"]),
        ({"source": "vendor-b"}, ["CVE-2026-2000"]),
        ({"source": "vendor-a"}, ["CVE-2026-1000", "APSB26-97"]),
        ({"outcome": "suppressed"}, ["GHSA-abcd-efgh"]),
        ({"q": "widget"}, ["CVE-2026-1000"]),
        ({"q": "cve-2026-2000"}, ["CVE-2026-2000"]),  # the identifier itself, case-insensitively
        ({"tag": "critical", "source": "vendor-a", "q": "execution"}, ["CVE-2026-1000"]),
    )
    for params, expected in cases:
        first = client.get("/alerts", params=params)
        assert first.status_code == 200
        assert page_ids(first.text) == expected, params
        # A reload or a shared link sends the same URL: the filter is state in the URL, not in a session.
        again = client.get("/alerts", params=params)
        assert page_ids(again.text) == expected, params
        assert "Filter" in again.text
    # one filter narrows another out entirely
    assert page_ids(client.get("/alerts", params={"tag": "warning", "q": "execution"}).text) == []
    # every row links to its advisory page
    assert f"href='/advisories/{advisory_token('CVE-2026-1000')}'" in client.get("/alerts").text


def test_an_escalation_appears_beside_the_first_record_on_the_advisory_page(tmp_path):
    """#73: a later escalation is an added notification, not a rewrite of the first-seen record."""
    state = core.new_state()
    state["seen"]["CVE-2026-1"] = seen(NOW, "delivered", delivery="first")
    state["deliveries"] = {
        "first": {
            **snapshot(
                NOW,
                "warning",
                "Vendor Feed",
                "WARNING: CVE-2026-1 in widget",
                "CVE-2026-1",
                "warning",
                7.5,
                ["ops"],
                source_id="vendor-feed",
            ),
            "ids": ["CVE-2026-1"],
            "cves": ["CVE-2026-1"],
        },
        "later": {
            **snapshot(
                NOW + 60,
                "critical",
                "Vendor Feed",
                "CRITICAL: CVE-2026-1 now CRITICAL",
                "CVE-2026-1",
                "critical",
                9.8,
                ["ops"],
            ),
            "ids": ["CVE-2026-1"],
            "cves": ["CVE-2026-1"],
            "kind": "escalation",
        },
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(f"/advisories/{_advisory_token('CVE-2026-1')}").text
    assert "Notifications" in page and "escalation" in page
    # The configured source and the advisory heading are shown as two different facts.
    assert "Source id" in page and "vendor-feed" in page
    assert "Heading" in page and "Vendor Feed" in page
    # The page still shows the first message, and the escalation table does not repeat it.
    assert "WARNING: CVE-2026-1 in widget" in page
    section = page.split("Notifications", 1)[1]
    assert "<td>escalation</td>" in section
    assert "<td>new</td>" not in section, "the record's own first delivery is the page's first block"


@pytest.mark.parametrize("kind", ["adobe", "adobe-kev"])
def test_an_adobe_event_is_a_page_after_its_queue_entry_is_gone(tmp_path, kind):
    """#73: an APSB bulletin has no seen record, so its delivery event is what the lookup can find."""
    state = core.new_state()
    state["deliveries"] = {
        "event": {
            **snapshot(
                NOW,
                "critical",
                "Adobe Commerce APSB26-1",
                "CRITICAL: APSB26-1 Adobe Commerce",
                "APSB26-1",
                "critical",
                9.8,
                ["ops"],
            ),
            "ids": ["APSB26-1"],
            "cves": [],
            "kind": kind,
        }
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    response = client.get(f"/advisories/{_advisory_token('APSB26-1')}")
    assert response.status_code == 200
    assert "Notifications" in response.text and "APSB26-1" in response.text
    assert "not a feed source" in response.text, "a bulletin names no configured source"


def test_recent_notifications_surface_escalation_events_on_the_alerts_page(tmp_path):
    """#73: the general history discovers an escalation after its queue entry left; new messages stay rows."""
    state = core.new_state()
    state["seen"]["CVE-2026-1"] = seen(NOW, "delivered", delivery="first")
    state["deliveries"] = {
        "first": {
            **snapshot(NOW, "warning", "Vendor Feed", "WARNING: CVE-2026-1", "CVE-2026-1", "warning", 7.5, ["ops"]),
            "ids": ["CVE-2026-1"],
            "cves": ["CVE-2026-1"],
        },
        "later": {
            **snapshot(
                NOW + 60, "critical", "Vendor Feed", "CRITICAL: CVE-2026-1", "CVE-2026-1", "critical", 9.8, ["ops"]
            ),
            "ids": ["CVE-2026-1"],
            "cves": ["CVE-2026-1"],
            "kind": "escalation",
        },
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/alerts").text
    assert "Recent notifications" in page
    section = page.split("Recent notifications", 1)[1]
    assert "escalation" in section and "CVE-2026-1" in section
    assert "<td>new</td>" not in section, "a first-seen message is a table row, not a recent notification"


def test_a_legacy_record_without_events_has_no_notifications_section(tmp_path):
    state = core.new_state()
    state["seen"]["CVE-2026-9"] = seen(NOW, "delivered")
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(f"/advisories/{_advisory_token('CVE-2026-9')}").text
    assert "Notifications" not in page
    assert "Recent notifications" not in client.get("/alerts").text


def test_a_suppressed_advisory_shows_a_later_escalation(tmp_path):
    """#73 review: a suppressed record has no snapshot, but the escalation is the whole explanation."""
    state = core.new_state()
    state["seen"]["CVE-2026-1"] = seen(NOW, "suppressed")
    state["deliveries"] = {
        "later": {
            **snapshot(
                NOW + 60, "critical", "Vendor Feed", "CRITICAL: CVE-2026-1", "CVE-2026-1", "critical", 9.8, ["ops"]
            ),
            "ids": ["CVE-2026-1"],
            "cves": ["CVE-2026-1"],
            "kind": "escalation",
        }
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(f"/advisories/{_advisory_token('CVE-2026-1')}").text
    assert "Notifications" in page and "escalation" in page and "ops" in page
    assert "suppressed" in page, "the original outcome is preserved, not overwritten"


def advisory_text(client: TestClient, identifier: str) -> str:
    response = client.get(f"/advisories/{_advisory_token(identifier)}")
    assert response.status_code == 200
    return response.text


def test_a_suppressed_and_a_backlog_advisory_show_title_link_and_reason(tmp_path):
    state = core.new_state()
    low = core.Item(
        "low", "Low <script>alert(1)</script>", "https://vendor.example.com/low", "", NOW, ("CVE-2099-0001",)
    )
    old = core.Item("old", "Old " + "x" * 500, "javascript:alert(1)", "", NOW - 30 * core.DAY, ("CVE-2099-0002",))

    class Intel:
        def cves(self, cves, **ignored):
            return {cve: core.CveFacts(2.0, None, None, None, True) for cve in cves}

    core.classify_new(state, [low, old], Intel(), frozenset(), True, NOW, "", None, thresholds=DEFAULT_THRESHOLDS)
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = advisory_text(client, "CVE-2099-0001")
    assert "&lt;script&gt;alert(1)" in page and "<script>alert(1)" not in page
    assert "<a href='https://vendor.example.com/low'" in page and "below CVSS 4: CVSS 2.0" in page
    page = advisory_text(client, "CVE-2099-0002")
    assert "more than 7 days before it was first seen" in page and "href='javascript" not in page
    assert "x" * 200 not in page, "a long title is capped"
    # The record in ``seen`` stays as small as it was, and the text beside it expires.
    assert state["seen"]["CVE-2099-0001"] == {"at": NOW, "outcome": "suppressed"}
    core._prune(state, NOW + core.UNSENT_KEEP)
    assert state["unsent"] == [] and len(state["seen"]) == 2


def test_alerts_page_shows_and_filters_kept_titles_for_unsent_rows(tmp_path):
    state = core.new_state()
    core._unsent(
        state,
        ["CVE-2099-1001"],
        core.Item(
            "p", "Panel advisory about OpenSSH buffer", "https://vendor.example.com/p", "", NOW, ("CVE-2099-1001",)
        ),
        "panel",
        "warning panel",
        NOW - 120,
    )
    core._unsent(
        state,
        ["CVE-2099-1002"],
        core.Item(
            "s", "Suppressed advisory about Curl header", "https://vendor.example.com/s", "", NOW, ("CVE-2099-1002",)
        ),
        "suppressed",
        "below CVSS 4",
        NOW - 60,
    )
    # An older unsent row whose unsent note has already expired has no kept title left.
    state["seen"]["CVE-2099-1003"] = {"at": NOW - 300, "outcome": "suppressed"}

    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)

    alerts_html = client.get("/alerts").text
    assert "Panel advisory about OpenSSH buffer" in alerts_html
    assert "Suppressed advisory about Curl header" in alerts_html
    assert "unsent note expires" in alerts_html
    # Unsent rows still have no tag or source id, and the expired row shows a dash for its title.
    assert (
        "CVE-2099-1003</a></td><td><span class='muted'>—</span></td><td><span class='muted'>—</span></td><td>—</td>"
        in alerts_html
    )

    # Text filter matches both panel and suppressed rows by their kept title.
    assert page_ids(client.get("/alerts", params={"q": "OpenSSH"}).text) == ["CVE-2099-1001"]
    assert page_ids(client.get("/alerts", params={"q": "Curl header"}).text) == ["CVE-2099-1002"]
    assert page_ids(client.get("/alerts", params={"q": "CVE-2099-1003"}).text) == ["CVE-2099-1003"]


@pytest.mark.parametrize("outcome", ["suppressed", "backlog"])
def test_an_advisory_that_was_not_sent_at_first_does_not_deny_a_later_notification(tmp_path, outcome):
    cve, alias = "CVE-2099-0001", "GHSA-aaaa-bbbb-cccc"
    state = core.new_state()
    core._unsent(state, [cve, alias], core.Item("g", "Widget", "", "", NOW, (cve,)), outcome, "below CVSS 4", NOW - 60)
    client, token, runtime = make_client(tmp_path, state=state)
    sign_in(client, token)
    before = advisory_text(client, cve)
    assert "first seen, it was judged and no message was delivered" in before and "listed below" not in before
    state["deliveries"] = {"e": {"at": NOW, "outcome": "delivered", "kind": "escalation", "ids": [cve], "cves": [cve]}}
    runtime.cfg.store().save(state)
    after = advisory_text(client, cve)
    assert "What happened later is listed below." in after and "escalation" in after
    assert "When this advisory was first seen" in advisory_text(client, alias), "true for each id of the advisory"


def test_a_score_that_only_an_osv_label_gives_is_shown_as_approximate(tmp_path):
    cve = "CVE-2099-0001"
    state = core.new_state()
    state["seen"] = {cve: seen(NOW)}
    state["cache"] = {cve: {"at": NOW, "cvss": None}, "GHSA-aaaa-bbbb-cccc": {"at": NOW, "cves": [cve], "cvss": 3.9}}
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert "<dt>CVSS score used</dt><dd>3.9 (OSV label, approximate)</dd>" in advisory_text(client, cve)


def test_the_advisory_page_shows_what_each_provider_measured(tmp_path):
    cve, vector = "CVE-2099-0001", "CVSS:3.1/AV:N"
    state = core.new_state()
    state["seen"] = {name: seen(NOW) for name in (cve, "CVE-2099-0002", "CVE-2099-0003")}
    state["kev_listed"] = {"at": NOW, "listed": {cve: "2099-01-02"}}
    state["cache"] = {
        cve: {
            "at": NOW,
            "cvss": 9.8,
            "ssvc": "poc",
            "epss": 0.25,
            "percentile": 0.9,
            "evidence": {
                "cvss": [["CNA", "3.1", 9.8, vector], ["CISA-ADP", "4.0", 5.1, "<img src=x onerror=1>"], "damaged"],
                "ssvc": {"Exploitation": "poc", "Technical Impact": "total"},
                "cwe": ["CWE-79"],
                "affected": "<b>widget</b> 1.0 before 1.2",
                "epss_date": "2099-01-03",
            },
        },
        "GHSA-aaaa-bbbb-cccc": {
            "at": NOW - 60,
            "cves": [cve],
            "evidence": {"cvss": [["GHSA/OSV", "4.0", None, "CVSS:4.0/AV:L"]], "cwe": ["CWE-22"]},
        },
        # As the previous release wrote it.
        "CVE-2099-0002": {"at": NOW, "cvss": 7.5, "ssvc": None, "epss": None, "percentile": None},
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = advisory_text(client, cve)
    for text in ("CNA", "CISA-ADP", "GHSA/OSV", vector, "CVSS:4.0/AV:L", "<td>9.8</td>", "<td>5.1</td>"):
        assert text in page
    for text in ("listed, added 2099-01-02", "0.25, percentile 0.9, dated 2099-01-03", "CWE-79, CWE-22", "total"):
        assert text in page
    assert "&lt;b&gt;widget&lt;/b&gt; 1.0 before 1.2" in page and "<b>widget" not in page and "<img" not in page
    unknown = "<span class='muted'>not measured</span>"
    assert f"<dt>Automatable (SSVC)</dt><dd>{unknown}</dd>" in page
    page = advisory_text(client, "CVE-2099-0002")
    assert "<dt>CVSS score used</dt><dd>7.5</dd>" in page and "No CVSS vector is on record" in page
    assert f"<dt>EPSS probability</dt><dd>{unknown}</dd>" in page and "not listed (catalogue read" in page
    assert f"<dt>Measured (UTC)</dt><dd>{unknown}</dd>" in advisory_text(client, "CVE-2099-0003")


@pytest.mark.parametrize("cvss", [3, True, [["CNA", "3.1", 10**400, "v"]]])
def test_a_damaged_measurement_reads_not_measured_and_never_breaks_the_page(tmp_path, cvss):
    cve = "CVE-2099-0001"
    state = core.new_state()
    state["seen"] = {cve: seen(NOW)}
    state["cache"] = {cve: {"at": NOW, "cvss": 10**400, "epss": 10**400, "evidence": {"cvss": cvss}}}
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert "<dt>CVSS score used</dt><dd><span class='muted'>not measured</span></dd>" in advisory_text(client, cve)


def test_a_legacy_record_shows_a_later_escalation(tmp_path):
    """A record written before snapshots existed still gains the events that arrived afterwards."""
    state = core.new_state()
    state["seen"]["CVE-2026-1"] = seen(NOW, "delivered")
    state["deliveries"] = {
        "later": {
            **snapshot(
                NOW + 60, "critical", "Vendor Feed", "CRITICAL: CVE-2026-1", "CVE-2026-1", "critical", 9.8, ["ops"]
            ),
            "ids": ["CVE-2026-1"],
            "cves": ["CVE-2026-1"],
            "kind": "escalation",
        }
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(f"/advisories/{_advisory_token('CVE-2026-1')}").text
    assert "Notifications" in page and "escalation" in page


@pytest.mark.parametrize("channel", ["/advisories/CVE-2026-1", "/alerts"])
def test_a_dropped_event_is_shown_as_dropped(tmp_path, channel):
    """A dropped event can carry an earlier partial acknowledgement; the outcome must not be inferred from it."""
    state = core.new_state()
    state["seen"]["CVE-2026-1"] = seen(NOW, "delivered", delivery="first")
    state["deliveries"] = {
        "first": {
            **snapshot(NOW, "critical", "Vendor Feed", "CRITICAL: CVE-2026-1", "CVE-2026-1", "critical", 9.8, ["ops"]),
            "ids": ["CVE-2026-1"],
            "cves": ["CVE-2026-1"],
        },
        "later": {
            **snapshot(
                NOW + 60, "critical", "Vendor Feed", "CRITICAL: CVE-2026-1", "CVE-2026-1", "critical", 9.8, ["ops"]
            ),
            "ids": ["CVE-2026-1"],
            "cves": ["CVE-2026-1"],
            "kind": "escalation",
            "outcome": "dropped",
        },
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(channel if channel == "/alerts" else f"/advisories/{_advisory_token('CVE-2026-1')}").text
    section = page.split("Notifications" if channel != "/alerts" else "Recent notifications", 1)[1]
    assert "badge-critical'>dropped</span>" in section
    assert "escalation" in section


def test_malformed_delivery_events_do_not_break_the_pages(tmp_path):
    """#73 review: hand-edited state is scanned for two pages and must never raise or render a repr."""
    state = core.new_state()
    state["seen"]["CVE-2026-2"] = seen(NOW, "delivered")
    state["deliveries"] = {
        "bad": "not an object",
        "ok": {"kind": "adobe", "ids": "CVE-2026-1", "at": "soon", "delivered_to": "ops"},
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert client.get("/alerts").status_code == 200
    assert client.get(f"/advisories/{_advisory_token('CVE-2026-2')}").status_code == 200


def test_a_pending_message_names_its_source_id_and_heading(tmp_path):
    """The delivered, pending and parked pages use the same two provenance labels."""
    state = core.new_state()
    state["pending"].append(pending_entry("CVE-2026-50111", source_id="vendor-feed"))
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(f"/advisories/{_advisory_token('CVE-2026-50111')}").text
    assert "Source id" in page and "vendor-feed" in page
    assert "Heading" in page and "Vendor Feed" in page


def test_a_legacy_record_is_excluded_by_snapshot_filters_but_found_by_identifier(tmp_path):
    client, token, _ = make_client(tmp_path, state=filter_state())
    sign_in(client, token)
    for params in ({"tag": "critical"}, {"tag": "warning"}, {"source": "vendor-a"}, {"source": "vendor-b"}):
        assert "CVE-2026-LEGACY" not in page_ids(client.get("/alerts", params=params).text), params
    # A legacy record is still listed, and the source filter never matches its heading: the heading is
    # display text, and an empty value is not that source's id.
    assert "CVE-2026-LEGACY" in page_ids(client.get("/alerts").text)
    assert page_ids(client.get("/alerts", params={"source": "Vendor A"}).text) == []
    # Its identifier, its outcome and its date still filter: the record is not hidden, only its missing fields.
    assert page_ids(client.get("/alerts", params={"q": "CVE-2026-LEGACY"}).text) == ["CVE-2026-LEGACY"]
    assert "CVE-2026-LEGACY" in page_ids(client.get("/alerts", params={"outcome": "delivered"}).text)
    assert "CVE-2026-LEGACY" in page_ids(
        client.get("/alerts", params={"since": "2026-10-21", "until": "2026-10-21"}).text
    )
    alerts = client.get("/alerts").text
    assert "A dash means the record carries no value for that column" in alerts
    assert "never the advisory heading" in alerts


def test_since_and_until_include_the_whole_day_at_both_ends(tmp_path):
    state = core.new_state()
    records = {
        # exactly one second before the window, then both of its edges, then one second after
        "CVE-2026-PREV": DAY_START - 1,
        "CVE-2026-MIDNIGHT": DAY_START,
        "CVE-2026-LAST": DAY_START + DAY - 1,
        "CVE-2026-NEXT": DAY_START + DAY,
    }
    for identifier, at in records.items():
        state["seen"][identifier] = seen(at, "delivered")
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    one_day = client.get("/alerts", params={"since": "2026-10-21", "until": "2026-10-21"})
    assert page_ids(one_day.text) == ["CVE-2026-LAST", "CVE-2026-MIDNIGHT"]
    # The bounds are independent: each one alone keeps its own side and drops nothing on the other.
    assert "CVE-2026-PREV" not in page_ids(client.get("/alerts", params={"since": "2026-10-21"}).text)
    assert "CVE-2026-NEXT" not in page_ids(client.get("/alerts", params={"until": "2026-10-21"}).text)
    assert "CVE-2026-PREV" in page_ids(client.get("/alerts", params={"until": "2026-10-21"}).text)


def test_a_malformed_date_is_refused_rather_than_ignored(tmp_path):
    client, token, _ = make_client(tmp_path, state=filter_state())
    sign_in(client, token)
    response = client.get("/alerts", params={"since": "yesterday"}, headers={"accept": "text/html"})
    assert response.status_code == 400
    assert "must be a date like" in response.text


# --- /alerts: keyset pagination ----------------------------------------------------------------


def pagination_state() -> dict:
    """62 records: 60 sharing one timestamp, one newer and one older, so both order keys are exercised."""
    state = core.new_state()
    for index in range(10, 70):
        identifier = f"CVE-2026-{index:03d}"
        state["seen"][identifier] = snapshot(
            NOW, "warning", "Vendor Feed", f"WARNING: {identifier} in widget", identifier, "warning", 5.0, ["ops"]
        )
    state["seen"]["CVE-2026-999"] = snapshot(
        NOW + 100, "warning", "Vendor Feed", "WARNING: CVE-2026-999 in widget", "CVE-2026-999", "warning", 5.0, ["ops"]
    )
    state["seen"]["CVE-2026-000"] = snapshot(
        NOW - 100, "warning", "Vendor Feed", "WARNING: CVE-2026-000 in widget", "CVE-2026-000", "warning", 5.0, ["ops"]
    )
    return state


def test_the_alert_list_pages_by_keyset_with_no_overlap_and_no_gap(tmp_path):
    client, token, _ = make_client(tmp_path, state=pagination_state())
    sign_in(client, token)
    first = client.get("/alerts", params={"tag": "warning"})
    assert first.status_code == 200
    first_ids = page_ids(first.text)
    assert len(first_ids) == 50
    # Newest first by (at desc, identifier asc): the newer record, then the timestamp tie in identifier order.
    assert first_ids[:2] == ["CVE-2026-999", "CVE-2026-010"]
    assert "CVE-2026-000" not in first_ids
    pager = pager_urls(first.text)
    assert "next" in pager and "previous" not in pager
    assert "tag=warning" in pager["next"], "a pagination link must keep every filter"

    second = client.get(pager["next"])
    second_ids = page_ids(second.text)
    assert second_ids == [*(f"CVE-2026-{index:03d}" for index in range(59, 70)), "CVE-2026-000"]
    assert len(second_ids) == 12
    assert not set(first_ids) & set(second_ids), "no record may appear on two pages"
    assert set(first_ids) | set(second_ids) == set(pagination_state()["seen"]), "no record may be skipped"
    page_two_pager = pager_urls(second.text)
    assert "previous" in page_two_pager and "next" not in page_two_pager

    back = client.get(page_two_pager["previous"])
    assert page_ids(back.text) == first_ids, "the previous link returns to the page before"


def test_a_malformed_cursor_is_a_400_page_not_a_crash(tmp_path):
    client, token, _ = make_client(tmp_path, state=pagination_state())
    sign_in(client, token)
    for cursor in ("not-base64!", "eA", "MTIzNDU2Nzg5MA", "MTIzOmlk!"):  # not base64 / no colon / stray char
        response = client.get("/alerts", params={"cursor": cursor}, headers={"accept": "text/html"})
        assert response.status_code == 400, cursor
        assert "malformed page cursor" in response.text
    # An empty value is not a cursor: the page renders the newest records rather than refusing.
    assert client.get("/alerts", params={"cursor": ""}).status_code == 200


def test_a_cursor_that_overflows_is_a_400_page_not_a_500(tmp_path):
    """``[1e999, "x"]`` is well-formed base64 of well-formed JSON, yet no page position comes from it (W5).

    The parser reads ``1e999`` as an infinity, ``int()`` raises ``OverflowError`` on it, and that is not a
    ``ValueError``: it used to escape the handler and answer 500 on both list pages and both parameters.
    """
    client, token, _ = make_client(tmp_path, state=pagination_state())
    sign_in(client, token)
    for path in ("/alerts", "/inbox"):
        for payload in ('[1e999,"x"]', '[-1e999,"x"]'):
            cursor = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
            for name in ("cursor", "before"):
                response = client.get(path, params={name: cursor}, headers={"accept": "text/html"})
                assert response.status_code == 400, (path, name, payload)
                assert "malformed page cursor" in response.text


def test_a_cursor_the_parser_cannot_nest_is_refused_as_malformed(monkeypatch):
    """A list nested past the parser's depth limit raises ``RecursionError``, which is not a ``ValueError`` (W5).

    A real request cannot carry enough brackets to prove this over HTTP: httpx caps a query at 64 KiB and
    Python 3.14's parser needs about 100000 brackets, while 3.13 stops far earlier. The parser is made to
    raise what it raises there, so the check does not depend on the interpreter that runs it.
    """
    from fastapi import HTTPException

    from advisory_radar import web

    def too_deep(_raw):
        raise RecursionError("maximum recursion depth exceeded while decoding a JSON array")

    monkeypatch.setattr(web.json, "loads", too_deep)
    cursor = base64.urlsafe_b64encode(b'[1,"x"]').decode().rstrip("=")
    with pytest.raises(HTTPException) as refused:
        web._cursor_decode(cursor)
    assert refused.value.status_code == 400
    assert "malformed page cursor" in refused.value.detail


# --- /runs -------------------------------------------------------------------------------------


def runs_state() -> dict:
    state = core.new_state()
    runs = []
    for index in range(200):
        runs.append(
            {
                "at": DAY_START - (199 - index) * 900,
                "sent": index % 3,
                "parked": 0,
                "pending": 0,
                "code": 7 if index == 0 else (1 if index % 40 == 0 else 0),
            }
        )
    state["runs"] = runs
    return state


def test_the_outcome_filter_offers_the_filtered_outcome(tmp_path):
    client, token, _ = make_client(tmp_path, state=pagination_state())
    sign_in(client, token)
    assert "value='filtered'" in client.get("/alerts").text


def test_the_runs_page_filters_by_exit_code_and_day_and_states_the_cap(tmp_path):
    client, token, _ = make_client(tmp_path, state=runs_state())
    sign_in(client, token)
    page = client.get("/runs")
    assert page.status_code == 200
    assert page.text.count("<tr>") - 1 == 200, "no pagination: every retained pass is one row"
    assert "keeps only the last 200 passes" in page.text

    failed = client.get("/runs", params={"code": "7"})
    assert failed.text.count("<tr>") - 1 == 1
    # The oldest retained pass is the failing one, so the filter reaches the far end of the history.
    oldest = datetime.fromtimestamp(DAY_START - 199 * 900, tz=UTC).strftime("%Y-%m-%d %H:%M")
    assert oldest in failed.text

    one_day = client.get("/runs", params={"since": "2026-10-20", "until": "2026-10-20"})
    assert 0 < one_day.text.count("<tr>") - 1 < 200

    assert client.get("/runs", params={"code": "banana"}, headers={"accept": "text/html"}).status_code == 400


# --- the delivery record on a seen advisory ----------------------------------------------------


def test_a_delivered_message_records_the_snapshot_and_keeps_the_first_record():
    state = core.new_state()
    entry = pending_entry("CVE-2026-1")
    entry.update(
        {
            "tag": "critical",
            "title": "CRITICAL: CVE-2026-1 in widget",
            "levels": {"CVE-2026-1": "critical"},
            "source_id": "vendor-feed",
        }
    )
    state["pending"].append(entry)
    ops, phone = RecordingNotifier("ops"), RecordingNotifier("phone")
    assert core.deliver(state, [ops, phone], no_http, NOW) is True
    record = state["seen"]["CVE-2026-1"]
    assert set(record) == {"at", "outcome", "delivery"}, "a seen record points at its snapshot, not a copy"
    assert record["at"] == NOW and record["outcome"] == "delivered"
    delivery = state["deliveries"][record["delivery"]]
    assert delivery == {
        "tag": "critical",
        # The configured source and the advisory heading are two facts, not one.
        "source_id": "vendor-feed",
        "source": "Vendor Feed",
        "title": "CRITICAL: CVE-2026-1 in widget",
        "link": "https://vendor.example.net/advisories/CVE-2026-1",
        "kind": "new",
        "ids": ["CVE-2026-1"],
        "cves": ["CVE-2026-1"],
        "kev_only": [],
        "products": [],
        "levels": {"CVE-2026-1": "critical"},
        "scores": {"CVE-2026-1": 7.5},
        "delivered_to": ["ops", "phone"],
        # The event's own time and outcome: the first-seen record keeps its own, separate pair.
        "at": NOW,
        "outcome": "delivered",
        # The message's claim clock travels with the snapshot; this entry predates ``queued_at``, so the
        # first attempt is the best clock it has.
        "queued_at": NOW - 300,
        "queued_late": True,
    }
    assert "body" not in delivery, "the rendered message body is not stored"

    # A later message about the same identifier is delivered too, but the first record is what the page keeps
    # and no second event is written: every identifier in it was already known.
    again = pending_entry("CVE-2026-1", tag="warning", title="WARNING: CVE-2026-1 elsewhere")
    state["pending"].append(again)
    assert core.deliver(state, [ops], no_http, NOW) is True
    assert state["seen"]["CVE-2026-1"] == record
    assert len(state["deliveries"]) == 1, "an already-seen message writes no delivery event"
    assert state["deliveries"][record["delivery"]]["delivered_to"] == ["ops", "phone"]


def test_a_message_delivered_by_this_version_appears_and_filters_in_the_list(tmp_path):
    state = core.new_state()
    entry = pending_entry("CVE-2026-1234")
    entry.update(
        {
            "tag": "critical",
            "title": "CRITICAL: CVE-2026-1234 in widget",
            "source": "Widget 4.2 released",
            "source_id": "vendor-feed",
        }
    )
    state["pending"].append(entry)
    assert core.deliver(state, [RecordingNotifier("ops")], no_http, NOW) is True
    save_state(tmp_path / "state.json", state)
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    client, token, _ = make_client(tmp_path, state=stored)
    sign_in(client, token)
    page = client.get("/alerts").text
    assert "CVE-2026-1234" in page and "CRITICAL: CVE-2026-1234 in widget" in page
    # The table shows the configured source id; the advisory heading is display text and not the filter key.
    assert "vendor-feed" in page and "critical" in page
    assert "Widget 4.2 released" not in page
    assert client.get("/alerts", params={"tag": "critical"}).text.count("/advisories/") >= 1
    assert "/advisories/" not in client.get("/alerts", params={"tag": "warning"}).text
    assert client.get("/alerts", params={"source": "vendor-feed"}).text.count("/advisories/") >= 1
    assert "/advisories/" not in client.get("/alerts", params={"source": "Widget 4.2 released"}).text
    assert client.get("/alerts", params={"q": "widget"}).text.count("/advisories/") >= 1
    # The detail page resolves the same snapshot.
    detail = client.get(f"/advisories/{advisory_token('CVE-2026-1234')}").text
    assert "CRITICAL: CVE-2026-1234 in widget" in detail and "7.5" in detail
    # A record whose snapshot is gone degrades to what the record itself holds, not a crash.
    stored["deliveries"].clear()
    save_state(tmp_path / "state.json", stored)
    degraded = client.get("/alerts").text
    assert "CVE-2026-1234" in degraded
    # Without the snapshot the identifier, outcome and date still filter; the snapshot's fields no longer do.
    assert "/advisories/" not in client.get("/alerts", params={"tag": "critical"}).text
    assert "/advisories/" not in client.get("/alerts", params={"q": "widget"}).text
    assert "/advisories/" not in client.get("/alerts", params={"source": "vendor-feed"}).text
    assert "/advisories/" in client.get("/alerts", params={"outcome": "delivered"}).text

    # A hand-edited delivery reference of the wrong type degrades instead of taking the page down.
    stored["seen"]["CVE-2026-1234"]["delivery"] = []
    save_state(tmp_path / "state.json", stored)
    assert client.get("/alerts").status_code == 200
    assert client.get(f"/advisories/{advisory_token('CVE-2026-1234')}").status_code == 200


def test_a_dropped_message_with_no_acceptor_says_so_on_the_page(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-8888")]
    save_state(tmp_path / "state.json", state)
    assert core.manage_parked_entry(JsonStore(tmp_path / "state.json"), 0, release=False, now=NOW) is True
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    client, token, _ = make_client(tmp_path, state=stored)
    sign_in(client, token)
    page = client.get(f"/advisories/{advisory_token('CVE-2026-8888')}").text
    assert "dropped before any channel accepted it" in page


def test_a_message_naming_thousands_of_identifiers_does_not_multiply_its_snapshot():
    state = core.new_state()
    entry = pending_entry("CVE-2026-1")
    identifiers = [f"CVE-2026-{number}" for number in range(2000)]
    entry["ids"] = identifiers
    entry["cves"] = identifiers
    state["pending"].append(entry)
    assert core.deliver(state, [RecordingNotifier("ops")], no_http, NOW) is True
    assert len(state["seen"]) == 2000
    assert len(state["deliveries"]) == 1, "one snapshot for one message"
    assert all(set(record) == {"at", "outcome", "delivery"} for record in state["seen"].values())
    serialized = serialize_json(state)
    # The identifiers appear once (the snapshot) plus their keys; a per-identifier copy would be far larger.
    assert len(serialized) < 700_000, f"the persisted state grew to {len(serialized)} bytes"


def test_a_dropped_message_is_recorded_with_no_accepted_notifier(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-7777")]
    save_state(tmp_path / "state.json", state)
    assert core.manage_parked_entry(JsonStore(tmp_path / "state.json"), 0, release=False, now=NOW) is True
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    record = stored["seen"]["CVE-2026-7777"]
    assert record["outcome"] == "dropped"
    delivery = stored["deliveries"][record["delivery"]]
    assert delivery["delivered_to"] == []
    assert delivery["tag"] == "critical"


# --- /alerts: the source filter addresses the configured source id -----------------------------


def test_the_source_filter_addresses_the_configured_source_id_not_the_heading(tmp_path):
    state = core.new_state()
    entry = pending_entry("CVE-2026-3300")
    entry.update({"source": "Widget 4.2 released", "source_id": "vendor-feed"})
    state["pending"].append(entry)
    assert core.deliver(state, [RecordingNotifier("ops")], no_http, NOW) is True
    state["seen"]["CVE-2026-LEGACY"] = seen(NOW - 60, "delivered")
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)

    # The configured id selects the delivered row; the advisory heading selects nothing.
    assert page_ids(client.get("/alerts", params={"source": "vendor-feed"}).text) == ["CVE-2026-3300"]
    assert page_ids(client.get("/alerts", params={"source": "Widget 4.2 released"}).text) == []
    # The legacy record stays visible unfiltered and the filter excludes it instead of matching it empty.
    assert {"CVE-2026-3300", "CVE-2026-LEGACY"} <= set(page_ids(client.get("/alerts").text))
    assert page_ids(client.get("/alerts", params={"source": "vendor-feed"}).text) == ["CVE-2026-3300"]
    row = client.get("/alerts", params={"source": "vendor-feed"}).text
    assert "Source id" in row and "<td>vendor-feed</td>" in row
    assert "Widget 4.2 released" not in row, "the heading is not repeated as the source id"


def test_an_identifier_with_slashes_round_trips_through_the_alert_link(tmp_path):
    identifier = "src:https://vendor.example.net/advisory/42"
    state = core.new_state()
    state["seen"][identifier] = seen(NOW, tag="critical", title="A vendor advisory")
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/alerts").text
    links = re.findall(r"href='(/advisories/[^']+)'", page)
    assert len(links) == 1, "the row must link to the advisory page"
    detail = client.get(html.unescape(links[0]))
    assert detail.status_code == 200
    assert identifier in detail.text
    # A segment the list never produced is a 400 page, not a crash.
    assert client.get("/advisories/!!!!").status_code == 400
    assert client.get("/advisories/").status_code == 404


def test_two_stored_identities_that_would_share_a_replacement_get_their_own_links(tmp_path):
    """Replacing the unpaired surrogate gave both identities one token, so one row opened the other's record."""
    surrogate = "src:wh:wh:a\ud800b"
    question = "src:wh:wh:a?b"
    state = core.new_state()
    state["seen"][surrogate] = seen(NOW, title="Surrogate advisory")
    state["seen"][question] = seen(NOW, title="Question advisory")
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)

    surrogate_token = _advisory_token(surrogate)
    question_token = _advisory_token(question)
    assert surrogate_token != question_token, "two identities must never share one advisory token"
    alerts = client.get("/alerts").text
    assert f"/advisories/{surrogate_token}" in alerts
    assert f"/advisories/{question_token}" in alerts

    surrogate_page = client.get(f"/advisories/{surrogate_token}")
    assert surrogate_page.status_code == 200
    assert "Surrogate advisory" in surrogate_page.text
    assert "Question advisory" not in surrogate_page.text, "the link must open its own record"
    question_page = client.get(f"/advisories/{question_token}")
    assert question_page.status_code == 200
    assert "Question advisory" in question_page.text
    assert "Surrogate advisory" not in question_page.text, "the link must open its own record"


def test_a_malformed_stored_link_renders_as_text_not_a_crash(tmp_path):
    state = core.new_state()
    entry = pending_entry("CVE-2026-7000")
    entry["link"] = "https://[broken"
    state["pending"].append(entry)
    state["seen"]["CVE-2026-7001"] = seen(NOW, tag="critical", title="Seen", link="https://[broken")
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    for identifier in ("CVE-2026-7000", "CVE-2026-7001"):
        page = client.get(f"/advisories/{advisory_token(identifier)}")
        assert page.status_code == 200
        assert "href='https://[broken'" not in page.text, "a broken URL is not offered as a link"


def test_the_pending_page_shows_the_matched_products(tmp_path):
    entry = pending_entry("CVE-2026-6000", products=["magento", "php"])
    state = core.new_state()
    state["pending"].append(entry)
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(f"/advisories/{advisory_token('CVE-2026-6000')}").text
    assert "Matched products" in page
    assert "magento" in page and "php" in page


def test_a_dropped_message_keeps_the_channel_that_already_accepted_it(tmp_path):
    entry = parked_entry("CVE-2026-9000")
    entry["sent_to"] = ["ops"]
    state = core.new_state()
    state["parked"] = [entry]
    state_path = tmp_path / "state.json"
    save_state(state_path, state)
    assert core.manage_parked_entry(JsonStore(state_path), 0, release=False, now=NOW) is True
    stored = load_state_document(state_path, core.STATE_SCHEMA, "advisory state")
    record = stored["seen"]["CVE-2026-9000"]
    assert record["outcome"] == "dropped"
    assert stored["deliveries"][record["delivery"]]["delivered_to"] == ["ops"], "the channel that accepted it"
    client, token, _ = make_client(tmp_path, state=stored)
    sign_in(client, token)
    page = client.get(f"/advisories/{advisory_token('CVE-2026-9000')}").text
    assert "ops" in page and "dropped before any channel accepted it" not in page


def test_a_stale_parked_row_does_not_act_on_the_message_that_moved_into_its_place(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2"), parked_entry("CVE-2026-3")]
    client, token, runtime = make_client(tmp_path, state=state)
    csrf = sign_in(client, token)
    page = client.get("/parked").text
    tokens = re.findall(r"name='token' value='([0-9a-f]{16})'", page)
    assert len(tokens) == 6, "each row offers a release and a drop, both carrying the row token"
    released = client.post("/parked/0/release", data={"csrf": csrf, "token": tokens[0]}, follow_redirects=False)
    assert released.status_code == 303
    # The page's second row now sits at position 1 but is not the message the old form named.
    stale = client.post("/parked/1/release", data={"csrf": csrf, "token": tokens[2]}, follow_redirects=False)
    assert stale.status_code == 404
    stored = load_state_document(runtime.cfg.state_path, core.STATE_SCHEMA, "advisory state")
    assert [entry["ids"][0] for entry in stored["parked"]] == ["CVE-2026-2", "CVE-2026-3"]


def test_a_notifier_reference_in_a_rule_round_trips_through_the_form(tmp_path):
    body = ROUTES_CONFIG.replace("notifiers: [phone]", 'notifiers: [phone, "${SECOND_CHANNEL}"]').replace(
        "default: [ops]", 'default: [ops, "${SECOND_CHANNEL}"]'
    )
    client, token, runtime = make_client(tmp_path, body=body, environment={**CHANNEL_ENV, "SECOND_CHANNEL": "phone"})
    csrf, fingerprint = config_form(client, token)
    page = client.get("/config").text
    assert page.count("value='${SECOND_CHANNEL}' selected") == 2, "both selects must offer the reference"
    saved = client.post(
        "/config/routes",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "route:1:tag": "critical",
            "route:1:notifiers": ["phone", "${SECOND_CHANNEL}"],
            "default": ["ops", "${SECOND_CHANNEL}"],
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert overlay["routes"] == [{"match": {"tag": "critical"}, "notifiers": ["phone", "${SECOND_CHANNEL}"]}]
    assert overlay["default"] == ["ops", "${SECOND_CHANNEL}"], "a configured reference must survive a save"


def test_a_default_without_a_rule_is_refused_not_silently_discarded(tmp_path):
    client, token, _ = make_client(tmp_path, body="sources: []\nnotifiers: []\n")
    csrf, fingerprint = config_form(client, token)
    response = client.post(
        "/config/routes",
        data={"csrf": csrf, "fingerprint": fingerprint, "default": ["ops"]},
        headers={"accept": "text/html"},
    )
    assert response.status_code == 400
    assert "needs at least one rule" in response.text


def test_more_than_three_rules_round_trip_through_the_form(tmp_path):
    body = ROUTES_CONFIG.replace(
        "default: [ops]",
        "  - match: {product: magento}\n"
        "    notifiers: [ops]\n"
        "  - match: {ids: 'GHSA-*'}\n"
        "    notifiers: [ops, phone]\n"
        "  - match: {source: debian}\n"
        "    notifiers: [ops]\n"
        "default: [ops]",
    )
    client, token, runtime = make_client(tmp_path, body=body, environment=CHANNEL_ENV)
    csrf, fingerprint = config_form(client, token)
    saved = client.post(
        "/config/routes",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "route:1:tag": "critical",
            "route:1:notifiers": ["phone"],
            "route:2:product": "magento",
            "route:2:notifiers": ["ops"],
            "route:3:ids": "GHSA-*",
            "route:3:notifiers": ["ops", "phone"],
            "route:4:source": "debian",
            "route:4:notifiers": ["ops"],
            "default": ["ops"],
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert len(overlay["routes"]) == 4, "a rule beyond the fixed rows must survive the save"
    assert overlay["routes"][3] == {"match": {"source": "debian"}, "notifiers": ["ops"]}


def test_clearing_the_default_with_rules_kept_means_no_fallback(tmp_path):
    client, token, runtime = make_client(tmp_path, body=ROUTES_CONFIG, environment=CHANNEL_ENV)
    assert runtime.cfg.default_notifiers == ("ops",)
    csrf, fingerprint = config_form(client, token)
    saved = client.post(
        "/config/routes",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "route:1:tag": "critical",
            "route:1:notifiers": ["phone"],
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert overlay["routes"] == [{"match": {"tag": "critical"}, "notifiers": ["phone"]}]
    assert overlay["default"] == [], "an explicit empty default must be stored, not removed"
    assert runtime.cfg.default_notifiers == (), "removing the key would have restored the YAML default"


def test_a_route_reference_round_trips_through_the_form(tmp_path):
    body = ROUTES_CONFIG.replace("match: {tag: critical}", 'match: {source: nodejs, tag: "${ROUTE_TAG}"}')
    client, token, runtime = make_client(tmp_path, body=body, environment={**CHANNEL_ENV, "ROUTE_TAG": "critical"})
    csrf, fingerprint = config_form(client, token)
    page = client.get("/config").text
    assert "value='${ROUTE_TAG}'" in page, "the configured reference must be offered, not silently dropped"
    saved = client.post(
        "/config/routes",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "route:1:source": "nodejs",
            "route:1:tag": "${ROUTE_TAG}",
            "route:1:notifiers": ["phone"],
            "default": ["ops"],
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert overlay["routes"] == [{"match": {"source": "nodejs", "tag": "${ROUTE_TAG}"}, "notifiers": ["phone"]}]


# --- the delivery policy and a signed-webhook secret in the forms ------------------------------


def test_digest_and_quiet_hours_round_trip_through_the_settings_form(tmp_path):
    client, token, runtime = make_client(tmp_path, body="sources: []\nnotifiers: []\n")
    csrf, fingerprint = config_form(client, token)
    page = client.get("/config").text
    assert "name='digest'" in page and "name='quiet_hours'" in page
    saved = client.post(
        "/config/settings",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "poll_interval": "15m",
            "hidden_source_hosts": "",
            "digest": "1",
            "quiet_hours": "22:00-07:00",
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303, saved.text
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert overlay["digest"] is True and overlay["quiet_hours"] == "22:00-07:00"
    assert runtime.cfg.digest is True
    assert runtime.cfg.quiet_hours == QuietHours(22 * 60, 7 * 60)
    rendered = client.get("/config").text
    assert "name='digest' value='1' checked" in rendered
    assert "name='quiet_hours' value='22:00-07:00'" in rendered

    # Unticking the box and emptying the field turns both off, overriding the values the overlay holds.
    csrf, fingerprint = config_form(client, token)
    cleared = client.post(
        "/config/settings",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "poll_interval": "15m",
            "hidden_source_hosts": "",
            "quiet_hours": "",
        },
        follow_redirects=False,
    )
    assert cleared.status_code == 303, cleared.text
    assert runtime.cfg.digest is False and runtime.cfg.quiet_hours is None
    assert load_settings(settings_path(runtime.cfg.state_path))["quiet_hours"] == ""


def test_a_form_whose_overlay_revision_moved_on_is_refused_without_applying_it(tmp_path):
    """#77: the revision is the cross-process guard, so a bump that changes nothing else must still refuse."""
    client, token, runtime = make_client(tmp_path)
    csrf, fingerprint, revision = overlay_form(client, token)
    assert revision == 0
    overlay = settings_path(runtime.cfg.state_path)
    # Another writer saves the same settings: the revision moves, the merged configuration does not, so
    # only the submitted revision can tell that this page is stale.
    save_settings(overlay, {}, now=NOW + 1)
    assert load_settings_document(overlay)["revision"] == 1
    response = client.post(
        "/config/settings",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "revision": str(revision),
            "poll_interval": "30s",
            "hidden_source_hosts": "",
            "quiet_hours": "",
        },
        follow_redirects=False,
    )
    assert response.status_code == 409
    assert "The configuration changed since this page was loaded" in response.text
    assert "Reload" in response.text
    stored = load_settings_document(overlay)
    assert stored["revision"] == 1, "the refused save wrote nothing"
    assert "poll_interval" not in stored["settings"], "the stale form's change never reaches the file"
    assert runtime.cfg.poll_interval_seconds == 900, "the stale save was not applied to the live runtime"
    assert runtime.overlay["revision"] == 0


def test_a_stale_configuration_form_keeps_the_newer_settings_in_the_file(tmp_path):
    client, token, runtime = make_client(tmp_path)
    csrf, fingerprint, revision = overlay_form(client, token)
    overlay = settings_path(runtime.cfg.state_path)
    newer = {"poll_interval": "12h", "quiet_hours": "22:00-07:00"}
    save_settings(overlay, newer, now=NOW + 1)
    response = client.post(
        "/config/settings",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "revision": str(revision),
            "poll_interval": "30s",
            "hidden_source_hosts": "",
            "quiet_hours": "",
        },
        follow_redirects=False,
    )
    assert response.status_code == 409
    assert "The configuration changed since this page was loaded" in response.text
    assert load_settings(overlay) == newer, "the newer settings are still in the file"
    assert runtime.cfg.poll_interval_seconds == 900, "nothing was applied from the stale form"


def test_a_settings_save_from_the_rendered_revision_redirects_to_the_new_one(tmp_path):
    client, token, runtime = make_client(tmp_path)
    csrf, fingerprint, revision = overlay_form(client, token)
    response = client.post(
        "/config/settings",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "revision": str(revision),
            "poll_interval": "30s",
            "hidden_source_hosts": "",
            "quiet_hours": "",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/config?saved=1"
    assert load_settings(settings_path(runtime.cfg.state_path))["poll_interval"] == "30s"
    assert runtime.cfg.poll_interval_seconds == 30


def test_a_settings_form_with_a_malformed_revision_is_a_reloadable_bad_request(tmp_path):
    client, token, runtime = make_client(tmp_path)
    csrf, fingerprint, _ = overlay_form(client, token)
    response = client.post(
        "/config/settings",
        data={"csrf": csrf, "fingerprint": fingerprint, "revision": "not-a-revision", "poll_interval": "30s"},
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert "Reload" in response.text
    assert not settings_path(runtime.cfg.state_path).exists(), "a malformed revision writes nothing"


def test_a_bad_quiet_hours_window_is_refused_by_the_form_without_echoing_it(tmp_path):
    client, token, runtime = make_client(tmp_path, body="sources: []\nnotifiers: []\n")
    csrf, fingerprint = config_form(client, token)
    response = client.post(
        "/config/settings",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "poll_interval": "15m",
            "hidden_source_hosts": "",
            "quiet_hours": "night-shift",
        },
    )
    assert response.status_code == 400
    assert "22:00-07:00" in response.text
    assert "night-shift" not in response.text
    assert not settings_path(runtime.cfg.state_path).exists(), "a refused window writes nothing"


def test_a_yaml_webhook_secret_survives_a_notifier_form_save(tmp_path):
    body = "sources: []\nnotifiers:\n  - id: hooks\n    type: webhook\n    url: ${HOOK}\n    secret: ${SIGNING}\n"
    environment = {"HOOK": "https://hooks.example.net/x", "SIGNING": "s3cret-value"}
    client, token, runtime = make_client(tmp_path, body=body, environment=environment)
    assert runtime.notifiers[0].secret == "s3cret-value"
    csrf, fingerprint = config_form(client, token)
    page = client.get("/config").text
    assert "name='field:hooks:secret'" in page, "the secret can be edited as a reference"
    assert "value='${SIGNING}'" in page
    assert "s3cret-value" not in page, "the credential value never reaches the page"
    # A submission without the secret field (an older page, a partial POST) must not unsign the webhook.
    saved = client.post(
        "/config/notifiers",
        data={"csrf": csrf, "fingerprint": fingerprint, "enabled:hooks": "1"},
        follow_redirects=False,
    )
    assert saved.status_code == 303, saved.text
    assert "secret" not in load_settings(settings_path(runtime.cfg.state_path))["notifiers"][0], (
        "the credential stays in the YAML and is carried over by id"
    )
    assert runtime.cfg.notifiers[0]["secret"] == "s3cret-value"
    assert runtime.notifiers[0].secret == "s3cret-value"
    assert "s3cret-value" not in settings_path(runtime.cfg.state_path).read_text()


def test_a_new_webhook_secret_is_entered_and_stored_as_a_reference(tmp_path):
    environment = {"HOOK": "https://hooks.example.net/x", "SIGNING": "s3cret-value"}
    # The form may only name a variable the YAML lists: that is what makes a reference here the operator's choice.
    body = "sources: []\nnotifiers: []\noverlay_references: [HOOK, SIGNING]\n"
    client, token, runtime = make_client(tmp_path, body=body, environment=environment)
    csrf, fingerprint = config_form(client, token)
    saved = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "new:id": "hooks",
            "new:type": "webhook",
            "new:reference": "${HOOK}",
            "new:secret": "${SIGNING}",
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303, saved.text
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert overlay["notifiers"][0]["secret"] == "${SIGNING}"
    assert runtime.notifiers[0].secret == "s3cret-value"
    assert "s3cret-value" not in settings_path(runtime.cfg.state_path).read_text()


def test_the_log_notifier_is_added_from_the_form_without_a_url(tmp_path):
    client, token, runtime = make_client(tmp_path)
    csrf, fingerprint = config_form(client, token)
    saved = client.post(
        "/config/notifiers",
        data={"csrf": csrf, "fingerprint": fingerprint, "new:id": "shadow", "new:type": "log"},
        follow_redirects=False,
    )
    assert saved.status_code == 303, saved.text
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert overlay["notifiers"] == [{"id": "shadow", "type": "log"}], "a log channel needs no url or reference"
    assert [notifier.id for notifier in runtime.notifiers] == ["shadow"]
    rendered = client.get(saved.headers["location"])
    assert rendered.status_code == 200, rendered.text
    assert "shadow" in rendered.text, "the page the browser is sent to lists the new channel"


def test_a_literal_webhook_secret_is_refused_by_the_form(tmp_path):
    environment = {"HOOK": "https://hooks.example.net/x"}
    client, token, runtime = make_client(tmp_path, body="sources: []\nnotifiers: []\n", environment=environment)
    csrf, fingerprint = config_form(client, token)
    response = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "new:id": "hooks",
            "new:type": "webhook",
            "new:reference": "${HOOK}",
            "new:secret": "s3cret-value",
        },
    )
    assert response.status_code == 400
    assert "reference" in response.text
    assert "s3cret-value" not in response.text
    assert not settings_path(runtime.cfg.state_path).exists()


# --- /advisories/{identifier} ------------------------------------------------------------------


def advisory_state() -> dict:
    state = core.new_state()
    record = snapshot(
        NOW,
        "critical",
        "Vendor Feed",
        "CRITICAL: CVE-2026-1000 in widget",
        "CVE-2026-1000",
        "critical",
        9.8,
        ["discord", "phone"],
    )
    record["levels"]["CVE-2026-1001"] = "warning"
    record["scores"]["CVE-2026-1001"] = 5.0
    state["seen"]["CVE-2026-1000"] = record
    state["seen"]["CVE-2026-LEGACY"] = seen(NOW - 100, "delivered")
    state["pending"] = [pending_entry("CVE-2026-3000", kev_only=["CVE-2026-3001"])]
    # A pending message wins over a parked one that claims the same identifier.
    state["parked"] = [parked_entry("CVE-2026-4000"), parked_entry("CVE-2026-3000", title="PARKED-DUPLICATE")]
    # The first claim owns it: the pending message is queued before the seen record, so it wins.
    state["seen"]["CVE-2026-DUP"] = snapshot(
        NOW, "warning", "Seen source", "Seen title", "CVE-2026-DUP", "warning", 4.0, ["ops"]
    )
    state["pending"].append(pending_entry("CVE-2026-DUP", title="Pending title", tag="critical"))
    return state


def test_the_advisory_page_shows_the_delivery_snapshot(tmp_path):
    client, token, _ = make_client(tmp_path, state=advisory_state())
    sign_in(client, token)
    page = client.get(f"/advisories/{advisory_token('CVE-2026-1000')}")
    assert page.status_code == 200
    assert "CRITICAL: CVE-2026-1000 in widget" in page.text
    assert "Vendor Feed" in page.text and "critical" in page.text
    assert "href='https://vendor.example.net/advisories/CVE-2026-1000'" in page.text
    # The per-CVE levels and the scores the message was classified with, plus the notifiers that accepted it.
    assert "CVE-2026-1001" in page.text
    assert "<td>9.8</td>" in page.text and "<td>5</td>" in page.text
    assert "discord" in page.text and "phone" in page.text
    assert "2026-10-21 16:26" in page.text


def test_the_advisory_page_finds_a_pending_and_a_parked_message(tmp_path):
    """An identifier in both a pending and a parked message opens the first claim's page (the parked one)."""
    client, token, _ = make_client(tmp_path, state=advisory_state())
    sign_in(client, token)
    owned = client.get(f"/advisories/{advisory_token('CVE-2026-3000')}")
    assert owned.status_code == 200
    assert "parked" in owned.text
    assert "PARKED-DUPLICATE" in owned.text, "the earlier claim owns the identifier"
    assert "Parked (UTC)" in owned.text
    parked = client.get(f"/advisories/{advisory_token('CVE-2026-4000')}")
    assert parked.status_code == 200
    assert "parked" in parked.text
    assert "Parked (UTC)" in parked.text
    assert "2026-10-21 16:16" in parked.text  # parked_at, rendered as UTC


def test_an_unknown_identifier_is_a_404_page(tmp_path):
    client, token, _ = make_client(tmp_path, state=advisory_state())
    sign_in(client, token)
    response = client.get(f"/advisories/{advisory_token('CVE-2026-NOPE')}", headers={"accept": "text/html"})
    assert response.status_code == 404
    assert "no advisory" in response.text


def test_a_legacy_record_says_the_details_were_not_recorded(tmp_path):
    client, token, _ = make_client(tmp_path, state=advisory_state())
    sign_in(client, token)
    page = client.get(f"/advisories/{advisory_token('CVE-2026-LEGACY')}")
    assert page.status_code == 200
    assert "not recorded" in page.text
    assert "older version" in page.text
    # Neither a score nor a level is invented for a record that never held one.
    assert "9.8" not in page.text and "CVEs and levels" not in page.text
    assert "delivered" in page.text


def test_the_owning_message_wins_and_no_message_body_is_rendered(tmp_path):
    """The earlier queued message owns CVE-2026-DUP, so its page is shown; no message body is rendered."""
    client, token, _ = make_client(tmp_path, state=advisory_state())
    sign_in(client, token)
    duplicate = client.get(f"/advisories/{advisory_token('CVE-2026-DUP')}")
    assert "Pending title" in duplicate.text and "Seen title" not in duplicate.text
    for identifier in ("CVE-2026-3000", "CVE-2026-4000"):
        assert "BODY-MARKER" not in client.get(f"/advisories/{advisory_token(identifier)}").text
    assert "BODY-MARKER" not in client.get("/alerts").text


# --- per-entry queue actions -------------------------------------------------------------------


def test_core_releases_one_parked_message_by_position(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2", "warning")]
    save_state(tmp_path / "state.json", state)
    assert core.manage_parked_entry(JsonStore(tmp_path / "state.json"), 1, release=True, now=NOW) is True
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert [entry["ids"][0] for entry in stored["parked"]] == ["CVE-2026-1"]
    assert [entry["ids"][0] for entry in stored["pending"]] == ["CVE-2026-2"]
    released = stored["pending"][0]
    for gone in ("attempts", "first_attempt_at", "parked_at"):
        assert gone not in released, f"a released message must start its retry history again ({gone})"
    assert released["queued_at"] == NOW - 1200, "a release must not reset when the message was first queued"


def test_core_drops_one_parked_message_and_refuses_a_stale_position(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2", "warning")]
    save_state(tmp_path / "state.json", state)
    before = (tmp_path / "state.json").read_bytes()
    assert core.manage_parked_entry(JsonStore(tmp_path / "state.json"), 5, release=False, now=NOW) is False
    assert core.manage_parked_entry(JsonStore(tmp_path / "state.json"), -1, release=False, now=NOW) is False
    assert (tmp_path / "state.json").read_bytes() == before, "a stale position must not write the state"
    assert core.manage_parked_entry(JsonStore(tmp_path / "state.json"), 0, release=False, now=NOW) is True
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert [entry["ids"][0] for entry in stored["parked"]] == ["CVE-2026-2"]
    assert stored["seen"]["CVE-2026-1"]["outcome"] == "dropped"
    assert stored["pending"] == []


def test_the_parked_page_offers_one_action_per_row(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2", "warning")]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/parked").text
    assert "action='/parked/0/release'" in page and "action='/parked/1/drop'" in page
    assert 'action="/parked/release"' in page and 'action="/parked/drop"' in page, "the bulk forms stay"


def test_a_per_entry_release_or_drop_changes_exactly_one_message(tmp_path):
    first, second = parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2", "warning")
    state = core.new_state()
    state["parked"] = [first, second]
    client, token, _ = make_client(tmp_path, state=state)
    csrf = sign_in(client, token)
    released = client.post(
        "/parked/0/release", data={"csrf": csrf, "token": core.parked_token(first)}, follow_redirects=False
    )
    assert released.status_code == 303
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert [entry["ids"][0] for entry in stored["pending"]] == ["CVE-2026-1"]
    assert [entry["ids"][0] for entry in stored["parked"]] == ["CVE-2026-2"]

    dropped = client.post(
        "/parked/0/drop", data={"csrf": csrf, "token": core.parked_token(second)}, follow_redirects=False
    )
    assert dropped.status_code == 303
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert stored["parked"] == []
    assert stored["seen"]["CVE-2026-2"]["outcome"] == "dropped"
    assert "CVE-2026-1" not in stored["seen"], "a released message was never delivered, so it is not seen"
    assert [entry["ids"][0] for entry in stored["pending"]] == ["CVE-2026-1"]


def test_the_per_entry_queue_action_works_on_a_sqlite_store(tmp_path):
    """The queue action must read and write the configured store, not the file it used to live in."""
    first, second = parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2", "warning")
    state = core.new_state()
    state["parked"] = [first, second]
    client, token, runtime = make_client(tmp_path, state=state, storage=f"sqlite:///{tmp_path}/state.db")
    assert not (tmp_path / "state.json").exists(), "a SQLite instance must not touch the JSON file"
    csrf = sign_in(client, token)
    assert "CVE-2026-2" in client.get("/parked").text, "the page reads the same store"

    released = client.post(
        "/parked/0/release", data={"csrf": csrf, "token": core.parked_token(first)}, follow_redirects=False
    )
    assert released.status_code == 303
    stored = runtime.cfg.store().load()
    assert [entry["ids"][0] for entry in stored["pending"]] == ["CVE-2026-1"]
    assert [entry["ids"][0] for entry in stored["parked"]] == ["CVE-2026-2"]

    dropped = client.post(
        "/parked/0/drop", data={"csrf": csrf, "token": core.parked_token(second)}, follow_redirects=False
    )
    assert dropped.status_code == 303
    stored = runtime.cfg.store().load()
    assert stored["parked"] == []
    assert stored["seen"]["CVE-2026-2"]["outcome"] == "dropped"


def test_a_stale_parked_index_is_a_404(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1")]
    client, token, _ = make_client(tmp_path, state=state)
    csrf = sign_in(client, token)
    before = (tmp_path / "state.json").read_bytes()
    response = client.post("/parked/7/release", data={"csrf": csrf, "token": "0" * 16}, headers={"accept": "text/html"})
    assert response.status_code == 404
    assert "no parked message at position 7" in response.text
    assert (tmp_path / "state.json").read_bytes() == before


def test_a_per_entry_parked_post_without_the_row_token_is_refused(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1")]
    client, token, _ = make_client(tmp_path, state=state)
    csrf = sign_in(client, token)
    before = (tmp_path / "state.json").read_bytes()
    for data in (
        {"csrf": csrf},
        {"csrf": csrf, "token": ""},
        {"csrf": csrf, "token": "not-a-token"},
        {"csrf": csrf, "token": "é" * 16},
    ):
        response = client.post("/parked/0/release", data=data, headers={"accept": "text/html"})
        assert response.status_code == 400, data
        assert "row token" in response.text
    assert (tmp_path / "state.json").read_bytes() == before


def test_a_per_entry_parked_post_needs_the_form_token(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1")]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert client.post("/parked/0/release", follow_redirects=False).status_code == 403
    assert client.post("/parked/0/drop", follow_redirects=False).status_code == 403
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert len(stored["parked"]) == 1 and stored["seen"] == {}


def test_a_per_entry_parked_post_answers_409_while_a_pass_holds_the_lock(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1")]
    client, token, runtime = make_client(tmp_path, state=state)
    csrf = sign_in(client, token)
    with state_lock(runtime.cfg.state_path):
        response = client.post(
            "/parked/0/release",
            data={"csrf": csrf, "token": core.parked_token(state["parked"][0])},
            headers={"accept": "text/html"},
        )
    assert response.status_code == 409
    assert "holds the state lock" in response.text
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert len(stored["parked"]) == 1


def bulk_digests(client: TestClient) -> dict[str, str]:
    """The queue digest each bulk form on the rendered parked page submits, by the action it posts to."""
    page = client.get("/parked").text
    forms = re.findall(r'<form method="post" action="(/parked/(?:release|drop))">(.*?)</form>', page, re.S)
    digests = {}
    for action, body in forms:
        match = re.search(r"name=['\"]digest['\"] value=['\"]([0-9a-f]{16})['\"]", body)
        assert match, f"the {action} form carries no queue digest"
        digests[action] = match.group(1)
    return digests


def test_the_bulk_parked_actions_still_release_and_drop(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2", "warning")]
    client, token, _ = make_client(tmp_path, state=state)
    csrf = sign_in(client, token)
    digest = bulk_digests(client)["/parked/release"]
    assert (
        client.post("/parked/release", data={"csrf": csrf, "digest": digest}, follow_redirects=False).status_code == 303
    )
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert stored["parked"] == [] and [entry["ids"][0] for entry in stored["pending"]] == ["CVE-2026-1", "CVE-2026-2"]

    state["parked"] = [parked_entry("CVE-2026-3")]
    save_state(runtime_state_path(tmp_path), state)
    digest = bulk_digests(client)["/parked/drop"]
    # Dropping the queue takes two requests: the bulk form only shows what it would discard, and the confirm
    # button on that page drops it.
    assert client.post("/parked/drop", data={"csrf": csrf, "digest": digest}, follow_redirects=False).status_code == 200
    assert len(load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")["parked"]) == 1
    confirmed = client.post("/parked/drop/confirm", data={"csrf": csrf, "digest": digest}, follow_redirects=False)
    assert confirmed.status_code == 303
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert stored["parked"] == [] and stored["seen"]["CVE-2026-3"]["outcome"] == "dropped"


# --- the bulk actions act on the queue the operator saw (W4) -----------------------------------


def test_a_bulk_parked_form_carries_a_digest_that_moves_with_the_queue(tmp_path):
    first, second = parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2", "warning")
    state = core.new_state()
    state["parked"] = [first, second]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    digests = bulk_digests(client)
    assert set(digests) == {"/parked/release", "/parked/drop"}
    assert len(set(digests.values())) == 1, "both forms name the same queue"
    for changed in ([first], [second, first], [first, second, parked_entry("CVE-2026-3")]):
        state["parked"] = changed
        save_state(runtime_state_path(tmp_path), state)
        assert bulk_digests(client)["/parked/release"] != digests["/parked/release"], [e["ids"] for e in changed]


@pytest.mark.parametrize("action", ["release", "drop"])
def test_a_bulk_parked_action_refuses_a_queue_that_changed_since_its_page(tmp_path, action):
    """ "Release all" acted on whatever was queued when the form arrived, not on what the page listed (W4)."""
    first, second = parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2", "warning")
    state = core.new_state()
    state["parked"] = [first, second]
    client, token, _ = make_client(tmp_path, state=state)
    csrf = sign_in(client, token)
    digest = bulk_digests(client)[f"/parked/{action}"]
    state["parked"] = [first, second, parked_entry("CVE-2026-3", "warning")]  # parked after the page was rendered
    save_state(runtime_state_path(tmp_path), state)
    before = (tmp_path / "state.json").read_bytes()
    refused = client.post(f"/parked/{action}", data={"csrf": csrf, "digest": digest}, follow_redirects=False)
    assert refused.status_code == 409
    assert "nothing was changed" in refused.text
    assert "will be discarded" not in refused.text, "a stale form gets no confirmation to confirm"
    assert (tmp_path / "state.json").read_bytes() == before, "a refused bulk action writes nothing"
    # The operator reloads, sees all three, and decides again.
    fresh = bulk_digests(client)[f"/parked/{action}"]
    assert fresh != digest
    if action == "drop":
        # The form only shows what a drop would discard; the confirm button on that page performs it.
        shown = client.post("/parked/drop", data={"csrf": csrf, "digest": fresh}, follow_redirects=False)
        assert shown.status_code == 200
        action = "drop/confirm"
    accepted = client.post(f"/parked/{action}", data={"csrf": csrf, "digest": fresh}, follow_redirects=False)
    assert accepted.status_code == 303
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert stored["parked"] == []


@pytest.mark.parametrize("digest", [None, "", "not-a-digest", "0" * 16, "G" * 16, "é" * 16])
@pytest.mark.parametrize("action", ["release", "drop", "drop/confirm"])
def test_a_bulk_parked_post_without_a_matching_digest_is_refused(tmp_path, action, digest):
    """A form that names no queue cannot be defaulted to "whatever is queued now" (W4)."""
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1")]
    client, token, _ = make_client(tmp_path, state=state)
    csrf = sign_in(client, token)
    before = (tmp_path / "state.json").read_bytes()
    data = {"csrf": csrf} if digest is None else {"csrf": csrf, "digest": digest}
    refused = client.post(f"/parked/{action}", data=data, follow_redirects=False)
    assert refused.status_code == 409
    assert (tmp_path / "state.json").read_bytes() == before


def test_core_bulk_parked_refuses_a_queue_other_than_the_one_expected(tmp_path):
    """``manage_parked`` compares against the queue it loads and then changes; the command line passes nothing."""
    entries = [parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2", "warning")]
    state = core.new_state()
    state["parked"] = list(entries)
    save_state(tmp_path / "state.json", state)
    store = JsonStore(tmp_path / "state.json")
    before = (tmp_path / "state.json").read_bytes()
    for wrong in (_parked_digest(entries[:1]), _parked_digest(entries[::-1]), _parked_digest([]), "zz", ""):
        assert core.manage_parked(store, release=True, now=NOW, expected=wrong) == 2, wrong
        assert (tmp_path / "state.json").read_bytes() == before, "a refusal writes nothing"
    assert core.manage_parked(store, release=True, now=NOW, expected=_parked_digest(entries)) == 0
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert stored["parked"] == [] and [entry["ids"][0] for entry in stored["pending"]] == ["CVE-2026-1", "CVE-2026-2"]
    # No expectation is the command line's: it acts on whatever is queued, and 0 stays "done".
    state = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    state["parked"] = [parked_entry("CVE-2026-3")]
    save_state(tmp_path / "state.json", state)
    assert core.manage_parked(store, release=False, now=NOW) == 0
    assert load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")["parked"] == []


# --- the bulk drop is confirmed on its own page, and every parked row explains itself -----------


def visible_text(page: str) -> str:
    """What a reader sees of a rendered page: no stylesheet, no tags, entities decoded, whitespace collapsed."""
    body = re.sub(r"<style>.*?</style>", " ", page, flags=re.S)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", body))).strip()


def parked_rows(page: str) -> list[tuple[dict[str, str], str]]:
    """Each row of the parked table as ({column heading: text}, its html), read the way a person reads it."""
    headings = [visible_text(heading) for heading in re.findall(r"<th\b[^>]*>(.*?)</th>", page, re.S)]
    rows = []
    for raw in re.findall(r"<tr>(.*?)</tr>", page, re.S):
        cells = [visible_text(cell) for cell in re.findall(r"<td\b[^>]*>(.*?)</td>", raw, re.S)]
        if cells:
            rows.append((dict(zip(headings, cells, strict=True)), raw))
    return rows


def drop_confirmation(client: TestClient, csrf: str):
    """Submit the bulk "Drop all" form as the parked page renders it; the answer is the confirmation page."""
    digest = bulk_digests(client)["/parked/drop"]
    return client.post("/parked/drop", data={"csrf": csrf, "digest": digest}, follow_redirects=False)


def confirm_form(page: str) -> dict[str, str]:
    """The fields of the form the confirmation page posts to /parked/drop/confirm, as a browser would send them."""
    form = re.search(r'<form method="post" action="/parked/drop/confirm">(.*?)</form>', page, re.S)
    assert form, "the confirmation page has no form that posts to /parked/drop/confirm"
    return dict(re.findall(r"name=['\"]([a-z]+)['\"] value=['\"]([^'\"]*)['\"]", form.group(1)))


def two_parked(tmp_path: Path):
    """A signed-in client over two parked messages, and its form token."""
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2", "warning")]
    client, token, _ = make_client(tmp_path, state=state)
    return client, sign_in(client, token)


def test_the_bulk_drop_form_lists_what_it_would_discard_and_changes_nothing(tmp_path):
    client, csrf = two_parked(tmp_path)
    before = (tmp_path / "state.json").read_bytes()
    shown = drop_confirmation(client, csrf)
    _assert_shell(shown, active="/parked", status=200)
    assert (tmp_path / "state.json").read_bytes() == before, "the bulk form asks; it discards nothing"
    text = visible_text(shown.text)
    assert "2 parked messages will be discarded; none of them is delivered and nothing is remediated" in text
    assert [cells["Title"] for cells, _ in parked_rows(shown.text)] == [
        "CRITICAL: CVE-2026-1 in libxml2",
        "WARNING: CVE-2026-2 in libxml2",
    ], "every message the drop would discard is listed, in queue order"
    assert "Drop 2 parked messages" in text, "the button that discards says how many it discards"


def test_a_single_parked_message_is_named_in_the_singular(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1")]
    client, token, _ = make_client(tmp_path, state=state)
    text = visible_text(drop_confirmation(client, sign_in(client, token)).text)
    assert "1 parked message will be discarded; it is not delivered and nothing is remediated" in text
    assert "1 parked messages" not in text and "Drop 1 parked message" in text


def test_the_confirm_form_names_the_queue_it_listed_and_carries_the_form_token(tmp_path):
    client, csrf = two_parked(tmp_path)
    digest = bulk_digests(client)["/parked/drop"]
    assert confirm_form(drop_confirmation(client, csrf).text) == {"csrf": csrf, "digest": digest}


def test_confirming_the_drop_discards_the_listed_messages_and_releases_none(tmp_path):
    client, csrf = two_parked(tmp_path)
    fields = confirm_form(drop_confirmation(client, csrf).text)
    confirmed = client.post("/parked/drop/confirm", data=fields, follow_redirects=False)
    assert confirmed.status_code == 303 and confirmed.headers["location"] == "/parked"
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert stored["parked"] == [] and stored["pending"] == []
    assert [stored["seen"][cve]["outcome"] for cve in ("CVE-2026-1", "CVE-2026-2")] == ["dropped", "dropped"]
    assert "Nothing is parked" in client.get("/parked").text


@pytest.mark.parametrize("change", ["added", "removed", "replaced"])
def test_a_queue_that_changed_after_the_confirmation_page_is_refused_on_confirm(tmp_path, change):
    """The confirm button acts on the queue its page listed: a message parked, released or swapped since is a 409."""
    first, second = parked_entry("CVE-2026-1"), parked_entry("CVE-2026-2", "warning")
    state = core.new_state()
    state["parked"] = [first, second]
    client, token, _ = make_client(tmp_path, state=state)
    csrf = sign_in(client, token)
    fields = confirm_form(drop_confirmation(client, csrf).text)
    state["parked"] = {
        "added": [first, second, parked_entry("CVE-2026-3", "warning")],
        "removed": [first],
        "replaced": [first, parked_entry("CVE-2026-9", "warning")],  # the same count, another message
    }[change]
    save_state(runtime_state_path(tmp_path), state)
    before = (tmp_path / "state.json").read_bytes()
    refused = client.post("/parked/drop/confirm", data=fields, follow_redirects=False)
    assert refused.status_code == 409
    assert "nothing was changed" in refused.text and "will be discarded" not in refused.text
    assert (tmp_path / "state.json").read_bytes() == before, "a refused confirmation writes nothing"


def test_cancelling_the_drop_leaves_every_message_parked(tmp_path):
    client, csrf = two_parked(tmp_path)
    before = (tmp_path / "state.json").read_bytes()
    shown = drop_confirmation(client, csrf)
    cancel = re.search(r"<a\b[^>]*\bhref='(/parked)'[^>]*>\s*Cancel\s*</a>", shown.text)
    assert cancel, "the confirmation page offers a way back that is a plain link, not a form"
    back = client.get(cancel.group(1))
    assert back.status_code == 200 and len(parked_rows(back.text)) == 2
    assert (tmp_path / "state.json").read_bytes() == before, "cancelling discards nothing"


def test_an_empty_queue_has_no_drop_to_confirm(tmp_path):
    """Only a script can post the bulk drop with nothing parked: there is no count to confirm, so it goes back."""
    client, token, _ = make_client(tmp_path)
    csrf = sign_in(client, token)
    sent = client.post("/parked/drop", data={"csrf": csrf, "digest": _parked_digest([])}, follow_redirects=False)
    assert sent.status_code == 303 and sent.headers["location"] == "/parked"


@pytest.mark.parametrize("path", ["/parked/drop", "/parked/drop/confirm"])
def test_a_get_request_cannot_drop_the_queue(tmp_path, path):
    client, _ = two_parked(tmp_path)
    before = (tmp_path / "state.json").read_bytes()
    assert client.get(path, follow_redirects=False).status_code == 405
    assert (tmp_path / "state.json").read_bytes() == before


def test_the_confirmation_page_needs_no_javascript(tmp_path):
    client, csrf = two_parked(tmp_path)
    shown = drop_confirmation(client, csrf)
    # The shared contract: no script element, no inline handler or style, and the CSP that forbids scripts outright.
    _assert_shell(shown, active="/parked", status=200)
    assert not re.search(r"\son[a-z]+\s*=", shown.text), "no event-handler attribute"
    assert "javascript:" not in shown.text.lower()
    # Both choices work as plain HTML: a submit button in a POST form, and a link.
    form = re.search(r'<form method="post" action="/parked/drop/confirm">(.*?)</form>', shown.text, re.S)
    assert form and "<button" in form.group(1) and "type='button'" not in form.group(1)


def test_both_drop_steps_need_a_session_and_the_form_token(tmp_path):
    client, csrf = two_parked(tmp_path)
    digest = bulk_digests(client)["/parked/drop"]
    before = (tmp_path / "state.json").read_bytes()
    for path in ("/parked/drop", "/parked/drop/confirm"):
        for data in ({"digest": digest}, {"csrf": "0" * 64, "digest": digest}):
            assert client.post(path, data=data, follow_redirects=False).status_code == 403, (path, data)
    assert (tmp_path / "state.json").read_bytes() == before
    # A caller with no session is sent to sign in, and nothing is dropped.
    client.cookies.clear()
    signed_out = client.post("/parked/drop/confirm", data={"csrf": csrf, "digest": digest}, follow_redirects=False)
    assert signed_out.status_code == 303 and signed_out.headers["location"] == "/login"
    assert (tmp_path / "state.json").read_bytes() == before


def test_each_parked_row_links_to_the_advisory_page_that_shows_that_message(tmp_path):
    """``/advisories/<id>`` shows the message that owns ``<id>``, so the link names an identifier the row owns."""
    first = parked_entry("CVE-2026-1", title="FIRST-MESSAGE", queued_at=NOW - 2000)
    second = parked_entry("CVE-2026-1", title="SECOND-MESSAGE", ids=["CVE-2026-1", "CVE-2026-2"], queued_at=NOW - 1000)
    state = core.new_state()
    state["parked"] = [first, second]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    rows = {cells["Title"]: raw for cells, raw in parked_rows(client.get("/parked").text)}
    # The earlier claim owns CVE-2026-1, so the second message links through the identifier only it owns.
    for title, owned in (("FIRST-MESSAGE", "CVE-2026-1"), ("SECOND-MESSAGE", "CVE-2026-2")):
        assert re.findall(r"href='(/advisories/[^']*)'", rows[title]) == [f"/advisories/{advisory_token(owned)}"]
        opened = client.get(f"/advisories/{advisory_token(owned)}")
        assert opened.status_code == 200 and title in opened.text, "the link opens the message it sits on"


def test_a_row_links_through_the_identifier_it_introduced_however_many_it_names(tmp_path):
    """The writer records ``fresh`` on every message; a message that names many identifiers owns only some."""
    named = [f"CVE-2026-{number}" for number in range(10, 16)]
    earlier = parked_entry("CVE-2026-10", title="EARLIER-MESSAGE", queued_at=NOW - 2000, ids=named[:5], fresh=named[:5])
    # Six identifiers, five of them already introduced by the earlier message: the one it owns is the last.
    later = parked_entry("CVE-2026-10", title="LATER-MESSAGE", queued_at=NOW - 1000, ids=named, fresh=named[5:])
    state = core.new_state()
    state["parked"] = [earlier, later]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    rows = {cells["Title"]: raw for cells, raw in parked_rows(client.get("/parked").text)}
    for title, owned in (("EARLIER-MESSAGE", named[0]), ("LATER-MESSAGE", named[5])):
        assert re.findall(r"href='(/advisories/[^']*)'", rows[title]) == [f"/advisories/{advisory_token(owned)}"]
        opened = client.get(f"/advisories/{advisory_token(owned)}")
        assert opened.status_code == 200 and title in opened.text, "the link opens the message it sits on"


def test_a_parked_row_that_owns_none_of_its_identifiers_still_links_to_their_advisory_page(tmp_path):
    """The page of an identifier is a row's evidence even when another message owns it: it shows that message."""
    owner = parked_entry("CVE-2026-1", title="OWNER-MESSAGE", queued_at=NOW - 2000, fresh=["CVE-2026-1"])
    mention = parked_entry("CVE-2026-1", title="MENTION-MESSAGE", queued_at=NOW - 1000, fresh=[])
    state = core.new_state()
    state["parked"] = [owner, mention]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    rows = {cells["Title"]: raw for cells, raw in parked_rows(client.get("/parked").text)}
    page = f"/advisories/{advisory_token('CVE-2026-1')}"
    for title in ("OWNER-MESSAGE", "MENTION-MESSAGE"):
        assert re.findall(r"href='(/advisories/[^']*)'", rows[title]) == [page], title
    opened = client.get(page)
    assert opened.status_code == 200 and "OWNER-MESSAGE" in opened.text, "the page shows the message that owns it"


def test_a_parked_row_keeps_its_link_when_a_newer_escalation_takes_the_advisory_page(tmp_path):
    """``/advisories/<id>`` opens the newest parked message that names <id>, so an escalation can take it over."""
    older = parked_entry(
        "CVE-2026-1", "warning", title="OLDER-MESSAGE", queued_at=NOW - 2000, parked_at=NOW - 1500, fresh=["CVE-2026-1"]
    )
    newer = parked_entry(
        "CVE-2026-1",
        kind="escalation",
        title="ESCALATION-MESSAGE",
        queued_at=NOW - 500,
        parked_at=NOW - 100,
        fresh=["CVE-2026-1"],
    )
    state = core.new_state()
    state["parked"] = [older, newer]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    rows = {cells["Title"]: raw for cells, raw in parked_rows(client.get("/parked").text)}
    page = f"/advisories/{advisory_token('CVE-2026-1')}"
    for title in ("OLDER-MESSAGE", "ESCALATION-MESSAGE"):
        assert re.findall(r"href='(/advisories/[^']*)'", rows[title]) == [page], title
    opened = client.get(page)
    assert opened.status_code == 200 and "ESCALATION-MESSAGE" in opened.text


def test_a_parked_message_that_names_no_identifier_is_listed_without_a_link(tmp_path):
    """There is no advisory page to send the reader to, and the row is still there to release or drop."""
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-1", title="NAMELESS-MESSAGE", ids=[], fresh=[])]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/parked")
    assert page.status_code == 200
    ((cells, raw),) = parked_rows(page.text)
    assert cells["Title"] == "NAMELESS-MESSAGE" and "/advisories/" not in raw
    assert "action='/parked/0/release'" in raw and "action='/parked/0/drop'" in raw


def test_a_parked_row_shows_its_attempts_and_the_channels_that_already_accepted_it(tmp_path):
    state = core.new_state()
    state["parked"] = [
        parked_entry("CVE-2026-1", title="ACCEPTED-BY-TWO", attempts=4, sent_to=["ops", "phone"]),
        parked_entry("CVE-2026-2", title="ACCEPTED-BY-NONE", attempts=7, sent_to=[]),
    ]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    rows = {cells["Title"]: cells for cells, _ in parked_rows(client.get("/parked").text)}
    assert rows["ACCEPTED-BY-TWO"]["Attempts"] == "4" and rows["ACCEPTED-BY-TWO"]["Accepted by"] == "ops, phone"
    assert rows["ACCEPTED-BY-NONE"]["Attempts"] == "7" and rows["ACCEPTED-BY-NONE"]["Accepted by"] == "(none recorded)"


def test_a_parked_row_says_so_when_the_state_holds_no_attempts_or_channels(tmp_path):
    """Nothing is invented for an older or hand-edited record: a missing or malformed value is not a count."""
    state = core.new_state()
    state["parked"] = [
        {"tag": "warning", "title": "BARE-MESSAGE", "ids": ["CVE-2026-1"]},
        parked_entry("CVE-2026-2", title="ODD-MESSAGE", attempts="3", sent_to={"ops": True}),
        parked_entry("CVE-2026-3", title="FLAG-MESSAGE", attempts=True, sent_to="ops"),
    ]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/parked")
    assert page.status_code == 200
    for cells, _ in parked_rows(page.text):
        assert cells["Attempts"] == "not recorded" and cells["Accepted by"] == "(none recorded)", cells["Title"]


def test_the_bulk_buttons_state_their_count_and_the_help_states_the_effect(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry(f"CVE-2026-{number}") for number in range(1, 4)]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/parked").text
    release = re.search(r'<form method="post" action="/parked/release">.*?<button[^>]*>(.*?)</button>', page, re.S)
    drop = re.search(r'<form method="post" action="/parked/drop">.*?<button[^>]*>(.*?)</button>', page, re.S)
    assert release and visible_text(release.group(1)) == "Release all (3)"
    assert drop and visible_text(drop.group(1)) == "Drop all (3)"
    text = visible_text(page)
    # What each action does is written down, for one row and for the whole queue.
    assert "Release returns a message to the delivery queue, where the next run retries it" in text
    assert "a channel that already accepted it is not sent it again" in text
    assert "Drop discards a message: it is not delivered and nothing is remediated" in text
    assert "Release all returns 3 parked messages to the delivery queue in one step" in text
    assert "Drop all shows what it would discard first, and discards only after you confirm" in text


def runtime_state_path(tmp_path: Path) -> Path:
    return tmp_path / "state.json"


# --- the routes form ---------------------------------------------------------------------------


def routes_page(client: TestClient, token: str = TOKEN) -> tuple[str, str, str]:
    """The login token, the form fingerprint and the /config page text."""
    csrf, fingerprint = config_form(client, token)
    return csrf, fingerprint, client.get("/config").text


def test_an_empty_routes_form_keeps_the_yaml_rules(tmp_path):
    client, token, runtime = make_client(tmp_path, body=ROUTES_CONFIG, environment=CHANNEL_ENV)
    csrf, fingerprint, page = routes_page(client, token)
    assert "route:1:source" in page and "route:2:source" in page and "route:3:source" in page
    assert "value='critical' selected" in page and "value='phone' selected" in page, "the form is prefilled"
    saved = client.post("/config/routes", data={"csrf": csrf, "fingerprint": fingerprint}, follow_redirects=False)
    assert saved.status_code == 303
    assert runtime.cfg.routes == ({"match": {"tag": "critical"}, "notifiers": ("phone",)},)
    assert runtime.cfg.default_notifiers == ("ops",)
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert "routes" not in overlay and "default" not in overlay, "an empty form leaves the YAML in force"


def test_a_route_added_on_the_form_is_used_by_the_next_pass(tmp_path):
    client, token, runtime = make_client(tmp_path, body=ROUTES_CONFIG, environment=CHANNEL_ENV)
    csrf, fingerprint, _ = routes_page(client, token)
    saved = client.post(
        "/config/routes",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            # The browser submits the rows it rendered: the critical rule stays, a nodejs rule is added.
            "route:1:tag": "critical",
            "route:1:notifiers": ["phone"],
            "route:2:source": "nodejs",
            "route:2:notifiers": ["ops"],
            "default": ["ops"],
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303
    assert runtime.cfg.routes == (
        {"match": {"tag": "critical"}, "notifiers": ("phone",)},
        {"match": {"source": "nodejs"}, "notifiers": ("ops",)},
    )
    # The next render is prefilled from the saved overlay, not from the YAML it replaced.
    rendered = client.get("/config").text
    assert "value='nodejs'" in rendered and "value='critical' selected" in rendered

    # The delivery step of the next pass, with the configuration the save made live.
    state = core.new_state()
    state["pending"].append(pending_entry("CVE-2026-1", source_id="nodejs", sent_to=[]))
    ops, phone = RecordingNotifier("ops"), RecordingNotifier("phone")
    assert core.deliver(
        state, [ops, phone], no_http, NOW, routes=runtime.cfg.routes, default=runtime.cfg.default_notifiers
    )
    assert [len(notifier.sent) for notifier in (ops, phone)] == [1, 0], "the nodejs rule selects ops only"

    state["pending"].append(pending_entry("CVE-2026-2", tag="critical", source_id="nodejs", sent_to=[]))
    assert core.deliver(
        state, [ops, phone], no_http, NOW, routes=runtime.cfg.routes, default=runtime.cfg.default_notifiers
    )
    assert [len(notifier.sent) for notifier in (ops, phone)] == [1, 1], "the first matching rule wins"


def test_a_route_may_select_a_notifier_the_overlay_added(tmp_path):
    body = (
        "sources: []\nnotifiers:\n  - id: phone\n    type: ntfy\n    url: ${PHONE_HOOK}\n    topic: alerts\n"
        "overlay_references: [OPS_HOOK]\n"
    )
    client, token, runtime = make_client(tmp_path, body=body, environment=CHANNEL_ENV)
    csrf, fingerprint, _ = routes_page(client, token)
    added = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "new:id": "ops",
            "new:type": "ntfy",
            "new:reference": "${OPS_HOOK}",
            "new:topic": "advisories",
        },
        follow_redirects=False,
    )
    assert added.status_code == 303
    csrf, fingerprint, _ = routes_page(client, token)
    selected = client.post(
        "/config/routes",
        data={"csrf": csrf, "fingerprint": fingerprint, "route:1:source": "nodejs", "route:1:notifiers": ["ops"]},
        follow_redirects=False,
    )
    assert selected.status_code == 303, selected.text
    assert runtime.cfg.routes == ({"match": {"source": "nodejs"}, "notifiers": ("ops",)},)


def test_an_invalid_route_renders_the_validator_error_and_writes_nothing(tmp_path):
    client, token, runtime = make_client(tmp_path, body=ROUTES_CONFIG, environment=CHANNEL_ENV)
    csrf, fingerprint, _ = routes_page(client, token)
    response = client.post(
        "/config/routes",
        data={"csrf": csrf, "fingerprint": fingerprint, "route:1:tag": "critical"},
    )
    assert response.status_code == 400
    assert "routes[1]: notifiers must be a non-empty list of notifier ids" in response.text
    assert not settings_path(runtime.cfg.state_path).exists(), "nothing is written when the validator refuses"
    assert runtime.cfg.routes == ({"match": {"tag": "critical"}, "notifiers": ("phone",)},)


def test_a_stale_routes_form_is_refused(tmp_path):
    client, token, runtime = make_client(tmp_path, body=ROUTES_CONFIG, environment=CHANNEL_ENV)
    csrf, stale_fingerprint, _ = routes_page(client, token)
    first = client.post(
        "/config/routes",
        data={"csrf": csrf, "fingerprint": stale_fingerprint, "route:1:source": "nodejs", "route:1:notifiers": ["ops"]},
        follow_redirects=False,
    )
    assert first.status_code == 303
    stale = client.post(
        "/config/routes",
        data={
            "csrf": csrf,
            "fingerprint": stale_fingerprint,
            "route:1:source": "other",
            "route:1:notifiers": ["phone"],
        },
        follow_redirects=False,
    )
    assert stale.status_code == 409
    assert runtime.cfg.routes == ({"match": {"source": "nodejs"}, "notifiers": ("ops",)},)


def test_the_routes_overlay_stores_ids_and_never_a_channel_secret(tmp_path):
    client, token, runtime = make_client(tmp_path, body=ROUTES_CONFIG, environment=CHANNEL_ENV)
    csrf, fingerprint, _ = routes_page(client, token)
    saved = client.post(
        "/config/routes",
        data={"csrf": csrf, "fingerprint": fingerprint, "route:1:source": "nodejs", "route:1:notifiers": ["ops"]},
        follow_redirects=False,
    )
    assert saved.status_code == 303
    overlay = settings_path(runtime.cfg.state_path).read_text()
    assert "ops" in overlay
    for secret in CHANNEL_ENV.values():
        assert secret not in overlay
        assert "url" not in overlay


# --- scripts/capture_screenshots.py ------------------------------------------------------------


def load_capture_module():
    path = Path(__file__).resolve().parent.parent / "scripts" / "capture_screenshots.py"
    spec = importlib.util.spec_from_file_location("capture_screenshots_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_screenshot_demo_data_names_no_estate_identifier():
    capture = load_capture_module()
    document = yaml.safe_load(capture.demo_config(Path("data/state.json")))
    catalogue = products.load_catalogue()
    feeds = {feed.url for product in catalogue.products for feed in product.feeds} | {catalogue.broad_feed.url}
    assert {source["url"] for source in document["sources"]} <= feeds, "only public catalogue feeds"
    for notifier in document["notifiers"]:
        assert notifier["url"].startswith("${"), "a channel credential is only ever a reference"
    state = capture.demo_state(now=NOW)
    assert {row[2] for row in capture.DEMO_ADVISORIES} <= set(state["seen"])
    assert all(re.fullmatch(r"CVE-2099-\d+|GHSA-2099-demo-\w+|DSA-\d+-\d+", one) for one in state["seen"])
    links = {message["link"] for message in state["deliveries"].values() if message.get("link")}
    assert links and all(urllib.parse.urlsplit(link).hostname == "vendor.example.com" for link in links)


def test_the_screenshot_pages_show_the_evidence_and_the_product_picker(tmp_path):
    """The pictures are of what real passes wrote: the evidence of one CVE, the panel rule and the picker."""
    capture = load_capture_module()
    path = tmp_path / "config.yml"
    path.write_text(capture.demo_config(tmp_path / "state.json"), encoding="utf-8")
    capture.demo_watchlist(tmp_path / "state.json")
    state = capture.demo_state(now=NOW)
    save_state(tmp_path / "state.json", state)
    environment = capture.demo_environment(TOKEN)
    runtime = Runtime.build(path, environment)
    try:
        client = TestClient(create_app(runtime, environment))
        sign_in(client)
        pages = {name: client.get(url) for name, url in capture.PAGES}
    finally:
        runtime.detach_redaction()
    assert {name: page.status_code for name, page in pages.items()} == dict.fromkeys(pages, 200)
    evidence = html.unescape(pages["advisory"].text)
    for shown in ("EXPLOITED: ", "Measured values", "listed, added ", "active", "CNA", "GHSA/OSV", "CWE-94"):
        assert shown in evidence, shown
    for product in capture.DEMO_TICKS:
        assert f"name='product' value='{product}'" in pages["products"].text
    assert "drops the Debian advisories" not in pages["products"].text, "no warning banner in the picture"
    assert {"delivered", "panel", "suppressed"} <= {record["outcome"] for record in state["seen"].values()}
    assert not state["pending"] and not state["parked"] and all(run["code"] == 0 for run in state["runs"])


def test_the_capture_script_refuses_a_missing_playwright_with_the_documented_message(monkeypatch):
    capture = load_capture_module()
    monkeypatch.setitem(sys.modules, "playwright", None)
    with pytest.raises(SystemExit) as refused:
        capture.load_playwright()
    message = str(refused.value)
    assert "uv run --with playwright python scripts/capture_screenshots.py" in message
    assert "playwright install chromium" in message


def test_the_overlay_routes_replace_the_yaml_block_and_one_validator_checks_membership(tmp_path):
    path = tmp_path / "config.yml"
    path.write_text(
        "sources: []\n"
        "notifiers:\n"
        "  - id: ops\n    type: ntfy\n    url: https://ntfy.example.net/ops\n    topic: advisories\n"
        "  - id: phone\n    type: ntfy\n    url: https://ntfy.example.net/phone\n    topic: alerts\n"
        "routes:\n"
        "  - match: {tag: critical}\n    notifiers: [phone]\n"
        "default: [ops]\n"
        f"state_path: {tmp_path}/state.json\n"
    )
    overlay = {"routes": [{"match": {"source": "nodejs"}, "notifiers": ["ops"]}], "default": ["phone"]}
    cfg = load_config(path, {}, settings=overlay)
    assert cfg.routes == ({"match": {"source": "nodejs"}, "notifiers": ("ops",)},)
    assert cfg.default_notifiers == ("phone",)
    # Membership is judged after the merge by the configuration validator, not by the overlay's own check.
    with pytest.raises(ConfigError, match="not an enabled notifier"):
        load_config(
            path,
            {},
            settings={"routes": [{"match": {"tag": "critical"}, "notifiers": ["ghost"]}]},
        )


#: The exact policy every page carries. Pinned here so a change to it is a deliberate change, not drift.
EXPECTED_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)


def _assert_shell(response, *, active: str, status: int) -> None:
    """The contract every page shares, whatever its status code, body or session."""
    assert response.status_code == status
    assert response.headers["content-security-policy"] == EXPECTED_CSP
    text = response.text
    assert "<html lang='en'>" in text
    assert "<meta name='viewport'" in text
    title = re.search(r"<title>(.*?)</title>", text)
    assert text.count("<title>") == 1 and text.count("</title>") == 1
    assert title is not None
    heading = re.search(r"<h1>(.*?)</h1>", text)
    assert text.count("<h1>") == 1 and heading is not None
    assert title.group(1) == f"{heading.group(1)} · advisory-radar", "the tab names the page it shows"
    assert text.count("<style>") == 1 and text.count("</style>") == 1, "one inline stylesheet"
    assert text.count("<main") == 1 and "<main id='main'>" in text
    assert "<a class='skip' href='#main'>Skip to content</a>" in text
    assert "<script" not in text and " onclick=" not in text and " style=" not in text
    # The stylesheet names the selector too, so the attribute is counted with its leading space.
    assert text.count(" aria-current='page'") == (1 if active else 0)
    if active:
        assert f"<a href='{active}' aria-current='page'>" in text


def test_every_page_carries_the_same_shell(tmp_path):
    """One shell on every page: a language, a viewport, one title, one h1, one current section.

    A rendered page cannot be unit-tested for its look, but the contract the stylesheet, the navigation and
    the security headers depend on can: an error page and a signed-out page included, so a page added later
    cannot quietly lose its landmarks, its per-page title or its session chrome.
    """
    state = core.new_state()
    state["seen"]["CVE-2026-1"] = {"at": NOW, "outcome": "delivered", "tag": "critical", "title": "Seen"}
    client, token, _ = make_client(tmp_path, state=state)
    csrf = sign_in(client, token)
    assert csrf
    pages = {
        "/": "/",
        "/inbox": "/inbox",
        "/alerts": "/alerts",
        "/parked": "/parked",
        "/config": "/config",
        "/sources": "/sources",
        "/watchlist": "/watchlist",
        "/watchlist/products": "/watchlist",
        "/inventory": "/inventory",
        "/runs": "/runs",
        "/thresholds": "/config",
        f"/advisories/{advisory_token('CVE-2026-1')}": "/alerts",
    }
    # A page route added later must join this test instead of silently going unchecked.
    served = {
        route.path
        for route in client.app.routes
        if "GET" in (getattr(route, "methods", None) or set()) and "{" not in getattr(route, "path", "")
    }
    assert served - set(pages) == {"/login", "/healthz", "/readyz", "/metrics", "/api/state", "/openapi.json"}
    for path, active in pages.items():
        response = client.get(path, headers={"accept": "text/html"})
        _assert_shell(response, active=active, status=200)
        assert 'action="/logout"' in response.text, f"{path} must offer sign out"

    # An unknown identifier is a 404 of the section it was reached from, chrome included.
    missing = client.get(f"/advisories/{advisory_token('CVE-2026-404')}", headers={"accept": "text/html"})
    _assert_shell(missing, active="/alerts", status=404)
    assert 'action="/logout"' in missing.text

    # A refused save is an authenticated configuration page, not a bare error.
    stale = client.post(
        "/config/settings",
        data={"csrf": csrf, "fingerprint": "0" * 64},
        headers={"accept": "text/html"},
    )
    _assert_shell(stale, active="/config", status=409)
    assert 'action="/logout"' in stale.text

    # The scope page refuses a page rendered against another document the same way, chrome included.
    stale_scope = client.post(
        "/watchlist",
        data={
            "csrf": csrf,
            "fingerprint": "0" * 64,
            "debian_packages": "*",
            "excluded_products": "",
            "new:id": "",
            "new:aliases": "",
            "new:domains": "",
        },
        headers={"accept": "text/html"},
    )
    _assert_shell(stale_scope, active="/watchlist", status=409)
    assert 'action="/logout"' in stale_scope.text

    # A refused form token still renders the section the action came from.
    for path, active in (("/run", "/"), ("/reload", "/config"), ("/logout", "")):
        refused = client.post(path, data={"csrf": "0" * 64}, headers={"accept": "text/html"})
        _assert_shell(refused, active=active, status=403)

    # Signed out: the brand alone, the login page still signs in, and the throttle has a page too.
    client.cookies.clear()
    login = client.get("/login", headers={"accept": "text/html"})
    _assert_shell(login, active="", status=200)
    assert "<nav class='links'" not in login.text
    for _ in range(6):
        throttled = client.post("/login", data={"token": "nope"}, headers={"accept": "text/html"})
        if throttled.status_code == 429:
            break
    else:
        raise AssertionError("six wrong tokens must be refused by the login throttle")
    _assert_shell(throttled, active="", status=429)


def test_a_stored_value_is_data_not_a_lookup_key(tmp_path):
    """A malformed stored value is shown as the absence it is; it used to raise or render a Python repr.

    The state loader validates the document's shape, not each field's type, so a hand-edited record can hold a
    list where a string or an integer belongs. Nothing rendered may hash that value or show its repr: the
    alert list, the advisory page, the parked queue, the dashboard and the run history are all checked.
    """
    state = core.new_state()
    state["seen"]["CVE-2026-1"] = {
        "at": NOW,
        "outcome": ["delivered"],
        "tag": ["critical"],
        "title": {"unexpected": "mapping"},
        "link": ["https://vendor.example.net/advisory"],
        "ids": ["CVE-2026-1", {"nested": "mapping"}],
        "levels": {"CVE-2026-1": ["critical"]},
        "scores": {"CVE-2026-1": {"unexpected": "mapping"}},
    }
    state["parked"] = [{"tag": ["critical"], "title": {"unexpected": "mapping"}, "ids": ["CVE-2026-2"]}]
    state["runs"] = [{"at": NOW, "code": ["0"], "sent": 0, "parked": 0, "pending": 0}]
    save_state(tmp_path / "state.json", state)
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    pages = ("/", "/alerts", "/parked", "/runs", f"/advisories/{advisory_token('CVE-2026-1')}")
    for path in pages:
        response = client.get(path)
        assert response.status_code == 200, path
        shown = html.unescape(response.text)
        for rendered in ("['delivered']", "['critical']", "{'unexpected'", "['0']"):
            assert rendered not in shown, f"{path} must not render {rendered}"
    # An unusable exit code is unknown, not a recorded failure.
    assert "<span class='badge badge-neutral'>?</span>" in client.get("/runs").text
    assert "<span class='badge badge-neutral'>?</span>" in client.get("/").text


# --- the unified inbox and the actionable dashboard ---------------------------------------------


def quiet_window_around(epoch: int) -> str:
    """A quiet window that contains ``epoch`` in the process's local time, whatever the host's zone is.

    ``delivery.is_held`` reads the window in local time, so a test that hard-coded 22:00-07:00 would only
    hold when the machine happened to be at night. Centring the window on the tested moment makes the answer
    a property of the code, not of the host clock.
    """
    moment = datetime.fromtimestamp(epoch)
    minutes = moment.hour * 60 + moment.minute
    start, end = (minutes - 30) % 1440, (minutes + 30) % 1440
    return f"{start // 60:02d}:{start % 60:02d}-{end // 60:02d}:{end % 60:02d}"


def test_the_inbox_lists_a_queued_advisory_and_its_alias_before_and_after_delivery(tmp_path):
    """Both identifiers of one message are discoverable in the queue and in the history, and neither is merged."""
    queued = core.new_state()
    entry = pending_entry("CVE-2026-7000")
    entry["ids"] = ["CVE-2026-7000", "GHSA-aaaa-bbbb-cccc"]
    entry["cves"] = ["CVE-2026-7000"]
    entry["source_id"] = "vendor-feed"
    entry["queued_at"] = NOW - 3600
    queued["pending"] = [entry]

    client, token, _ = make_client(tmp_path, state=queued)
    sign_in(client, token)
    page = client.get("/inbox").text
    assert "CVE-2026-7000" in page and "GHSA-aaaa-bbbb-cccc" in page
    assert "held by the quiet window" not in page, "no window is configured, so nothing is held"
    assert "queued, not yet sent" in page
    assert "Related:" in page, "the alias of the same message is shown beside its own row"
    assert "not tracked" in page, "remediation is named as untracked, never inferred from transport"

    delivered = core.new_state()
    for identifier in ("CVE-2026-7000", "GHSA-aaaa-bbbb-cccc"):
        delivered["seen"][identifier] = {
            "at": NOW,
            "outcome": "delivered",
            "tag": "warning",
            "title": "WARNING: CVE-2026-7000 in nginx",
            "ids": ["CVE-2026-7000", "GHSA-aaaa-bbbb-cccc"],
            "link": "https://vendor.example.net/advisories/CVE-2026-7000",
            "source_id": "vendor-feed",
        }
    client, token, _ = make_client(tmp_path, state=delivered)
    sign_in(client, token)
    page = client.get("/inbox").text
    assert "CVE-2026-7000" in page and "GHSA-aaaa-bbbb-cccc" in page
    assert "delivered" in page and "accepted by a channel" in page
    assert "Related:" in page
    assert "not tracked" in page
    assert "remediated" not in page, "a delivered message must never read as a fixed vulnerability"


def test_inbox_filters_persist_through_pagination(tmp_path):
    """The held/queued filters stay on the page and on the Older link, and the second page keeps them."""
    window = quiet_window_around(NOW)
    body = f"sources: []\nnotifiers: []\nquiet_hours: {window}\n"
    state = core.new_state()
    for number in range(60):
        entry = pending_entry(f"CVE-2026-8{number:03d}")
        entry["queued_at"] = NOW - 60 * (number + 1)
        entry["source_id"] = "vendor-feed"
        state["pending"].append(entry)
    client, token, _ = make_client(tmp_path, body=body, state=state)
    sign_in(client, token)

    first = client.get("/inbox?state=held&tag=warning").text
    assert first.count("held by the quiet window") == 50, "one page of held rows, not the whole queue"
    assert "queued, not yet sent" not in first
    links = [html.unescape(link) for link in re.findall(r"href='(/inbox\?[^']*)'", first)]
    older = [link for link in links if "cursor=" in link]
    assert older, "a second page exists and the pager must link to it"
    assert "state=held" in older[0] and "tag=warning" in older[0]

    second = client.get(older[0]).text
    assert second.count("held by the quiet window") == 10
    assert "queued, not yet sent" not in second


def test_the_inbox_keeps_each_cve_of_one_message_on_its_own_row(tmp_path):
    """Grouping stops at the identifier: a multi-CVE message must not merge unrelated advisories."""
    state = core.new_state()
    entry = pending_entry("CVE-2026-9100")
    entry["ids"] = ["CVE-2026-9100", "CVE-2026-9101"]
    entry["cves"] = ["CVE-2026-9100", "CVE-2026-9101"]
    entry["levels"] = {"CVE-2026-9100": "critical", "CVE-2026-9101": "warning"}
    state["pending"] = [entry]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/inbox").text
    assert page.count("<tr>") == 3, "a header and one row per CVE, never one merged row"
    # Two advisory links and two related links: each identifier keeps its own row and names the other.
    assert page.count("href='/advisories/") == 4
    # Each row carries the level recorded for its own CVE, not the message's aggregate tag.
    assert primary_ids(client, "/inbox?state=open&tag=critical") == {"CVE-2026-9100"}
    assert primary_ids(client, "/inbox?state=open&tag=warning") == {"CVE-2026-9101"}
    dashboard = client.get("/").text
    assert re.search(r"Undelivered criticals</span><span class='stat-value'>1</span>", dashboard)


def test_the_inbox_shows_parked_and_carried_work(tmp_path):
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-4000")]
    state["carry"] = {
        "feed-a": [
            {
                "guid": "feed-a:item-1",
                "title": "Carried item",
                "link": "https://vendor.example.net/item-1",
                "published": NOW - 7200,
                "explicit": ["CVE-2026-9500"],
            },
            {"guid": "feed-a:item-2", "title": "Carried without an id", "link": "", "published": NOW - 1800},
        ]
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/inbox").text
    assert "awaiting a decision" in page, "a parked message is part of the inbox, not a separate queue"
    assert "awaiting classification" in page
    assert "CVE-2026-9500" in page
    assert "src:feed-a:item-2" in page, "work with no identifier is still discoverable by its own identity"


def test_the_dashboard_counts_link_to_the_views_they_describe(tmp_path):
    window = quiet_window_around(NOW)
    body = (
        "sources:\n"
        "  - id: feed-a\n"
        "    type: rss\n"
        "    url: https://feeds.example.com/a\n"
        "  - id: feed-b\n"
        "    type: rss\n"
        "    url: https://feeds.example.com/b\n"
        "    interval: 10m\n"
        "notifiers: []\n"
        f"quiet_hours: {window}\n"
    )
    state = core.new_state()
    critical = pending_entry("CVE-2026-6000", tag="critical")
    critical["queued_at"] = NOW - 7200
    critical["source_id"] = "vendor-feed"
    held = pending_entry("CVE-2026-6001")
    held["queued_at"] = NOW - 90
    held["source_id"] = "vendor-feed"
    state["pending"] = [critical, held]
    state["parked"] = [parked_entry("CVE-2026-4000")]
    state["carry"] = {"feed-a": [{"guid": "feed-a:item-1", "title": "Carried", "link": "", "published": NOW - 60}]}
    state["seen"]["CVE-2026-5000"] = seen(NOW - 60, "delivered")
    state["enrich_retry"] = {"vendor:item": NOW - 10}
    state["source_health"] = {
        "feed-a": {"at": NOW, "ok": False, "ok_at": 0, "items": 0, "error": "boom"},
        "feed-b": {"at": NOW - 5000, "ok": True, "ok_at": NOW - 5000, "items": 3, "error": ""},
    }
    state["runs"] = [{"at": NOW - 600, "finished_at": NOW - 540, "sent": 3, "parked": 0, "pending": 2, "code": 0}]
    client, token, _ = make_client(tmp_path, body=body, state=state)
    sign_in(client, token)
    page = client.get("/").text

    def tile(label: str, href: str) -> str:
        match = re.search(
            rf"<a href='{re.escape(href)}'><span class='stat-label'>{label}</span>"
            r"<span class='stat-value'>(\d+)</span>",
            page,
        )
        assert match, f"the {label} tile must link to {href}"
        return match.group(1)

    tiles = {
        "Undelivered criticals": (
            "/inbox?state=open&tag=critical",
            int(tile("Undelivered criticals", "/inbox?state=open&amp;tag=critical")),
        ),
        "Held by quiet hours": ("/inbox?state=held", int(tile("Held by quiet hours", "/inbox?state=held"))),
        "Parked": ("/inbox?state=parked", int(tile("Parked", "/inbox?state=parked"))),
        "Awaiting classification": (
            "/inbox?state=carried",
            int(tile("Awaiting classification", "/inbox?state=carried")),
        ),
    }
    assert {label: value for label, (_, value) in tiles.items()} == {
        "Undelivered criticals": 2,
        "Held by quiet hours": 1,
        "Parked": 1,
        "Awaiting classification": 1,
    }

    def rows_at(path: str) -> int:
        return client.get(path).text.count("<tr>") - 1

    for label, (path, value) in tiles.items():
        assert rows_at(path) == value, f"{label} must count exactly the rows its link renders"
    # Exit 0 with four items still owed says so: finishing is not the same as having nothing left.
    assert "4 item(s) still owed" in page
    assert "deferred work" in page
    assert "attempted 2026-10-21 16:16" in page
    assert "completed 2026-10-21 16:17" in page
    assert "last success 2026-10-21 16:17" in page
    assert "2h ago" in page, "the oldest recorded queue time reports the age its queued_at proves"
    # The queued fact counts the held warning too, and its view must show both unsent advisories.
    queued_fact = re.search(r"Queued advisories</dt><dd>(\d+) ", page)
    assert queued_fact and queued_fact.group(1) == "2"
    assert rows_at("/inbox?state=pending") == 2
    queued_view = client.get("/inbox?state=pending").text
    assert "CVE-2026-6000" in queued_view and "CVE-2026-6001" in queued_view
    # A calendar day, not a rolling cutoff: the count and the view it links to agree exactly.
    delivered_fact = re.search(r"Delivered today \(UTC\)</dt><dd>(\d+) ", page)
    assert delivered_fact and delivered_fact.group(1) == "1"
    assert "href='/inbox?state=delivered&amp;since=2026-10-21'>open the inbox</a>" in page
    assert rows_at("/inbox?state=delivered&since=2026-10-21") == 1
    assert "1 item(s) awaiting a retry" in page
    assert "2 <a class='small' href='/sources?state=unhealthy'>review sources</a>" in page


def test_a_legacy_run_says_the_completion_time_is_unknown(tmp_path):
    """A run record written before completion times existed must say not recorded, never invent one."""
    state = core.new_state()
    state["runs"] = [{"at": NOW - 60, "sent": 1, "parked": 0, "pending": 0, "code": 0}]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/").text
    assert "completed <span class='muted'>not recorded</span>" in page
    assert "last success 2026-10-21 16:25" in page, "the attempt time is the only time the record holds"


def test_the_sources_page_filters_by_health_state(tmp_path):
    body = (
        "sources:\n"
        "  - id: feed-a\n"
        "    type: rss\n"
        "    url: https://feeds.example.com/a\n"
        "  - id: feed-b\n"
        "    type: rss\n"
        "    url: https://feeds.example.com/b\n"
        "    interval: 10m\n"
        "notifiers: []\n"
    )
    state = core.new_state()
    state["source_health"] = {
        "feed-a": {"at": NOW, "ok": False, "ok_at": 0, "items": 0, "error": "boom"},
        "feed-b": {"at": NOW - 5000, "ok": True, "ok_at": NOW - 5000, "items": 3, "error": ""},
    }
    client, token, _ = make_client(tmp_path, body=body, state=state)
    sign_in(client, token)

    unhealthy = client.get("/sources?state=unhealthy").text
    assert "feed-a" in unhealthy and "feed-b" in unhealthy
    assert "failing" in unhealthy and "stale" in unhealthy
    stale = client.get("/sources?state=stale").text
    assert "feed-b" in stale and "feed-a" not in stale
    empty = client.get("/sources?state=ok").text
    assert "No source matches this state." in empty


def test_the_inbox_and_dashboard_survive_a_hand_edited_state(tmp_path):
    """The state is a file a person can edit: malformed rows are skipped, never raised out of a page."""
    state = core.new_state()
    state["pending"] = "not-a-list"
    state["parked"] = {"nope": True}
    state["carry"] = {"feed-a": "not-a-list", "feed-b": [None, {"guid": 5, "explicit": "CVE-2026-1"}]}
    state["deliveries"] = {"broken": "not-an-event"}
    state["seen"] = {"CVE-2026-1": "not-a-record", "CVE-2026-2": {"at": "soon", "outcome": 5}}
    state["runs"] = ["not-a-run", {"at": "soon", "code": "x", "finished_at": None}]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    inbox = client.get("/inbox")
    assert inbox.status_code == 200
    assert "CVE-2026-1" in inbox.text, "the carried row with a readable identifier is still shown"
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert "not recorded" in dashboard.text


def test_a_conamed_identifier_keeps_its_own_parked_state_and_severity(tmp_path):
    """A new message naming an already-parked CVE adds context; it cannot replace that CVE's own row."""
    state = core.new_state()
    state["parked"] = [parked_entry("CVE-2026-6100", tag="critical")]
    entry = pending_entry("CVE-2026-6101")
    entry["ids"] = ["CVE-2026-6100", "CVE-2026-6101"]
    entry["cves"] = ["CVE-2026-6101"]
    entry["levels"] = {"CVE-2026-6101": "warning"}
    entry["tag"] = "warning"
    entry["source_id"] = "vendor-feed"
    entry["queued_at"] = NOW - 60
    state["pending"] = [entry]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)

    page = client.get("/inbox").text
    assert "Also:" in page and "pending" in page, "the co-named pending message is shown as context"
    parked_view = client.get("/inbox?state=parked").text
    assert "CVE-2026-6100" in parked_view
    critical_view = client.get("/inbox?state=open&tag=critical").text
    assert "CVE-2026-6100" in critical_view, "the parked critical stays findable by its own severity"
    pending_view = client.get("/inbox?state=pending").text
    assert "CVE-2026-6101" in pending_view
    assert pending_view.count("<tr>") - 1 == 1, "a mention is context, not the identifier's transport state"
    assert "Related:" in pending_view, "the co-named parked CVE is still discoverable from the row"


def test_the_delivered_today_count_and_its_view_use_the_same_calendar_day(tmp_path):
    midnight = int(datetime(2026, 10, 21, tzinfo=UTC).timestamp())
    state = core.new_state()
    state["seen"]["CVE-2026-6200"] = seen(midnight - 1, "delivered")
    state["seen"]["CVE-2026-6201"] = seen(midnight + 1, "delivered")
    state["runs"] = [{"at": NOW, "finished_at": NOW, "sent": 2, "parked": 0, "pending": 0, "code": 0}]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/").text
    assert re.search(r"Delivered today \(UTC\)</dt><dd>1 ", page)
    view = client.get("/inbox?state=delivered&since=2026-10-21").text
    assert "CVE-2026-6201" in view
    assert "CVE-2026-6200" not in view, "the day starts at UTC midnight, not 24 hours before now"
    assert view.count("<tr>") - 1 == 1


def test_a_dropped_adobe_bulletin_keeps_its_dropped_state(tmp_path):
    state = core.new_state()
    state["deliveries"] = {
        "demo-adobe": {
            "kind": "adobe",
            "tag": "critical",
            "title": "CRITICAL: APSB-1 in Commerce",
            "link": "https://vendor.example.net/advisories/APSB-1",
            "ids": ["APSB-1"],
            "cves": ["CVE-2026-6300"],
            "at": NOW,
            "outcome": "dropped",
            "delivered_to": [],
        }
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/inbox").text
    assert "dropped" in page and "dropped before delivery" in page
    assert "notified from an event" not in page, "a dropped bulletin was never a notification"
    dropped = client.get("/inbox?state=dropped").text
    assert "APSB-1" in dropped and "CVE-2026-6300" in dropped
    assert "APSB-1" not in client.get("/inbox?state=notified").text


def test_inbox_source_text_and_date_filters_exclude_rows(tmp_path):
    state = core.new_state()
    state["seen"]["CVE-2026-6400"] = {
        "at": NOW - 100,
        "outcome": "delivered",
        "tag": "warning",
        "title": "WARNING: kernel panic in driver",
        "source_id": "feed-a",
    }
    state["seen"]["CVE-2026-6401"] = {
        "at": NOW - 200,
        "outcome": "delivered",
        "tag": "warning",
        "title": "WARNING: browser issue",
        "source_id": "feed-b",
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert "CVE-2026-6400" in client.get("/inbox?source=feed-a").text
    assert "CVE-2026-6401" not in client.get("/inbox?source=feed-a").text
    assert "CVE-2026-6400" in client.get("/inbox?q=kernel").text
    assert "CVE-2026-6401" not in client.get("/inbox?q=kernel").text
    assert "CVE-2026-6400" in client.get("/inbox?since=2026-10-21").text
    assert "CVE-2026-6400" not in client.get("/inbox?until=2026-10-20").text


def test_a_delivery_event_does_not_deliver_an_identifier_it_only_co_names(tmp_path):
    """A ``new`` event is the message, not its judgement: only the seen records pointing at it were delivered."""
    state = core.new_state()
    state["seen"]["CVE-2026-6500"] = {"at": NOW - 3600, "outcome": "suppressed"}
    state["seen"]["CVE-2026-6501"] = {"at": NOW, "outcome": "delivered", "delivery": "evt-1"}
    state.setdefault("deliveries", {})["evt-1"] = {
        "kind": "new",
        "tag": "critical",
        "title": "CRITICAL: CVE-2026-6501 in widget",
        "link": "https://vendor.example.net/advisories/CVE-2026-6501",
        "ids": ["CVE-2026-6500", "CVE-2026-6501"],
        "cves": ["CVE-2026-6501"],
        "levels": {"CVE-2026-6501": "critical"},
        "scores": {"CVE-2026-6501": 9.8},
        "at": NOW,
        "outcome": "delivered",
        "delivered_to": ["ops"],
        "source_id": "vendor-feed",
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/inbox").text
    assert "Also: notified" in page, "the co-named identifier keeps its suppression and shows the mention"
    assert primary_ids(client, "/inbox?state=delivered") == {"CVE-2026-6501"}
    assert primary_ids(client, "/inbox?state=suppressed") == {"CVE-2026-6500"}


def test_a_message_with_no_new_cves_does_not_own_a_claimed_cve(tmp_path):
    """An explicit empty judgement (``cves=[]``, ``levels={}``) leaves a co-named CVE as a mention, not work."""
    state = core.new_state()
    state["seen"]["CVE-2026-6600"] = seen(NOW - 3600, "delivered")
    entry = pending_entry("GHSA-aaaa-bbbb-cccc")
    entry["ids"] = ["GHSA-aaaa-bbbb-cccc", "CVE-2026-6600"]
    entry["cves"] = []
    entry["levels"] = {}
    entry["tag"] = "warning"
    entry["queued_at"] = NOW - 60
    entry["source_id"] = "vendor-feed"
    state["pending"] = [entry]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=pending") == {"GHSA-aaaa-bbbb-cccc"}
    assert primary_ids(client, "/inbox?state=delivered") == {"CVE-2026-6600"}
    assert "Also:" in client.get("/inbox").text


def test_a_carried_item_does_not_replace_an_identifier_it_only_co_names(tmp_path):
    """Carried work is unclassified: naming a delivered advisory must not promote it back into the queue."""
    state = core.new_state()
    state["seen"]["CVE-2026-6700"] = seen(NOW - 3600, "delivered")
    state["carry"] = {
        "feed-a": [
            {
                "guid": "feed-a:tail-1",
                "title": "Tail item",
                "link": "https://vendor.example.net/tail-1",
                "published": NOW - 60,
                "explicit": ["CVE-2026-6700", "CVE-2026-6701"],
            }
        ]
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=delivered") == {"CVE-2026-6700"}
    assert primary_ids(client, "/inbox?state=carried") == {"CVE-2026-6701"}
    assert "Also: carried" in client.get("/inbox").text


def test_two_carried_items_with_the_same_title_and_time_keep_both_facts(tmp_path):
    """Fact identity is message provenance, not (state, time, tag, title): a second item must not vanish."""
    state = core.new_state()
    state["seen"]["CVE-2026-6800"] = seen(NOW - 3600, "delivered")
    shared = {"title": "Same heading", "link": "", "published": NOW - 60}
    state["carry"] = {
        "feed-a": [
            {"guid": "feed-a:one", "explicit": ["CVE-2026-6800", "CVE-2026-6801"], **shared},
            {"guid": "feed-a:two", "explicit": ["CVE-2026-6800", "CVE-2026-6802"], **shared},
        ]
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/inbox").text
    assert page.count("<tr>") == 4, "the delivered row and both carried rows are present"
    assert page.count("carried 2026") == 2, "both carried items are kept on the delivered identifier's row"


def test_a_delivered_ghsa_is_context_not_queue_work(tmp_path):
    """Ownership is the first claim: a message naming a delivered GHSA owns only what it introduces."""
    state = core.new_state()
    state["seen"]["GHSA-aaaa-bbbb-cccc"] = seen(NOW - 3600, "delivered")
    entry = pending_entry("CVE-2026-6900", tag="critical")
    entry["ids"] = ["GHSA-aaaa-bbbb-cccc", "CVE-2026-6900"]
    entry["cves"] = ["CVE-2026-6900"]
    entry["levels"] = {"CVE-2026-6900": "critical"}
    entry["queued_at"] = NOW - 60
    entry["source_id"] = "vendor-feed"
    state["pending"] = [entry]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=pending") == {"CVE-2026-6900"}
    assert primary_ids(client, "/inbox?state=delivered") == {"GHSA-aaaa-bbbb-cccc"}
    assert "Also: pending" in client.get("/inbox").text


def primary_ids(client: TestClient, path: str) -> set[str]:
    """The identifiers the page renders as inbox rows, ignoring related links and mentions."""
    return {html.unescape(value) for value in INBOX_ROW_RE.findall(client.get(path).text)}


def test_a_queued_escalation_stays_actionable_for_its_cve(tmp_path):
    """An escalation is about its CVE even though the CVE already has a seen record."""
    state = core.new_state()
    state["seen"]["CVE-2026-7000"] = seen(NOW - 7200, "delivered")
    escalation = {
        "kind": "escalation",
        "tag": "critical",
        "title": "CVE-2026-7000 now critical",
        "body": "",
        "ids": ["CVE-2026-7000"],
        "cves": ["CVE-2026-7000"],
        "levels": {},
        "scores": {"CVE-2026-7000": 9.8},
        "kev": True,
        "source": "CVE-2026-7000",
        "link": "https://vendor.example.net/advisories/CVE-2026-7000",
        "queued_at": NOW - 60,
    }
    state["pending"] = [escalation]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=pending") == {"CVE-2026-7000"}
    assert primary_ids(client, "/inbox?state=open&tag=critical") == {"CVE-2026-7000"}
    assert re.search(r"Undelivered criticals</span><span class='stat-value'>1</span>", client.get("/").text)

    parked = {**escalation, "parked_at": NOW - 30}
    state["pending"] = []
    state["parked"] = [parked]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=parked") == {"CVE-2026-7000"}


def test_parking_does_not_hand_ownership_to_a_later_message(tmp_path):
    """A parked message keeps the claim its queue time earned; parking happens later and must not reset it."""
    state = core.new_state()
    critical = parked_entry("CVE-2026-7100", tag="critical")
    critical["queued_at"] = NOW - 7200
    critical["parked_at"] = NOW - 30
    state["parked"] = [critical]
    later = pending_entry("CVE-2026-7101")
    later["ids"] = ["CVE-2026-7100", "CVE-2026-7101"]
    later["cves"] = ["CVE-2026-7101"]
    later["levels"] = {"CVE-2026-7101": "warning"}
    later["queued_at"] = NOW - 3600
    state["pending"] = [later]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=parked") == {"CVE-2026-7100"}
    assert primary_ids(client, "/inbox?state=open&tag=critical") == {"CVE-2026-7100"}
    assert primary_ids(client, "/inbox?state=pending") == {"CVE-2026-7101"}


def test_a_later_suppression_does_not_take_over_a_queued_identifier(tmp_path):
    """A suppressed record written for a co-named identifier stays context while the queue owns it."""
    state = core.new_state()
    entry = pending_entry("CVE-2026-7200")
    entry["queued_at"] = NOW - 3600
    state["pending"] = [entry]
    state["seen"]["CVE-2026-7200"] = {"at": NOW - 60, "outcome": "suppressed"}
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=pending") == {"CVE-2026-7200"}
    assert primary_ids(client, "/inbox?state=suppressed") == set()
    assert "Also: suppressed" in client.get("/inbox").text


def test_a_mention_contributes_its_source_to_the_filter(tmp_path):
    """The source filter matches a configured source any of the row's messages named, mentions included."""
    state = core.new_state()
    state["seen"]["CVE-2026-7300"] = {
        "at": NOW - 3600,
        "outcome": "delivered",
        "tag": "warning",
        "title": "WARNING: CVE-2026-7300",
        "source_id": "feed-a",
    }
    entry = pending_entry("CVE-2026-7301")
    entry["ids"] = ["CVE-2026-7300", "CVE-2026-7301"]
    entry["cves"] = ["CVE-2026-7301"]
    entry["levels"] = {"CVE-2026-7301": "warning"}
    entry["queued_at"] = NOW - 60
    entry["source_id"] = "feed-b"
    state["pending"] = [entry]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?source=feed-b") == {"CVE-2026-7300", "CVE-2026-7301"}
    assert primary_ids(client, "/inbox?source=feed-a") == {"CVE-2026-7300"}


def test_a_same_pass_suppression_does_not_hide_a_queued_critical(tmp_path):
    """A suppression stamped in the same pass must not outrank the message that queued the identifier."""
    state = core.new_state()
    entry = pending_entry("CVE-2026-7500", tag="critical")
    entry["queued_at"] = NOW
    state["pending"] = [entry]
    state["seen"]["CVE-2026-7500"] = {"at": NOW, "outcome": "suppressed"}
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=pending") == {"CVE-2026-7500"}
    assert primary_ids(client, "/inbox?state=suppressed") == set()
    assert primary_ids(client, "/inbox?state=open&tag=critical") == {"CVE-2026-7500"}
    assert re.search(r"Undelivered criticals</span><span class='stat-value'>1</span>", client.get("/").text)


def test_delivery_does_not_hand_ownership_to_a_later_co_naming_message(tmp_path):
    """An identifier keeps the queue time of the message that introduced it when delivery finally succeeds."""
    state = core.new_state()
    later = pending_entry("CVE-2026-7601")
    later["ids"] = ["CVE-2026-7600", "CVE-2026-7601"]
    later["cves"] = ["CVE-2026-7601"]
    later["levels"] = {"CVE-2026-7601": "warning"}
    later["queued_at"] = NOW - 3600
    state["pending"] = [later]
    state["seen"]["CVE-2026-7600"] = {"at": NOW - 60, "outcome": "delivered", "delivery": "evt-1"}
    state.setdefault("deliveries", {})["evt-1"] = {
        "kind": "new",
        "tag": "critical",
        "title": "CRITICAL: CVE-2026-7600 in widget",
        "ids": ["CVE-2026-7600"],
        "cves": ["CVE-2026-7600"],
        "levels": {"CVE-2026-7600": "critical"},
        "at": NOW - 60,
        "outcome": "delivered",
        "delivered_to": ["ops"],
        # The message was queued two hours before it was delivered; that is what it claimed with.
        "queued_at": NOW - 7200,
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=delivered") == {"CVE-2026-7600"}
    assert primary_ids(client, "/inbox?state=pending") == {"CVE-2026-7601"}
    assert primary_ids(client, "/inbox?state=open&tag=critical") == set()


def test_a_released_legacy_message_keeps_its_claim_time(tmp_path):
    """Releasing a parked entry must not drop the only clock its claim had."""
    state = core.new_state()
    legacy = parked_entry("CVE-2026-7700", tag="critical")
    legacy.pop("queued_at")
    legacy["first_attempt_at"] = NOW - 7200
    state["parked"] = [legacy]
    save_state(tmp_path / "state.json", state)
    assert core.manage_parked_entry(JsonStore(tmp_path / "state.json"), 0, release=True, now=NOW) is True
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    released = stored["pending"][0]
    assert released["queued_at"] == NOW - 7200
    assert "first_attempt_at" not in released

    later = pending_entry("CVE-2026-7701")
    later["ids"] = ["CVE-2026-7700", "CVE-2026-7701"]
    later["cves"] = ["CVE-2026-7701"]
    later["levels"] = {"CVE-2026-7701": "warning"}
    later["queued_at"] = NOW - 3600
    stored["pending"].append(later)
    save_state(tmp_path / "state.json", stored)
    client, token, _ = make_client(tmp_path, state=stored)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=open&tag=critical") == {"CVE-2026-7700"}


def test_equal_queue_times_keep_delivery_ownership(tmp_path):
    """Two messages queued in the same pass: the one that delivered an identifier keeps owning it."""
    state = core.new_state()
    later = pending_entry("CVE-2026-7801")
    later["fresh"] = ["CVE-2026-7801"]
    later["ids"] = ["CVE-2026-7800", "CVE-2026-7801"]
    later["cves"] = ["CVE-2026-7801"]
    later["levels"] = {"CVE-2026-7801": "warning"}
    later["queued_at"] = NOW
    state["pending"] = [later]
    state["seen"]["CVE-2026-7800"] = {"at": NOW, "outcome": "delivered", "delivery": "evt-eq"}
    state.setdefault("deliveries", {})["evt-eq"] = {
        "kind": "new",
        "tag": "critical",
        "title": "CRITICAL: CVE-2026-7800 in widget",
        "ids": ["CVE-2026-7800"],
        "cves": ["CVE-2026-7800"],
        "levels": {"CVE-2026-7800": "critical"},
        "at": NOW,
        "outcome": "delivered",
        "delivered_to": ["ops"],
        "queued_at": NOW,
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=delivered") == {"CVE-2026-7800"}
    assert primary_ids(client, "/inbox?state=pending") == {"CVE-2026-7801"}
    assert primary_ids(client, "/inbox?state=open&tag=critical") == set()


def test_a_suppressed_co_name_does_not_hide_a_queued_critical_after_delivery(tmp_path):
    """The writer no longer records a co-named identifier as suppressed, so delivery keeps its outcome."""
    state = core.new_state()
    entry = pending_entry("CVE-2026-7900", tag="critical")
    entry["fresh"] = ["CVE-2026-7900"]
    entry["queued_at"] = NOW
    state["pending"] = [entry]
    item = core.Item(
        "g1",
        "CVE-2026-7900 and CVE-2026-7901",
        "https://vendor.example.net/a",
        "",
        NOW,
        ("CVE-2026-7900", "CVE-2026-7901"),
    )
    verdict = core.Verdict("suppressed", (), "CVSS 2.0", "")
    core._suppressed(state, ["CVE-2026-7900", "CVE-2026-7901"], verdict, item, {}, NOW, DEFAULT_THRESHOLDS)
    assert "CVE-2026-7900" not in state["seen"]
    assert core.deliver(state, [RecordingNotifier("ops")], no_http, NOW) is True
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=delivered") == {"CVE-2026-7900"}
    assert primary_ids(client, "/inbox?state=suppressed") == {"CVE-2026-7901"}
    assert primary_ids(client, "/inbox?state=open&tag=critical") == set()


def test_a_co_naming_message_cannot_deliver_the_owners_identifier(tmp_path):
    """Only a message's recorded fresh ids become first-seen; a co-named warning must not deliver A for its owner."""
    state = core.new_state()
    parked = parked_entry("CVE-2026-8000", tag="critical")
    parked["fresh"] = ["CVE-2026-8000"]
    state["parked"] = [parked]
    warning = pending_entry("CVE-2026-8001")
    warning["ids"] = ["CVE-2026-8000", "CVE-2026-8001"]
    warning["fresh"] = ["CVE-2026-8001"]
    warning["cves"] = ["CVE-2026-8001"]
    warning["levels"] = {"CVE-2026-8001": "warning"}
    state["pending"] = [warning]
    assert core.deliver(state, [RecordingNotifier("ops")], no_http, NOW) is True
    assert "CVE-2026-8000" not in state["seen"], "the warning must not record the parked owner's identifier"
    assert state["seen"]["CVE-2026-8001"]["outcome"] == "delivered"

    save_state(tmp_path / "state.json", state)
    assert core.manage_parked_entry(JsonStore(tmp_path / "state.json"), 0, release=True, now=NOW) is True
    released = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert core.deliver(released, [RecordingNotifier("phone")], no_http, NOW + 1) is True
    record = released["seen"]["CVE-2026-8000"]
    assert record["outcome"] == "delivered"
    assert released["deliveries"][record["delivery"]]["tag"] == "critical"


def test_the_advisory_link_opens_the_parked_owner_not_a_pending_mention(tmp_path):
    """A parked critical's link must not resolve to a pending warning that merely names it."""
    state = core.new_state()
    parked = parked_entry("CVE-2026-8100", tag="critical")
    parked["fresh"] = ["CVE-2026-8100"]
    state["parked"] = [parked]
    warning = pending_entry("CVE-2026-8101")
    warning["ids"] = ["CVE-2026-8100", "CVE-2026-8101"]
    warning["fresh"] = ["CVE-2026-8101"]
    warning["cves"] = ["CVE-2026-8101"]
    warning["levels"] = {"CVE-2026-8101": "warning"}
    state["pending"] = [warning]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(f"/advisories/{advisory_token('CVE-2026-8100')}")
    assert page.status_code == 200
    assert "libxml2" in page.text, "the parked critical's own message is shown"
    assert "nginx" not in page.text, "the pending warning that merely mentions it is not"
    assert "parked" in page.text and "critical" in page.text


def test_the_advisory_link_resolves_a_legacy_owner_over_a_modern_mention(tmp_path):
    """An upgraded installation keeps a legacy parked owner; a modern co-naming message is still a mention."""
    state = core.new_state()
    legacy = parked_entry("CVE-2026-8300", tag="critical")
    legacy.pop("fresh", None)
    state["parked"] = [legacy]
    modern = pending_entry("CVE-2026-8301")
    modern["ids"] = ["CVE-2026-8300", "CVE-2026-8301"]
    modern["fresh"] = ["CVE-2026-8301"]
    modern["cves"] = ["CVE-2026-8301"]
    modern["levels"] = {"CVE-2026-8301": "warning"}
    state["pending"] = [modern]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=parked") == {"CVE-2026-8300"}
    page = client.get(f"/advisories/{advisory_token('CVE-2026-8300')}")
    assert page.status_code == 200
    assert "libxml2" in page.text, "the legacy parked owner is the message that owns it"
    assert "nginx" not in page.text


def test_an_escalation_keeps_the_identifiers_delivered_history(tmp_path):
    """An escalation is about its CVE, so the earlier delivery must stay in the delivered filter."""
    state = core.new_state()
    state["seen"]["CVE-2026-8400"] = {"at": NOW - 3600, "outcome": "delivered", "delivery": "evt-1"}
    state.setdefault("deliveries", {})["evt-1"] = {
        "kind": "new",
        "tag": "warning",
        "title": "WARNING: CVE-2026-8400 in widget",
        "ids": ["CVE-2026-8400"],
        "cves": ["CVE-2026-8400"],
        "levels": {"CVE-2026-8400": "warning"},
        "at": NOW - 3600,
        "outcome": "delivered",
        "delivered_to": ["ops"],
        "queued_at": NOW - 7200,
    }
    state["pending"] = [
        {
            "kind": "escalation",
            "queued_at": NOW - 60,
            "fresh": ["CVE-2026-8400"],
            "tag": "critical",
            "title": "CVE-2026-8400 now critical",
            "body": "",
            "ids": ["CVE-2026-8400"],
            "cves": ["CVE-2026-8400"],
            "levels": {},
            "scores": {"CVE-2026-8400": 9.8},
            "kev": True,
            "source": "CVE-2026-8400",
            "link": "https://vendor.example.net/advisories/CVE-2026-8400",
        }
    ]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=delivered") == {"CVE-2026-8400"}
    assert primary_ids(client, "/inbox?state=pending") == {"CVE-2026-8400"}
    assert "Also: delivered" in client.get("/inbox").text


def test_related_links_for_carried_only_identifiers_are_not_advisory_links(tmp_path):
    """A carried item's other identifiers have no record yet, so a related link would open a 404."""
    state = core.new_state()
    state["carry"] = {
        "feed-a": [
            {
                "guid": "feed-a:tail-2",
                "title": "Awaiting classification",
                "link": "",
                "published": NOW - 60,
                "explicit": ["CVE-2026-8500", "CVE-2026-8501"],
            }
        ]
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/inbox").text
    assert "CVE-2026-8500" in page and "CVE-2026-8501" in page
    assert "Related:" in page
    assert "href='/advisories/" not in page, "neither the primary nor the related identifier is resolvable yet"


def test_a_related_link_is_kept_for_an_identifier_with_a_record(tmp_path):
    """The same alias is a link when the state can resolve it, so the fix does not remove useful links."""
    state = core.new_state()
    state["seen"]["CVE-2026-8600"] = seen(NOW - 3600, "delivered")
    state["carry"] = {
        "feed-a": [
            {
                "guid": "feed-a:tail-3",
                "title": "Awaiting classification",
                "link": "",
                "published": NOW - 60,
                "explicit": ["CVE-2026-8600", "CVE-2026-8601"],
            }
        ]
    }
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/inbox").text
    assert f"href='/advisories/{advisory_token('CVE-2026-8600')}'" in page, "the delivered identifier keeps its link"
    assert f"href='/advisories/{advisory_token('CVE-2026-8601')}'" not in page


def test_dropping_a_legacy_co_naming_message_does_not_take_the_owners_identifier(tmp_path):
    """Legacy ownership is settled before a parked decision; dropping a co-naming message must not claim A."""
    state = core.new_state()
    critical = parked_entry("CVE-2026-8800", tag="critical")
    critical.pop("fresh", None)
    critical["queued_at"] = NOW - 7200
    later = parked_entry("CVE-2026-8801", tag="warning")
    later.pop("fresh", None)
    later["queued_at"] = NOW - 3600
    later["ids"] = ["CVE-2026-8800", "CVE-2026-8801"]
    later["cves"] = ["CVE-2026-8801"]
    later["levels"] = {"CVE-2026-8801": "warning"}
    state["parked"] = [critical, later]
    save_state(tmp_path / "state.json", state)
    assert core.manage_parked_entry(JsonStore(tmp_path / "state.json"), 1, release=False, now=NOW) is True
    stored = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert stored["seen"]["CVE-2026-8801"]["outcome"] == "dropped"
    assert "CVE-2026-8800" not in stored["seen"], "the critical message still owns it"
    assert stored["parked"][0]["fresh"] == ["CVE-2026-8800"]

    assert core.manage_parked_entry(JsonStore(tmp_path / "state.json"), 0, release=True, now=NOW) is True
    released = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert core.deliver(released, [RecordingNotifier("ops")], no_http, NOW) is True
    record = released["seen"]["CVE-2026-8800"]
    assert record["outcome"] == "delivered"
    assert released["deliveries"][record["delivery"]]["tag"] == "critical"


def test_the_advisory_link_for_a_queued_escalation_opens_it_with_its_history(tmp_path):
    """The actionable escalation is the page; the delivered warning remains listed as history."""
    state = core.new_state()
    state["seen"]["CVE-2026-8900"] = {"at": NOW - 3600, "outcome": "delivered", "delivery": "evt-1"}
    state.setdefault("deliveries", {})["evt-1"] = {
        "kind": "new",
        "tag": "warning",
        "title": "WARNING: CVE-2026-8900 in widget",
        "ids": ["CVE-2026-8900"],
        "cves": ["CVE-2026-8900"],
        "levels": {"CVE-2026-8900": "warning"},
        "at": NOW - 3600,
        "outcome": "delivered",
        "delivered_to": ["ops"],
        "queued_at": NOW - 7200,
    }
    escalation = {
        "kind": "escalation",
        "queued_at": NOW - 60,
        "fresh": ["CVE-2026-8900"],
        "tag": "critical",
        "title": "CVE-2026-8900 now critical",
        "body": "",
        "ids": ["CVE-2026-8900"],
        "cves": ["CVE-2026-8900"],
        "levels": {},
        "scores": {"CVE-2026-8900": 9.8},
        "kev": True,
        "source": "CVE-2026-8900",
        "link": "https://vendor.example.net/advisories/CVE-2026-8900",
    }
    state["pending"] = [escalation]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(f"/advisories/{advisory_token('CVE-2026-8900')}")
    assert page.status_code == 200
    assert "CVE-2026-8900 now critical" in page.text
    assert "pending" in page.text
    assert "Notifications" in page.text, "the earlier delivery is still shown as history"
    assert "badge-warning'>warning" in page.text


def test_the_advisory_link_for_a_parked_escalation_opens_it_with_its_history(tmp_path):
    state = core.new_state()
    state["seen"]["CVE-2026-8910"] = {"at": NOW - 3600, "outcome": "delivered", "delivery": "evt-2"}
    state.setdefault("deliveries", {})["evt-2"] = {
        "kind": "new",
        "tag": "warning",
        "title": "WARNING: CVE-2026-8910 in widget",
        "ids": ["CVE-2026-8910"],
        "cves": ["CVE-2026-8910"],
        "levels": {"CVE-2026-8910": "warning"},
        "at": NOW - 3600,
        "outcome": "delivered",
        "delivered_to": ["ops"],
        "queued_at": NOW - 7200,
    }
    state["parked"] = [
        {
            "kind": "escalation",
            "queued_at": NOW - 600,
            "parked_at": NOW - 60,
            "fresh": ["CVE-2026-8910"],
            "tag": "critical",
            "title": "CVE-2026-8910 now critical",
            "body": "",
            "ids": ["CVE-2026-8910"],
            "cves": ["CVE-2026-8910"],
            "levels": {},
            "scores": {"CVE-2026-8910": 9.8},
            "kev": True,
            "source": "CVE-2026-8910",
            "link": "https://vendor.example.net/advisories/CVE-2026-8910",
        }
    ]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(f"/advisories/{advisory_token('CVE-2026-8910')}")
    assert page.status_code == 200
    assert "CVE-2026-8910 now critical" in page.text
    assert "parked" in page.text
    assert "Notifications" in page.text


def test_settlement_keeps_a_legacy_owner_ahead_of_a_modern_mention(tmp_path):
    """Settlement must not let a modern message's co-named ids compete for a legacy owner's identifier."""
    state = core.new_state()
    legacy = parked_entry("CVE-2026-9000", tag="critical")
    legacy.pop("fresh", None)
    legacy.pop("queued_at", None)
    legacy["first_attempt_at"] = NOW - 60
    modern = pending_entry("CVE-2026-9001")
    modern["ids"] = ["CVE-2026-9000", "CVE-2026-9001"]
    modern["fresh"] = ["CVE-2026-9001"]
    modern["cves"] = ["CVE-2026-9001"]
    modern["levels"] = {"CVE-2026-9001": "warning"}
    modern["queued_at"] = NOW - 3600
    state["parked"] = [legacy]
    state["pending"] = [modern]
    core._ensure_ownership(state)
    assert legacy["fresh"] == ["CVE-2026-9000"]
    assert modern["fresh"] == ["CVE-2026-9001"]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=parked") == {"CVE-2026-9000"}
    assert primary_ids(client, "/inbox?state=pending") == {"CVE-2026-9001"}


def test_settlement_does_not_give_one_identifier_two_owners(tmp_path):
    """Recorded ownership is reserved: a legacy entry cannot also acquire an identifier a modern message owns."""
    state = core.new_state()
    legacy = parked_entry("CVE-2026-9100", tag="critical")
    legacy.pop("fresh", None)
    legacy["queued_at"] = NOW - 7200
    modern = pending_entry("CVE-2026-9101")
    modern["ids"] = ["CVE-2026-9100", "CVE-2026-9101"]
    modern["fresh"] = ["CVE-2026-9100"]
    modern["cves"] = ["CVE-2026-9101"]
    modern["levels"] = {"CVE-2026-9101": "warning"}
    state["parked"] = [legacy]
    state["pending"] = [modern]
    first, token, _ = make_client(tmp_path, state=state)
    sign_in(first, token)
    before = {
        state: primary_ids(first, path)
        for state, path in (
            ("pending", "/inbox?state=pending"),
            ("parked", "/inbox?state=parked"),
            ("critical", "/inbox?state=open&tag=critical"),
        )
    }
    core._ensure_ownership(state)
    assert modern["fresh"] == ["CVE-2026-9100"]
    assert legacy["fresh"] == [], "the recorded owner keeps the identifier"
    second, token, _ = make_client(tmp_path, state=state)
    sign_in(second, token)
    after = {
        state: primary_ids(second, path)
        for state, path in (
            ("pending", "/inbox?state=pending"),
            ("parked", "/inbox?state=parked"),
            ("critical", "/inbox?state=open&tag=critical"),
        )
    }
    assert before == after, "settlement must not change a row whose owner was already recorded"
    assert after["pending"] == {"CVE-2026-9100"}


def test_settlement_gives_a_legacy_escalation_its_cve_and_detail_page(tmp_path):
    """An escalation queued before ``fresh`` existed is still about its CVE after settlement."""
    state = core.new_state()
    state["seen"]["CVE-2026-9200"] = {"at": NOW - 3600, "outcome": "delivered", "delivery": "evt-3"}
    state.setdefault("deliveries", {})["evt-3"] = {
        "kind": "new",
        "tag": "warning",
        "title": "WARNING: CVE-2026-9200 in widget",
        "ids": ["CVE-2026-9200"],
        "cves": ["CVE-2026-9200"],
        "levels": {"CVE-2026-9200": "warning"},
        "at": NOW - 3600,
        "outcome": "delivered",
        "delivered_to": ["ops"],
        "queued_at": NOW - 7200,
    }
    state["pending"] = [
        {
            "kind": "escalation",
            "queued_at": NOW - 60,
            "tag": "critical",
            "title": "CVE-2026-9200 now critical",
            "body": "",
            "ids": ["CVE-2026-9200"],
            "cves": ["CVE-2026-9200"],
            "levels": {},
            "scores": {"CVE-2026-9200": 9.8},
            "kev": True,
            "source": "CVE-2026-9200",
            "link": "https://vendor.example.net/advisories/CVE-2026-9200",
        }
    ]
    core._ensure_ownership(state)
    assert state["pending"][0]["fresh"] == ["CVE-2026-9200"]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(f"/advisories/{advisory_token('CVE-2026-9200')}")
    assert page.status_code == 200
    assert "CVE-2026-9200 now critical" in page.text
    assert "Notifications" in page.text


def test_a_message_naming_thousands_of_identifiers_keeps_related_lists_bounded(tmp_path):
    """Related identifiers are a bounded projection: one message must not allocate a tuple per identifier."""
    identifiers = [f"CVE-2026-{number:05d}" for number in range(5000)]
    identifiers.append(identifiers[0])  # a duplicate must not inflate the remainder count
    state = core.new_state()
    state["pending"] = [
        {
            "kind": "new",
            "queued_at": NOW,
            "fresh": identifiers,
            "tag": "warning",
            "title": "One large advisory",
            "body": "",
            "ids": identifiers,
            "cves": [identifiers[0]],
            "levels": {identifiers[0]: "warning"},
            "source": "vendor",
            "link": "https://vendor.example.net/large",
        }
    ]
    rows = inbox_rows(state, now=NOW)
    assert len(rows) == len(set(identifiers))
    assert all(len(row["aliases"]) <= 4 for row in rows)
    assert all(row["identifier"] not in row["aliases"] for row in rows)
    assert all(row["alias_count"] == len(set(identifiers)) - 1 for row in rows)
    json.dumps(rows[:2])  # display data, not internal accumulator sets
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get("/inbox").text
    assert "+4995" in page, "the row shows four related identifiers and the exact remainder"


def test_a_migrated_owner_replaces_a_legacy_suppression_on_delivery(tmp_path):
    """A legacy suppression for an identifier a live message owns is a placeholder: the owner's delivery wins."""
    state = core.new_state()
    state["seen"]["CVE-2026-9300"] = {"at": NOW - 60, "outcome": "suppressed"}
    critical = parked_entry("CVE-2026-9300", tag="critical")
    critical.pop("fresh", None)
    critical["queued_at"] = NOW - 7200
    state["parked"] = [critical]
    save_state(tmp_path / "state.json", state)
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    before = client.get(f"/advisories/{advisory_token('CVE-2026-9300')}")
    assert before.status_code == 200 and "libxml2" in before.text, "the live owner wins before settlement"
    assert core.manage_parked_entry(JsonStore(tmp_path / "state.json"), 0, release=True, now=NOW) is True
    released = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert core.deliver(released, [RecordingNotifier("ops")], no_http, NOW) is True
    record = released["seen"]["CVE-2026-9300"]
    assert record["outcome"] == "delivered"
    assert released["deliveries"][record["delivery"]]["tag"] == "critical"


def test_the_advisory_link_opens_a_legacy_owner_before_settlement(tmp_path):
    """A read-only page must resolve legacy ownership without waiting for a pass to migrate the state."""
    state = core.new_state()
    legacy = parked_entry("CVE-2026-9400", tag="critical")
    legacy.pop("fresh", None)
    legacy["queued_at"] = NOW - 7200
    state["parked"] = [legacy]
    mention = pending_entry("CVE-2026-9401")
    mention.pop("fresh", None)
    mention["ids"] = ["CVE-2026-9400", "CVE-2026-9401"]
    mention["queued_at"] = NOW - 3600
    state["pending"] = [mention]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    page = client.get(f"/advisories/{advisory_token('CVE-2026-9400')}")
    assert page.status_code == 200
    assert "libxml2" in page.text, "the legacy parked owner is the page"
    assert "nginx" not in page.text


def test_settlement_uses_the_delivery_messages_claim_clock(tmp_path):
    """A legacy message queued after the delivery message must not take the delivered identifier at settlement."""
    state = core.new_state()
    state["seen"]["CVE-2026-9500"] = {"at": NOW - 60, "outcome": "delivered", "delivery": "evt-4"}
    state.setdefault("deliveries", {})["evt-4"] = {
        "kind": "new",
        "tag": "critical",
        "title": "CRITICAL: CVE-2026-9500 in widget",
        "ids": ["CVE-2026-9500"],
        "cves": ["CVE-2026-9500"],
        "levels": {"CVE-2026-9500": "critical"},
        "at": NOW - 60,
        "outcome": "delivered",
        "delivered_to": ["ops"],
        # Queued two hours before delivery: that is the claim.
        "queued_at": NOW - 7200,
    }
    legacy = pending_entry("CVE-2026-9501")
    legacy.pop("fresh", None)
    legacy["ids"] = ["CVE-2026-9500", "CVE-2026-9501"]
    legacy["cves"] = ["CVE-2026-9501"]
    legacy["levels"] = {"CVE-2026-9501": "warning"}
    legacy["queued_at"] = NOW - 3600
    state["pending"] = [legacy]
    first, token, _ = make_client(tmp_path, state=state)
    sign_in(first, token)
    before = (primary_ids(first, "/inbox?state=delivered"), primary_ids(first, "/inbox?state=pending"))
    core._ensure_ownership(state)
    assert legacy["fresh"] == ["CVE-2026-9501"], "the delivered message owns CVE-2026-9500"
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    after = (primary_ids(client, "/inbox?state=delivered"), primary_ids(client, "/inbox?state=pending"))
    assert after == before
    assert primary_ids(client, "/inbox?state=delivered") == {"CVE-2026-9500"}
    assert primary_ids(client, "/inbox?state=pending") == {"CVE-2026-9501"}
    page = client.get(f"/advisories/{advisory_token('CVE-2026-9500')}")
    assert "CRITICAL: CVE-2026-9500 in widget" in page.text


def test_a_newer_parked_escalation_owns_the_advisory_link(tmp_path):
    """Two parked escalations for one CVE: the inbox shows the newer critical, so the link must open it."""
    state = core.new_state()
    state["seen"]["CVE-2026-9600"] = {"at": NOW - 7200, "outcome": "delivered", "delivery": "evt-5"}
    state.setdefault("deliveries", {})["evt-5"] = {
        "kind": "new",
        "tag": "warning",
        "title": "WARNING: CVE-2026-9600 in widget",
        "ids": ["CVE-2026-9600"],
        "cves": ["CVE-2026-9600"],
        "levels": {"CVE-2026-9600": "warning"},
        "at": NOW - 7200,
        "outcome": "delivered",
        "delivered_to": ["ops"],
        "queued_at": NOW - 10000,
    }
    warning = {
        "kind": "escalation",
        "queued_at": NOW - 3600,
        "parked_at": NOW - 3000,
        "fresh": ["CVE-2026-9600"],
        "tag": "warning",
        "title": "CVE-2026-9600 now warning",
        "body": "",
        "ids": ["CVE-2026-9600"],
        "cves": ["CVE-2026-9600"],
        "levels": {},
        "source": "CVE-2026-9600",
        "link": "https://vendor.example.net/advisories/CVE-2026-9600",
    }
    critical = {
        **warning,
        "queued_at": NOW - 1200,
        "parked_at": NOW - 60,
        "tag": "critical",
        "title": "CVE-2026-9600 now critical",
    }
    state["parked"] = [warning, critical]
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert primary_ids(client, "/inbox?state=parked") == {"CVE-2026-9600"}
    assert "CVE-2026-9600 now critical" in client.get(f"/advisories/{advisory_token('CVE-2026-9600')}").text


def test_many_messages_naming_one_identifier_stay_linear(tmp_path):
    """Thousands of carried mentions of one recorded identifier aggregate without rescanning every fact."""
    state = core.new_state()
    state["seen"]["CVE-2026-9700"] = seen(NOW - 3600, "delivered")
    state["carry"] = {
        "feed-a": [
            {
                "guid": f"feed-a:item-{number}",
                "title": "tail",
                "link": "",
                "published": NOW - 60,
                "explicit": ["CVE-2026-9700"],
            }
            for number in range(2000)
        ]
    }
    rows = inbox_rows(state, now=NOW)
    assert len(rows) == 1
    assert rows[0]["identifier"] == "CVE-2026-9700"
    assert len(rows[0]["facts"]) == 2001, "the delivery and every mention are retained"
    assert rows[0]["state"] == "delivered", "mentions never become the primary fact"
    client, token, _ = make_client(tmp_path, state=state)
    sign_in(client, token)
    assert "+1997" in client.get("/inbox").text, "only three of the other facts are rendered"


def test_whole_message_work_stays_additional_to_a_legacy_owner(tmp_path):
    """An escalation is extra work; it must not reserve the identifier from a legacy parked critical."""
    state = core.new_state()
    parked = parked_entry("CVE-2026-9800", tag="critical")
    parked.pop("fresh", None)
    parked["queued_at"] = NOW - 3600
    parked["parked_at"] = NOW - 300
    state["parked"] = [parked]
    state["seen"]["CVE-2026-9800"] = {"at": NOW - 1800, "outcome": "suppressed"}
    escalation = {
        "kind": "escalation",
        "queued_at": NOW - 60,
        "fresh": ["CVE-2026-9800"],
        "tag": "warning",
        "title": "CVE-2026-9800 now warning",
        "body": "",
        "ids": ["CVE-2026-9800"],
        "cves": ["CVE-2026-9800"],
        "levels": {},
        "source": "CVE-2026-9800",
        "link": "https://vendor.example.net/advisories/CVE-2026-9800",
    }
    state["pending"] = [escalation]

    first, token, _ = make_client(tmp_path, state=state)
    sign_in(first, token)
    before = {
        key: primary_ids(first, path)
        for key, path in (
            ("parked", "/inbox?state=parked"),
            ("critical", "/inbox?state=open&tag=critical"),
            ("pending", "/inbox?state=pending"),
        )
    }
    detail_before = first.get(f"/advisories/{advisory_token('CVE-2026-9800')}").text
    assert "libxml2" in detail_before, "the parked critical owns the detail page before settlement"

    core._ensure_ownership(state)
    assert parked["fresh"] == ["CVE-2026-9800"], "whole-message work must not reserve the identifier"
    second, token, _ = make_client(tmp_path, state=state)
    sign_in(second, token)
    after = {
        key: primary_ids(second, path)
        for key, path in (
            ("parked", "/inbox?state=parked"),
            ("critical", "/inbox?state=open&tag=critical"),
            ("pending", "/inbox?state=pending"),
        )
    }
    assert after == before, "settlement must not move work a legacy owner already held"
    assert after["parked"] == {"CVE-2026-9800"}
    assert after["critical"] == {"CVE-2026-9800"}
    detail_after = second.get(f"/advisories/{advisory_token('CVE-2026-9800')}").text
    assert "libxml2" in detail_after and "now warning" not in detail_after


def test_a_legacy_escalation_does_not_compete_for_an_exclusive_claim(tmp_path):
    """A pre-`fresh` escalation is additional work; it must not out-claim a legacy parked critical."""
    state = core.new_state()
    escalation = {
        "kind": "escalation",
        "queued_at": NOW - 7200,
        "tag": "warning",
        "title": "CVE-2026-9900 now warning",
        "body": "",
        "ids": ["CVE-2026-9900"],
        "cves": ["CVE-2026-9900"],
        "levels": {},
        "source": "CVE-2026-9900",
        "link": "https://vendor.example.net/advisories/CVE-2026-9900",
    }
    parked = parked_entry("CVE-2026-9900", tag="critical")
    parked.pop("fresh", None)
    parked["queued_at"] = NOW - 3600
    parked["parked_at"] = NOW - 300
    state["pending"] = [escalation]
    state["parked"] = [parked]
    state["seen"]["CVE-2026-9900"] = {"at": NOW - 1800, "outcome": "suppressed"}

    def views(client: TestClient) -> dict[str, set[str]]:
        return {
            key: primary_ids(client, path)
            for key, path in (
                ("parked", "/inbox?state=parked"),
                ("critical", "/inbox?state=open&tag=critical"),
                ("pending", "/inbox?state=pending"),
                ("suppressed", "/inbox?state=suppressed"),
            )
        }

    first, token, _ = make_client(tmp_path, state=state)
    sign_in(first, token)
    before = views(first)
    detail_before = first.get(f"/advisories/{advisory_token('CVE-2026-9900')}").text

    core._ensure_ownership(state)
    assert parked["fresh"] == ["CVE-2026-9900"], "the legacy critical keeps the exclusive claim"
    assert escalation["fresh"] == ["CVE-2026-9900"], "the escalation still owns its own fact"
    second, token, _ = make_client(tmp_path, state=state)
    sign_in(second, token)
    assert views(second) == before
    assert before["parked"] == {"CVE-2026-9900"} and before["critical"] == {"CVE-2026-9900"}
    assert "libxml2" in detail_before
    assert "libxml2" in second.get(f"/advisories/{advisory_token('CVE-2026-9900')}").text


def test_equal_parked_times_open_the_first_queue_message(tmp_path):
    """When rank and time tie, the inbox keeps the first parked message; the detail page must too."""
    state = core.new_state()
    critical = parked_entry("CVE-2026-9950", tag="critical")
    critical.pop("fresh", None)
    critical["queued_at"] = NOW - 3600
    critical["parked_at"] = NOW - 300
    warning = {
        "kind": "escalation",
        "queued_at": NOW - 7200,
        "parked_at": NOW - 300,
        "tag": "warning",
        "title": "CVE-2026-9950 now warning",
        "body": "",
        "ids": ["CVE-2026-9950"],
        "cves": ["CVE-2026-9950"],
        "levels": {},
        "source": "CVE-2026-9950",
        "link": "https://vendor.example.net/advisories/CVE-2026-9950",
    }
    state["parked"] = [critical, warning]

    first, token, _ = make_client(tmp_path, state=state)
    sign_in(first, token)
    assert primary_ids(first, "/inbox?state=parked") == {"CVE-2026-9950"}
    detail_before = first.get(f"/advisories/{advisory_token('CVE-2026-9950')}").text
    assert "libxml2" in detail_before and "now warning" not in detail_before

    core._ensure_ownership(state)
    assert critical["fresh"] == ["CVE-2026-9950"]
    assert warning["fresh"] == ["CVE-2026-9950"]
    second, token, _ = make_client(tmp_path, state=state)
    sign_in(second, token)
    assert primary_ids(second, "/inbox?state=parked") == {"CVE-2026-9950"}
    detail_after = second.get(f"/advisories/{advisory_token('CVE-2026-9950')}").text
    assert "libxml2" in detail_after and "now warning" not in detail_after


def test_the_also_line_orders_mixed_facts_by_rank_then_time():
    """Three of the other facts, ordered as the row orders them: rank first, then the newest."""
    row = {
        "primary_origin": "parked:0",
        "facts": [
            {"origin": "parked:0", "state": "parked", "rank": 0, "at": NOW, "tag": "critical"},
            {"origin": "pending:0", "state": "pending", "rank": 1, "at": NOW + 5, "tag": "warning"},
            {"origin": "seen:A", "state": "delivered", "rank": 3, "at": NOW, "tag": "warning"},
            {"origin": "seen:B", "state": "suppressed", "rank": 3, "at": NOW - 5, "tag": ""},
        ],
    }
    line = _inbox_also(row)
    assert "pending warning" in line and "delivered warning" in line and "suppressed" in line
    assert line.index("pending warning") < line.index("delivered warning")
    assert line.index("delivered warning") < line.index("suppressed")


@pytest.mark.parametrize("critical_first", [True, False])
def test_owner_of_matches_the_inbox_primary_on_a_parked_tie(critical_first):
    """Both queue orders: the row and its detail page name the same primary fact, before and after settlement."""
    state = core.new_state()
    critical = parked_entry("CVE-2026-9960", tag="critical")
    critical.pop("fresh", None)
    critical["queued_at"] = NOW - 3600
    critical["parked_at"] = NOW - 300
    warning = {
        "kind": "escalation",
        "queued_at": NOW - 7200,
        "parked_at": NOW - 300,
        "tag": "warning",
        "title": "CVE-2026-9960 now warning",
        "body": "",
        "ids": ["CVE-2026-9960"],
        "cves": ["CVE-2026-9960"],
        "levels": {},
        "source": "CVE-2026-9960",
        "link": "https://vendor.example.net/advisories/CVE-2026-9960",
    }
    state["parked"] = [critical, warning] if critical_first else [warning, critical]
    expected = critical["title"] if critical_first else warning["title"]

    def agree() -> None:
        row = next(row for row in inbox_rows(state, now=NOW) if row["identifier"] == "CVE-2026-9960")
        assert row["title"] == expected
        owner = core.owner_of(state, "CVE-2026-9960")
        assert owner is not None and owner[0] == "parked" and owner[1]["title"] == expected

    agree()
    core._ensure_ownership(state)
    agree()
