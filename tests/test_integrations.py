"""P4 integration tests: changedetection.io polling, webhook intake, extra notifiers."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import urllib.parse

import pytest
from fastapi.testclient import TestClient

from advisory_radar import core, delivery
from advisory_radar.config import DEFAULT_THRESHOLDS
from advisory_radar.http import RedactFilter, inert, log_safe
from advisory_radar.notifiers import (
    AppriseNotifier,
    DiscordWebhookNotifier,
    GotifyNotifier,
    LogNotifier,
    MatrixNotifier,
    MatrixWebhookNotifier,
    NtfyNotifier,
    PushoverNotifier,
    SlackWebhookNotifier,
    SmtpNotifier,
    WebhookNotifier,
    build_notifier,
    delivery_test_entry,
    to_plain,
)
from advisory_radar.runtime import Runtime
from advisory_radar.sources import ChangedetectionSource, WebhookSource, webhook_item_from_payload
from advisory_radar.web import create_app

LOG = logging.getLogger("advisory_radar")
#: A web auth token and a webhook secret of the length a start accepts (at least 24).
TOKEN = "secret-token-0123456789abcdef"
WEBHOOK_SECRET = "webhook-secret-0123456789abcdef"


@pytest.fixture(autouse=True)
def _detach_log_redaction():
    """A runtime installs a log filter; one test's secrets must not redact the next test's output."""
    yield
    for installed in list(LOG.filters):
        if isinstance(installed, RedactFilter):
            LOG.removeFilter(installed)


WATCHES_V1 = {
    "uuid-1": {
        "uuid": "uuid-1",
        "url": "https://shop.example.com/item",
        "link": "https://shop.example.com/item",
        "title": "Shop item",
        "page_title": "Shop",
        "paused": False,
        "notification_muted": False,
        "last_checked": 1000,
        "last_changed": 900,
    },
}
WATCHES_V2 = {
    "uuid-1": {**WATCHES_V1["uuid-1"], "last_changed": 2000},
    "uuid-2": {
        "uuid": "uuid-2",
        "url": "https://news.example.com/",
        "title": "News",
        "paused": True,
        "last_changed": 2100,
    },
}


def cd_http_factory(version):
    def http(method, url, headers, body):
        assert headers.get("x-api-key") == "KEY"
        assert url.endswith("/api/v1/watch")
        return 200, {}, json.dumps(version).encode()

    return http


def test_changedetection_source_emits_only_new_changes():
    source = ChangedetectionSource("cd", "https://cd.example.com", "KEY")
    state: dict = {}
    first = source.fetch(cd_http_factory(WATCHES_V1), state)
    assert [i.guid for i in first.items] == ["cd:uuid-1:900"]
    assert not state.get("changedetection"), "fetch alone must not advance the cursor"
    source.commit(state)  # the pipeline commits after classification
    again = source.fetch(cd_http_factory(WATCHES_V1), state)
    assert again.items == ()  # unchanged -> nothing new
    second = source.fetch(cd_http_factory(WATCHES_V2), state)
    assert [i.guid for i in second.items] == ["cd:uuid-1:2000"]  # paused uuid-2 skipped
    assert second.items[0].link == "https://shop.example.com/item"


def _requested_watch_url(tag: str | None) -> str:
    """The URL the source hands the transport, which is the only place the query is observable."""
    requested: list[str] = []

    def http(method, url, headers, body):
        requested.append(url)
        return 200, {}, b"{}"

    ChangedetectionSource("cd", "https://cd.example.com", "KEY", tag).fetch(http, {})
    assert len(requested) == 1
    return requested[0]


@pytest.mark.parametrize(
    "tag",
    [
        pytest.param("critical security", id="space"),
        pytest.param("advisories&news", id="ampersand"),
        pytest.param("C++", id="plus"),
        pytest.param("pricing#section", id="hash"),
        pytest.param("bezpieczeństwo", id="non-ascii"),
    ],
)
def test_a_changedetection_tag_reaches_the_request_encoded(tag):
    """A tag is one query parameter: the server must receive it verbatim, not truncated or reinterpreted."""
    url = _requested_watch_url(tag)
    parts = urllib.parse.urlsplit(url)
    assert parts.path == "/api/v1/watch"
    assert parts.fragment == "", "a '#' in the tag must not start a URL fragment"
    assert url.isascii(), "the request target must be ASCII, so a non-ASCII tag has to be percent-encoded"
    assert " " not in url, "a raw space is not a valid request target"
    assert urllib.parse.parse_qs(parts.query) == {"tag": [tag]}


def test_a_changedetection_source_without_a_tag_sends_no_query():
    assert _requested_watch_url(None) == "https://cd.example.com/api/v1/watch"


def test_a_changedetection_response_that_is_not_valid_utf8_is_refused():
    """A watch uuid is part of an item identity; raw WTF-8 would be rewritten by the next state save."""
    source = ChangedetectionSource("cd", "https://cd.example.com", "KEY")

    def http(method, url, headers, body):
        return 200, {}, b'{"' + b"\xed\xa0\x80\xed\xb0\x80" + b'": {"last_changed": 1}}'

    with pytest.raises(RuntimeError, match="not valid UTF-8"):
        source.fetch(http, {})


def test_webhook_payload_mapping():
    entry = webhook_item_from_payload(
        {"watch_uuid": "u1", "watch_title": "Shop", "watch_url": "https://x.example", "diff": "price changed"}
    )
    assert entry and entry["title"] == "Shop" and "price changed" in entry["summary"]
    generic = webhook_item_from_payload(
        {"title": "CVE-2026-1 announced", "text": "fixes CVE-2026-1", "url": "https://v.example/a"}
    )
    assert generic and generic["guid"].startswith("wh:")
    assert webhook_item_from_payload({"no": "title"}) is None
    assert webhook_item_from_payload([1, 2]) is None


def test_webhook_intake_and_source_roundtrip(tmp_path):
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(f"sources:\n  - id: wh\n    type: webhook\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "ADVISORY_RADAR_WEBHOOK_SECRET": WEBHOOK_SECRET}
    app = create_app(Runtime.build(cfg_path, environment), environment)
    client = TestClient(app)
    # Auth runs before checking whether source_id is configured; missing secret stays disabled (404).
    assert client.post("/webhooks/other", json={"title": "x"}).status_code == 401
    hdr = {"Authorization": f"Bearer {WEBHOOK_SECRET}"}
    assert client.post("/webhooks/other", json={"title": "x"}, headers=hdr).status_code == 404
    # a configured source without the bearer secret is unauthorized, and writes nothing
    assert client.post("/webhooks/wh", json={"title": "x"}).status_code == 401
    assert not (tmp_path / "state.json").exists()
    off = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}
    assert TestClient(create_app(Runtime.build(cfg_path, off), off)).post("/webhooks/other", json={}).status_code == 404
    response = client.post(
        "/webhooks/wh",
        json={"title": "Vendor advisory CVE-2026-7777", "text": "fixes CVE-2026-7777", "url": "https://v.example/a"},
        headers={"Authorization": f"Bearer {WEBHOOK_SECRET}"},
    )
    assert response.status_code == 200
    state = json.loads((tmp_path / "state.json").read_text())
    source = WebhookSource("wh")
    window = source.fetch(lambda *a: (0, {}, b""), state)
    assert len(window.items) == 1
    assert window.items[0].explicit == ("CVE-2026-7777",)


def test_a_webhook_guid_that_cannot_be_encoded_is_still_accepted(tmp_path):
    """The entry is persisted first; its guid must not then turn an accepted request into a 500."""
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(f"sources:\n  - id: wh\n    type: webhook\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "ADVISORY_RADAR_WEBHOOK_SECRET": WEBHOOK_SECRET}
    app = create_app(Runtime.build(cfg_path, environment), environment)
    client = TestClient(app)
    # An escaped unpaired surrogate is valid JSON but not a Unicode scalar value, so a response that encodes it
    # verbatim fails after the entry is already on disk. The sender escapes JSON by default, as here.
    response = client.post(
        "/webhooks/wh",
        content=b'{"title": "Vendor advisory", "guid": "\\ud800legacy"}',
        headers={"Authorization": f"Bearer {WEBHOOK_SECRET}", "Content-Type": "application/json"},
    )
    assert response.status_code == 200
    assert response.json()["queued"] == "wh:\ud800legacy"
    state = json.loads((tmp_path / "state.json").read_text())
    assert state["webhook_inbox"]["wh"][0]["guid"] == "wh:\ud800legacy"


def test_a_webhook_body_that_is_not_valid_utf8_is_refused(tmp_path):
    """The guid is an identity; ``json.loads`` on bytes would accept WTF-8 that a save then rewrites."""
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(f"sources:\n  - id: wh\n    type: webhook\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "ADVISORY_RADAR_WEBHOOK_SECRET": WEBHOOK_SECRET}
    app = create_app(Runtime.build(cfg_path, environment), environment)
    client = TestClient(app)
    response = client.post(
        "/webhooks/wh",
        content=b'{"title": "Vendor advisory", "guid": "' + b"\xed\xa0\x80\xed\xb0\x80" + b'"}',
        headers={"Authorization": f"Bearer {WEBHOOK_SECRET}", "Content-Type": "application/json"},
    )
    assert response.status_code == 400
    assert not (tmp_path / "state.json").exists(), "a refused intake writes nothing"


def test_notifier_payload_shapes():
    calls = []

    def http(method, url, headers, body):
        calls.append((method, url, dict(headers), body))
        return 204, {}, b""

    entry = {
        "title": "CRITICAL: X",
        "body": "\n- **Severity:** CVSS 9.8",
        "tag": "critical",
        "kind": "new",
        "ids": ["CVE-2026-1"],
        "link": "https://v.example",
        "source": "s",
    }
    assert MatrixWebhookNotifier("m", "https://matrix.example/hook").send(entry, http) == 204
    assert NtfyNotifier("n", "https://ntfy.example", "alerts").send(entry, http) == 204
    assert GotifyNotifier("g", "https://gotify.example", "tok").send(entry, http) == 204
    matrix_call = next(c for c in calls if "matrix" in c[1])
    assert json.loads(matrix_call[3])["msgtype"] == "m.text"
    ntfy_call = next(c for c in calls if "ntfy" in c[1])
    # JSON body, not a Title header: a header cannot carry a non-Latin-1 title
    published = json.loads(ntfy_call[3])
    assert ntfy_call[1] == "https://ntfy.example" and published["title"] == "CRITICAL: X"
    assert published["topic"] == "alerts" and published["priority"] == 3
    assert published["message"] == "- Severity: CVSS 9.8"
    assert published["click"] == "https://v.example"
    assert "Authorization" not in ntfy_call[2]
    gotify_call = next(c for c in calls if "gotify" in c[1])
    assert gotify_call[1] == "https://gotify.example/message"
    assert "token=" not in gotify_call[1]
    assert gotify_call[2]["X-Gotify-Key"] == "tok"


def test_gotify_sends_special_character_token_in_header():
    calls = []

    def http(method, url, headers, body):
        calls.append((method, url, dict(headers), body))
        return 200, {}, b""

    token = "a&b?c#d%20e=f"
    entry = {"title": "T", "body": "B"}
    assert GotifyNotifier("g", "https://gotify.example/", token).send(entry, http) == 200
    assert calls[0][1] == "https://gotify.example/message"
    assert calls[0][2]["X-Gotify-Key"] == token
    assert "token=" not in calls[0][1]


def test_smtp_recipients_headers_validation_and_redacted_errors(monkeypatch, caplog):
    import logging
    import smtplib

    from advisory_radar.notifiers import SmtpNotifier, build_notifier

    base = {
        "id": "mail",
        "type": "smtp",
        "host": "smtp.example.net",
        "from": "radar@example.net",
        "username": "radar",
        "password": "super-secret-smtp-password",
    }
    list_notifier = build_notifier({**base, "to": ["ops@example.net", " sec@example.net "]}, {})
    assert list_notifier.to == ["ops@example.net", "sec@example.net"]
    str_notifier = build_notifier({**base, "to": "a@example.net, b@example.net"}, {})
    assert str_notifier.to == ["a@example.net", "b@example.net"]

    for bad_to in ([], ["   "], "", " , ", [123], "a@example.net\r\nBcc: x@example.net", ["a\nb@example.net"]):
        with pytest.raises(ValueError):
            build_notifier({**base, "to": bad_to}, {})
    for bad_from in ("", "  ", None, 123, "radar@example.net\r\nBcc: x@example.net", "radar\n@example.net"):
        with pytest.raises(ValueError):
            build_notifier({**base, "to": "ops@example.net", "from": bad_from}, {})

    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=30):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, context=None):
            pass

        def ehlo(self):
            pass

        def login(self, user, password):
            pass

        def send_message(self, message):
            sent.append(message)
            return {}

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    assert list_notifier.send({"title": "Alert", "body": "Body"}, lambda *a: (0, {}, b"")) == 200
    assert sent[0]["To"] == "ops@example.net, sec@example.net"
    assert sent[0]["Date"]
    assert sent[0]["Message-ID"]

    class FailingSMTP(FakeSMTP):
        def login(self, user, password):
            raise smtplib.SMTPAuthenticationError(535, f"bad password {password}".encode())

    monkeypatch.setattr(smtplib, "SMTP", FailingSMTP)
    with caplog.at_level(logging.WARNING, logger="advisory_radar"):
        assert list_notifier.send({"title": "Alert", "body": "Body"}, lambda *a: (0, {}, b"")) == 0
    assert "delivery failed" in caplog.text
    assert "SMTPAuthenticationError" in caplog.text and "535" in caplog.text
    assert "super-secret-smtp-password" not in caplog.text

    backslash_pw = r"p\w'secret"
    backslash_notifier = build_notifier({**base, "to": "ops@example.net", "password": backslash_pw}, {})
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="advisory_radar"):
        assert backslash_notifier.send({"title": "Alert", "body": "Body"}, lambda *a: (0, {}, b"")) == 0
    assert "delivery failed" in caplog.text
    assert "SMTPAuthenticationError" in caplog.text and "535" in caplog.text
    assert backslash_pw not in caplog.text
    assert r"p\\w" not in caplog.text
    assert "secret" not in caplog.text

    class TimeoutSMTP(FakeSMTP):
        def send_message(self, message):
            raise TimeoutError("timed out")

    monkeypatch.setattr(smtplib, "SMTP", TimeoutSMTP)
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="advisory_radar"):
        assert list_notifier.send({"title": "Alert", "body": "Body"}, lambda *a: (0, {}, b"")) == 0
    assert "delivery failed" in caplog.text
    assert "TimeoutError" in caplog.text
    direct = SmtpNotifier("m", "h", 587, "f@example.net", ["t@example.net"], None, None, True, False)
    assert isinstance(direct, SmtpNotifier)


def test_every_built_in_is_configurable_through_yaml(tmp_path):
    """A builder key the config parser rejects is an integration nobody can configure."""
    from advisory_radar.config import load_config
    from advisory_radar.pipeline import build_plugins

    configs = {
        "changedetection": "sources:\n  - id: c\n    type: changedetection\n    url: https://cd.example.com\n"
        "    api_key: k\n    tag: advisories\n",
        "ntfy": "notifiers:\n  - id: n\n    type: ntfy\n    url: https://ntfy.example.com\n    topic: alerts\n"
        "    priority: 4\n",
        "gotify": "notifiers:\n  - id: g\n    type: gotify\n    url: https://gotify.example.com\n    token: t\n"
        "    priority: 5\n",
        "smtp": "notifiers:\n  - id: s\n    type: smtp\n    host: smtp.example.com\n    port: 587\n"
        "    from: radar@example.com\n    to: ops@example.com\n    username: u\n    password: p\n"
        "    use_tls: true\n",
    }
    for name, body in configs.items():
        path = tmp_path / f"{name}.yml"
        state = tmp_path / f"{name}.json"
        path.write_text(body + f"state_path: {state}\n")
        cfg = load_config(path, {})
        assert build_plugins(cfg, {}) is not None, name


def test_a_delivered_webhook_entry_leaves_the_inbox(tmp_path):
    """Both an id-bearing and an id-less entry must be cleaned up, or the inbox grows forever."""
    from advisory_radar import core, pipeline
    from advisory_radar.config import load_config
    from advisory_radar.sources import WebhookSource
    from advisory_radar.state import load_state_document

    path = tmp_path / "c.yml"
    path.write_text(f"sources:\n  - id: wh\n    type: webhook\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    cfg = load_config(path, {})
    state = core.new_state()
    state["webhook_inbox"] = {
        "wh": [
            {"guid": "with-id", "title": "CVE-2026-1111 fixed", "summary": "", "link": "https://v.example/a"},
            {"guid": "no-ids", "title": "routine maintenance", "summary": "", "link": "https://v.example/b"},
        ]
    }
    cfg.store().save(state)

    sent = []

    class Recorder:
        id = "rec"

        def send(self, entry, http):
            sent.append(entry)
            return 200

    # two passes: the first classifies and delivers, the second sees the entries claimed and drops them
    for _ in range(2):
        pipeline.run_pass(
            cfg,
            [WebhookSource("wh")],
            [Recorder()],
            http=lambda *a: (404, {}, b""),
            clock=lambda: 1_700_000_000.0,
            sleep=lambda s: None,
        )
    state = load_state_document(cfg.state_path, core.STATE_SCHEMA, "state")
    # the point is the cleanup: whatever the classification decided, the entry has been accounted for
    assert not state.get("webhook_inbox", {}).get("wh"), "a handled entry is removed from the inbox"


def test_a_non_latin1_title_is_delivered_by_ntfy():
    """An em dash in a header would fail on every retry; the JSON body carries it."""
    calls = []

    def http(method, url, headers, body):
        calls.append((url, dict(headers), body))
        return 200, {}, b""

    entry = {"title": "CRITICAL: fixed — 修正", "body": "b", "tag": "critical"}
    assert NtfyNotifier("n", "https://ntfy.example", "alerts").send(entry, http) == 200
    body = calls[0][2]
    assert isinstance(body, bytes)
    decoded = json.loads(body.decode("utf-8"))
    assert decoded["title"] == "CRITICAL: fixed — 修正"
    assert decoded["message"] == "b"
    assert "click" not in decoded
    assert not any("Title" in name for name in calls[0][1])


def test_ntfy_auth_headers_and_validation():
    import base64

    from advisory_radar.notifiers import build_notifier

    entry = {"title": "WARNING: Y", "body": "\nbody text", "tag": "warning"}

    plain_calls: list = []
    assert NtfyNotifier("n", "https://ntfy.example/", "alerts").send(entry, recording_http(plain_calls)) == 204
    assert "Authorization" not in plain_calls[0][2]

    bearer_calls: list = []
    bearer = build_notifier(
        {"id": "n-tok", "type": "ntfy", "url": "https://ntfy.example", "topic": "alerts", "token": "tk-synthetic"},
        {},
    )
    assert bearer.send(entry, recording_http(bearer_calls)) == 204
    assert bearer_calls[0][2]["Authorization"] == "Bearer tk-synthetic"

    basic_calls: list = []
    basic = build_notifier(
        {
            "id": "n-basic",
            "type": "ntfy",
            "url": "https://ntfy.example",
            "topic": "alerts",
            "username": "radar-user",
            "password": "pw-synthetic",
        },
        {},
    )
    assert basic.send(entry, recording_http(basic_calls)) == 204
    auth_header = basic_calls[0][2]["Authorization"]
    assert auth_header.startswith("Basic ")
    assert base64.b64decode(auth_header.removeprefix("Basic ")).decode("utf-8") == "radar-user:pw-synthetic"

    # Conflicting, partial, and blank credentials fail fast without echoing secret values.
    invalid_cases = [
        {"token": "tk-secret", "username": "u"},
        {"token": "tk-secret", "password": "pw-secret"},
        {"token": "tk-secret", "username": "u", "password": "pw-secret"},
        {"username": "u"},
        {"password": "pw-secret"},
        {"token": ""},
        {"token": "   "},
        {"username": "", "password": "pw-secret"},
        {"username": "   ", "password": "pw-secret"},
        {"username": "u", "password": ""},
        {"username": "u", "password": "   "},
    ]
    for kwargs in invalid_cases:
        with pytest.raises(ValueError) as exc_info:
            build_notifier(
                {"id": "n-bad", "type": "ntfy", "url": "https://ntfy.example", "topic": "alerts", **kwargs},
                {},
            )
        assert "tk-secret" not in str(exc_info.value)
        assert "pw-secret" not in str(exc_info.value)


@pytest.mark.parametrize(
    ("link", "expected"),
    [
        ("https://advisory.example/1", "https://advisory.example/1"),
        ("https://xn--bcher-kva.example/1", "https://xn--bcher-kva.example/1"),
        ("http://advisory.example/2", None),
        ("", None),
        (None, None),
        ("ftp://advisory.example/3", None),
        ("javascript:alert(1)", None),
        ("https://bücher.example/1", None),
        ("https://user:pass@advisory.example/1", None),
        ("https://user%40advisory.example/1", None),
        ("https://localhost/1", None),
        ("https://sub.localhost/1", None),
        ("https://localhost./1", None),
        ("https://intranet/1", None),
        ("https://rsshub." + "internal/private-query?token=abc", None),
        ("https://printer." + "local/1", None),
        ("https://router." + "home.arpa/1", None),
        ("https://home" + ".arpa/", None),
        ("https://127.1/private?token=abc", None),
        ("https://0x7f.1/1", None),
        ("https://0177.0.0.1/1", None),
        ("https://2130706433/1", None),
        ("https://127.0.0.1/1", None),
        ("https://" + ".".join(("10", "0", "0", "5")) + "/1", None),
        ("https://198.51.100.1/1", None),
        ("https://[::1]/1", None),
        ("https://[::ffff:192.0.2.1]/1", None),
    ],
)
def test_ntfy_click_url_and_message_body(link, expected):
    calls: list = []
    entry = {"title": "WARNING: Demo", "body": "\n\nFirst line\nSecond line", "tag": "warning", "link": link}
    assert NtfyNotifier("n", "https://ntfy.example", "alerts").send(entry, recording_http(calls)) == 204
    payload = json.loads(calls[0][3].decode("utf-8"))
    assert payload["message"] == "First line\nSecond line"
    assert payload.get("click") == expected
    if expected is None:
        assert "click" not in payload


def test_ntfy_omits_click_for_hidden_source_host(monkeypatch):
    from advisory_radar import core

    hidden_url = "https://feed-mirror.example/private-query?token=abc"
    trailing_dot_url = "https://FEED-MIRROR.EXAMPLE./private-query?token=abc"
    public_url = "https://vendor.example/advisory"

    monkeypatch.setattr(core, "HIDDEN_SOURCE_HOSTS", frozenset())
    unhidden_calls: list = []
    assert (
        NtfyNotifier("n", "https://ntfy.example", "alerts").send(
            {"title": "WARNING: Demo", "body": "\nbody", "tag": "warning", "link": hidden_url},
            recording_http(unhidden_calls),
        )
        == 204
    )
    assert json.loads(unhidden_calls[0][3].decode("utf-8"))["click"] == hidden_url

    monkeypatch.setattr(core, "HIDDEN_SOURCE_HOSTS", frozenset({"feed-mirror.example"}))
    hidden_calls: list = []
    for link in (hidden_url, trailing_dot_url, public_url):
        assert (
            NtfyNotifier("n", "https://ntfy.example", "alerts").send(
                {"title": "WARNING: Demo", "body": "\nbody", "tag": "warning", "link": link},
                recording_http(hidden_calls),
            )
            == 204
        )
    assert "click" not in json.loads(hidden_calls[0][3].decode("utf-8"))
    assert "click" not in json.loads(hidden_calls[1][3].decode("utf-8"))
    assert json.loads(hidden_calls[2][3].decode("utf-8"))["click"] == public_url


def test_ntfy_empty_body_falls_back_to_title_and_caps_message():
    calls: list = []
    notifier = NtfyNotifier("n", "https://ntfy.example", "alerts")
    empty_body_entry = {"title": "WARNING: Only title", "body": "\n\n", "tag": "warning"}
    assert notifier.send(empty_body_entry, recording_http(calls)) == 204
    assert json.loads(calls[0][3].decode("utf-8"))["message"] == "WARNING: Only title"

    long_body_entry = {"title": "WARNING: Long", "body": "x" * 4000, "tag": "warning"}
    assert notifier.send(long_body_entry, recording_http(calls)) == 204
    assert len(json.loads(calls[1][3].decode("utf-8"))["message"]) == 3500


def test_smtp_verifies_the_server_certificate():
    """Both TLS paths must use a validating context, or the login is handed to an interceptor."""
    import smtplib
    import ssl

    from advisory_radar.notifiers import SmtpNotifier

    init_contexts: list[object] = []
    starttls_contexts: list[object] = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None, context=None):
            init_contexts.append(context)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self, context=None):
            starttls_contexts.append(context)

        def ehlo(self):
            return None

        def login(self, user, password):
            return None

        def send_message(self, message):
            return {}

    original_smtp, original_ssl = smtplib.SMTP, smtplib.SMTP_SSL
    smtplib.SMTP, smtplib.SMTP_SSL = FakeSMTP, FakeSMTP
    try:
        submission = SmtpNotifier("s", "h", 587, "a@example.com", ["b@example.com"], "u", "p", True, False)
        assert submission.send({"title": "t", "body": "b"}, lambda *a: (0, {}, b"")) == 200
        implicit = SmtpNotifier("s", "h", 465, "a@example.com", ["b@example.com"], "u", "p", False, True)
        assert implicit.send({"title": "t", "body": "b"}, lambda *a: (0, {}, b"")) == 200
    finally:
        smtplib.SMTP, smtplib.SMTP_SSL = original_smtp, original_ssl
    assert starttls_contexts and all(isinstance(c, ssl.SSLContext) for c in starttls_contexts), (
        "STARTTLS must be given a validating context"
    )
    assert any(isinstance(c, ssl.SSLContext) for c in init_contexts), "implicit TLS must be given a validating context"


def test_a_full_webhook_inbox_refuses_rather_than_discards(tmp_path):
    """An acknowledged, unprocessed advisory must never be dropped to make room."""

    from fastapi.testclient import TestClient

    from advisory_radar import core
    from advisory_radar.state import load_state_document
    from advisory_radar.web import create_app

    path = tmp_path / "c.yml"
    path.write_text(f"sources:\n  - id: wh\n    type: webhook\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "ADVISORY_RADAR_WEBHOOK_SECRET": WEBHOOK_SECRET}
    runtime = Runtime.build(path, environment)
    app = create_app(runtime, environment)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {WEBHOOK_SECRET}"}
    for index in range(500):
        response = client.post("/webhooks/wh", json={"title": f"advisory {index}"}, headers=headers)
        assert response.status_code == 200
    refused = client.post("/webhooks/wh", json={"title": "one too many"}, headers=headers)
    assert refused.status_code == 429, "a full inbox refuses the new entry"
    state = load_state_document(runtime.cfg.state_path, core.STATE_SCHEMA, "state")
    inbox = state["webhook_inbox"]["wh"]
    assert len(inbox) == 500
    assert inbox[0]["title"] == "advisory 0", "the first accepted entry is still there"


def test_an_oversized_login_body_is_refused_before_buffering(tmp_path):
    from fastapi.testclient import TestClient

    from advisory_radar.runtime import Runtime
    from advisory_radar.web import LOGIN_BODY_LIMIT, create_app

    path = tmp_path / "c.yml"
    path.write_text(f"sources: []\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}
    client = TestClient(create_app(Runtime.build(path, environment), environment))
    big = b"token=" + b"x" * (LOGIN_BODY_LIMIT + 1)
    assert client.post("/login", content=big).status_code == 413


def test_a_config_spelling_error_does_not_disable_smtp_tls(tmp_path):
    """A misspelled boolean must be rejected: silently meaning "off" would authenticate in plaintext."""
    import pytest

    from advisory_radar.config import load_config
    from advisory_radar.pipeline import build_plugins

    path = tmp_path / "c.yml"
    path.write_text(
        "sources: []\nnotifiers:\n  - id: s\n    type: smtp\n    host: h\n    from: a@example.com\n"
        "    to: b@example.com\n    use_tls: ${SMTP_TLS}\n" + f"state_path: {tmp_path}/state.json\n"
    )
    with pytest.raises((ValueError, KeyError)):
        build_plugins(load_config(path, {"SMTP_TLS": "treu"}), {"SMTP_TLS": "treu"})


def test_implicit_tls_is_a_configurable_key(tmp_path):
    from advisory_radar.config import load_config
    from advisory_radar.pipeline import build_plugins

    path = tmp_path / "c.yml"
    path.write_text(
        "sources: []\nnotifiers:\n  - id: s\n    type: smtp\n    host: h\n    port: 465\n"
        "    from: a@example.com\n    to: b@example.com\n    implicit_tls: true\n"
        + f"state_path: {tmp_path}/state.json\n"
    )
    sources, notifiers = build_plugins(load_config(path, {}), {})
    assert notifiers[0].implicit_tls is True


def test_a_partial_smtp_refusal_is_not_a_delivery():
    import smtplib

    from advisory_radar.notifiers import SmtpNotifier

    class FakeSMTP:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self, context=None):
            return None

        def ehlo(self):
            return None

        def login(self, user, password):
            return None

        def send_message(self, message):
            return {"refused@example.com": (550, b"no such user")}

    original = smtplib.SMTP
    smtplib.SMTP = FakeSMTP
    try:
        notifier = SmtpNotifier("s", "h", 587, "a@example.com", ["b@example.com"], None, None, True, False)
        assert notifier.send({"title": "t", "body": "b"}, lambda *a: (0, {}, b"")) == 0, (
            "a refused recipient means the alert must stay pending"
        )
    finally:
        smtplib.SMTP = original


def test_a_webhook_guid_carrying_a_newline_is_released_and_sent_once(tmp_path):
    """The inbox is released on the identity classification records, so the same entry is not re-sent."""
    from advisory_radar import core, pipeline
    from advisory_radar.config import load_config
    from advisory_radar.sources import WebhookSource
    from advisory_radar.state import load_state_document

    path = tmp_path / "c.yml"
    path.write_text(f"sources:\n  - id: wh\n    type: webhook\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    cfg = load_config(path, {})
    state = core.new_state()
    state["webhook_inbox"] = {
        "wh": [{"guid": "a\nb", "title": "routine maintenance", "summary": "", "link": "https://v.example/b"}]
    }
    from advisory_radar.state import save_state

    save_state(cfg.state_path, state)

    sent = []

    class Recorder:
        id = "rec"

        def send(self, entry, http):
            sent.append(entry)
            return 200

    # Two passes: a second delivery would mean the inbox never recognised the claim it recorded.
    for _ in range(2):
        pipeline.run_pass(
            cfg,
            [WebhookSource("wh")],
            [Recorder()],
            http=lambda *a: (404, {}, b""),
            clock=lambda: 1_700_000_000.0,
            sleep=lambda s: None,
        )
    assert not (load_state_document(cfg.state_path, core.STATE_SCHEMA, "state").get("webhook_inbox") or {}).get("wh")
    assert len(sent) == 1, "the same inbox entry must not be classified and sent on every pass"


# --- the signed generic webhook ------------------------------------------------------------------


def webhook_payload(entry: dict) -> dict:
    """What ``WebhookNotifier`` posts, spelled out so a test can pin the exact body."""
    return {
        "title": entry["title"],
        "body": entry["body"],
        "tag": entry["tag"],
        "kind": entry["kind"],
        "ids": entry["ids"],
        "link": entry.get("link", ""),
        "source": entry.get("source", ""),
    }


def webhook_entry() -> dict:
    return {
        "title": "CRITICAL: fixed — 修正",
        "body": "\n- **Severity:** CVSS 9.8",
        "tag": "critical",
        "kind": "new",
        "ids": ["CVE-2026-1"],
        "link": "https://v.example/a",
        "source": "vendor.example",
    }


def recording_http(calls: list):
    def http(method, url, headers, body):
        calls.append((method, url, dict(headers), body))
        return 204, {}, b""

    return http


def test_a_signed_webhook_verifies_over_the_exact_posted_bytes():
    calls: list = []
    notifier = WebhookNotifier(
        "w", "https://hooks.example/x", {"X-Custom": "1"}, secret="s3cret", clock=lambda: 1_700_000_000.9
    )
    entry = webhook_entry()
    assert notifier.send(entry, recording_http(calls)) == 204
    method, url, headers, body = calls[0]
    assert (method, url) == ("POST", "https://hooks.example/x")
    assert headers["Content-Type"] == "application/json" and headers["X-Custom"] == "1"
    assert headers["X-ADR-Timestamp"] == "1700000000", "the header is the clock's whole seconds"
    # Recompute exactly as the module docstring tells a receiver to: over the bytes that were posted.
    expected = "sha256=" + hmac.new(b"s3cret", b"1700000000." + body, hashlib.sha256).hexdigest()
    assert hmac.compare_digest(headers["X-ADR-Signature"], expected)
    assert json.loads(body) == webhook_payload(entry)
    assert body == json.dumps(webhook_payload(entry)).encode(), "the signed bytes are the posted bytes"


def test_a_wrong_secret_fails_verification():
    entry = webhook_entry()
    signatures = []
    for secret in ("right-secret", "wrong-secret"):
        calls: list = []
        notifier = WebhookNotifier("w", "https://hooks.example/x", secret=secret, clock=lambda: 1_700_000_000.0)
        assert notifier.send(entry, recording_http(calls)) == 204
        signatures.append(calls[0][2])
    body = calls[0][3]
    right, wrong = signatures
    assert right["X-ADR-Signature"] != wrong["X-ADR-Signature"]
    assert hmac.compare_digest(
        right["X-ADR-Signature"],
        "sha256=" + hmac.new(b"right-secret", b"1700000000." + body, hashlib.sha256).hexdigest(),
    )
    assert not hmac.compare_digest(
        right["X-ADR-Signature"],
        "sha256=" + hmac.new(b"wrong-secret", b"1700000000." + body, hashlib.sha256).hexdigest(),
    )


def test_without_a_secret_the_request_is_unchanged():
    calls: list = []
    entry = webhook_entry()
    notifier = WebhookNotifier("w", "https://hooks.example/x", {"X-Custom": "1"})
    assert notifier.send(entry, recording_http(calls)) == 204
    _, url, headers, body = calls[0]
    assert url == "https://hooks.example/x"
    assert headers == {"Content-Type": "application/json", "X-Custom": "1"}
    assert body == json.dumps(webhook_payload(entry)).encode(), "no secret, the same bytes as before signing"


def test_the_signed_body_is_serialised_once(monkeypatch):
    """A second serialisation would be signed, and the receiver's bytes would not match it."""
    from advisory_radar import notifiers as notifier_module

    calls: list = []
    real_dumps = json.dumps
    serialisations = iter(range(100))

    def shifting_dumps(payload):
        # Each call yields different bytes, so a signature taken over a re-serialisation cannot match the body.
        return real_dumps(payload) + " " * next(serialisations)

    monkeypatch.setattr(notifier_module.json, "dumps", shifting_dumps)
    entry = webhook_entry()
    notifier = WebhookNotifier("w", "https://hooks.example/x", secret="s3cret", clock=lambda: 1_700_000_000.0)
    assert notifier.send(entry, recording_http(calls)) == 204
    headers, body = calls[0][2], calls[0][3]
    expected = "sha256=" + hmac.new(b"s3cret", b"1700000000." + body, hashlib.sha256).hexdigest()
    assert hmac.compare_digest(headers["X-ADR-Signature"], expected)
    assert json.loads(body) == webhook_payload(entry)


def test_a_configured_header_cannot_spoof_the_signature():
    calls: list = []
    notifier = WebhookNotifier(
        "w",
        "https://hooks.example/x",
        {"X-ADR-Signature": "sha256=spoofed", "x-adr-timestamp": "1"},
        secret="s3cret",
        clock=lambda: 1_700_000_000.0,
    )
    assert notifier.send(webhook_entry(), recording_http(calls)) == 204
    headers = calls[0][2]
    names = [name.lower() for name in headers]
    assert names.count("x-adr-signature") == 1 and names.count("x-adr-timestamp") == 1
    assert headers["X-ADR-Timestamp"] == "1700000000"
    assert headers["X-ADR-Signature"] != "sha256=spoofed"


def test_the_webhook_builder_carries_the_secret():
    from advisory_radar.notifiers import build_notifier

    notifier = build_notifier({"id": "w", "type": "webhook", "url": "https://hooks.example/x", "secret": "s3cret"}, {})
    assert isinstance(notifier, WebhookNotifier)
    assert notifier.secret == "s3cret"


def test_a_webhook_signing_secret_reaches_the_built_notifier(tmp_path):
    """The YAML key, the builder and the signature are one path.

    A secret that never reaches the notifier would sign nothing, so the test goes through the real builder.
    """
    from advisory_radar.config import load_config
    from advisory_radar.pipeline import build_plugins

    path = tmp_path / "c.yml"
    path.write_text(
        "sources: []\n"
        "notifiers:\n"
        "  - id: hooks\n"
        "    type: webhook\n"
        "    url: ${HOOK}\n"
        "    secret: ${SIGNING}\n"
        f"state_path: {tmp_path}/state.json\n"
    )
    environment = {"HOOK": "https://hooks.example.net/x", "SIGNING": "s3cret-value"}
    _, notifiers = build_plugins(load_config(path, environment), environment)
    notifier = notifiers[0]
    assert notifier.secret == "s3cret-value"
    calls: list = []
    assert notifier.send(webhook_entry(), recording_http(calls)) == 204
    _, url, headers, body = calls[0]
    assert url == "https://hooks.example.net/x"
    timestamp = headers["X-ADR-Timestamp"].encode("ascii")
    expected = "sha256=" + hmac.new(b"s3cret-value", timestamp + b"." + body, hashlib.sha256).hexdigest()
    assert hmac.compare_digest(headers["X-ADR-Signature"], expected)


# --- plain text on the channels that show Markdown raw (issue #273) ---

_HOSTILE = "lib_foo [docs](https://evil.example.com) <tag> & @everyone https://bad.example.com 漏洞"
_PLAIN = "lib_foo [docs](https:\u200b//evil.example.com) <tag> & @\u200beveryone https:\u200b//bad.example.com 漏洞"
_ADVISORY = "https://vendor.example.com/adv/CVE-2099-0001_x"
_PLAIN_TITLE = f"WARNING: {_PLAIN.partition('\u200beveryone')[0]}… - not scored yet, details may change"
_PLAIN_BODY = (
    "\nCVE-2099-0001 - no known exploitation yet  \nAffected: unknown. Fixed version: unknown  \n"
    f"Note: {_PLAIN}  \n{_ADVISORY}"
)


def _hostile_entry() -> dict:
    title, body = core.render(
        "warning",
        core.Decider("CVE-2099-0001"),
        _HOSTILE,
        ["CVE-2099-0001"],
        _ADVISORY,
        kev_known=True,
        thresholds=DEFAULT_THRESHOLDS,
        context=f"**Note:** {inert(core.neutralise(_HOSTILE))}",
    )
    return {"kind": "new", "tag": "warning", "title": title, "body": body, "ids": ["CVE-2099-0001"], "link": _ADVISORY}


def _sent_json(notifier, entry: dict) -> dict:
    calls: list = []
    assert notifier.send(entry, recording_http(calls)) == 204
    return json.loads(calls[0][3])


def _sent_mail(monkeypatch, entry: dict):
    import smtplib

    sent = []

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send_message(self, message):
            sent.append(message)
            return {}

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    notifier = SmtpNotifier("m", "smtp.example.com", 25, "a@example.com", ["b@example.com"], None, None, False, False)
    assert notifier.send(entry, recording_http([])) == 200
    return sent[0]


def test_ntfy_sends_plain_text():
    payload = _sent_json(NtfyNotifier("n", "https://ntfy.example.com", "alerts"), _hostile_entry())
    assert payload["title"] == _PLAIN_TITLE
    assert payload["message"] == _PLAIN_BODY.lstrip("\n")
    assert payload["click"] == _ADVISORY


def test_smtp_sends_plain_subject_and_body(monkeypatch):
    message = _sent_mail(monkeypatch, _hostile_entry())
    assert message["Subject"] == _PLAIN_TITLE
    assert message.get_content() == _PLAIN_BODY + "\n"


def test_log_writes_plain_text(caplog):
    with caplog.at_level(logging.INFO, logger="advisory_radar"):
        assert LogNotifier("s").send(_hostile_entry(), recording_http([])) == 200
    expected = f"log notifier s: [warning] {log_safe(_PLAIN_TITLE)} {log_safe(_PLAIN_BODY)}"
    assert caplog.records[-1].getMessage() == expected


def test_gotify_sends_a_plain_title_and_the_markdown_body():
    entry = _hostile_entry()
    payload = _sent_json(GotifyNotifier("g", "https://gotify.example.com", "tok"), entry)
    assert payload["title"] == _PLAIN_TITLE
    assert payload["message"] == entry["body"]


def test_discord_parses_no_mentions():
    entry = _hostile_entry()
    payload = _sent_json(DiscordWebhookNotifier("d", "https://discord.example.com/hook"), entry)
    assert payload == {"content": f"**{entry['title']}**{entry['body']}", "allowed_mentions": {"parse": []}}


def test_markdown_channel_payloads_are_byte_identical():
    entry = _hostile_entry()
    title, body = entry["title"], entry["body"]
    expected = [
        (
            AppriseNotifier("a", "https://apprise.example.com", "alerts", "pw"),
            {"title": title, "body": body, "tag": "warning", "format": "markdown"},
        ),
        (
            WebhookNotifier("w", "https://hook.example.com", secret=WEBHOOK_SECRET, clock=lambda: 1),
            {
                "title": title,
                "body": body,
                "tag": "warning",
                "kind": "new",
                "ids": ["CVE-2099-0001"],
                "link": _ADVISORY,
                "source": "",
            },
        ),
        (
            MatrixWebhookNotifier("x", "https://matrix.example.com/hook"),
            {"msgtype": "m.text", "text": f"**{title}**\n{body}"},
        ),
    ]
    for notifier, payload in expected:
        calls: list = []

        def http(method, url, headers, body, calls=calls):
            calls.append(body)
            return 200, {}, b""  # Apprise reads a 204 as "nothing configured"

        assert notifier.send(entry, http) == 200
        assert calls == [json.dumps(payload).encode()]


@pytest.mark.parametrize(
    ("entry", "title", "body"),
    [
        (
            delivery.digest_message([_hostile_entry()]),
            "WARNING: digest of 1 advisory",
            f"\n- {_PLAIN_TITLE} (CVE-2099-0001)",
        ),
        (
            delivery_test_entry("en"),
            "WARNING: advisory-radar test notification",
            "\n- Severity: test\n- Note: if you read this, delivery works.",
        ),
    ],
    ids=["digest", "test-message"],
)
def test_digest_and_test_message_are_plain(monkeypatch, entry, title, body):
    message = _sent_mail(monkeypatch, entry)
    assert message["Subject"] == title
    assert message.get_content() == body + "\n"


def test_to_plain_is_one_pass_and_drops_the_backslash_a_cut_left():
    assert to_plain(core.neutralise(r"a\*b **c** <https://x.example.com> d\://e")) == (
        "a\\*b **c** <https:\u200b//x.example.com> d\\:\u200b//e"
    )
    assert to_plain("- **x https\\:/…**") == "- x https:/…"
    assert to_plain("- **x \\…**") == "- x …"


@pytest.mark.parametrize("scheme", ["HTTPS", "Https"])
def test_an_autolink_loses_its_brackets_whatever_the_case_of_its_scheme(scheme):
    # `core._autolink` keeps the spelling of the feed, and a URL scheme has no case.
    link = f"{scheme}://vendor.example.com/adv"
    assert to_plain(core._autolink(link)) == link


@pytest.mark.parametrize("filler", ["x", "漏"])
def test_ntfy_cuts_by_bytes_and_keeps_the_advisory_link(filler):
    entry = {"title": "T", "body": f"\n{filler * 3600}\n- <{_ADVISORY}>", "tag": "warning", "link": _ADVISORY}
    message = _sent_json(NtfyNotifier("n", "https://ntfy.example.com", "alerts"), entry)["message"]
    assert len(message.encode()) <= 4096
    assert message.startswith(filler * 100)
    assert message.endswith(f"…\n{_ADVISORY}")
    assert "\ufffd" not in message


def _pushover_http(calls: list, status: int = 200, answer: bytes = b'{"status":1}'):
    def http(method, url, headers, body):
        calls.append((method, url, headers, body))
        return status, {}, answer

    return http


def _pushover_sent(entry: dict, **kwargs) -> dict:
    calls: list = []
    assert PushoverNotifier("p", "app-token", "user-key", **kwargs).send(entry, _pushover_http(calls)) == 200
    assert calls[0][1] == "https://api.pushover.net/1/messages.json"
    return json.loads(calls[0][3])


def _slack_sent(entry: dict) -> dict:
    return _sent_json(SlackWebhookNotifier("s", "https://hooks.example.com/services/x"), entry)


def test_pushover_sends_the_golden_plain_payload():
    assert _pushover_sent(_hostile_entry()) == {
        "token": "app-token",
        "user": "user-key",
        "title": _PLAIN_TITLE,
        "message": _PLAIN_BODY.lstrip("\n"),
        "priority": 0,
        "url": _ADVISORY,
        "url_title": "Advisory",
    }


def test_slack_sends_vendor_text_only_as_plain_text():
    def plain(text):
        return {"type": "plain_text", "text": text, "emoji": False}

    assert _slack_sent(_hostile_entry()) == {
        "text": _PLAIN_TITLE.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"),
        "mrkdwn": False,
        "blocks": [
            {"type": "header", "text": plain(_PLAIN_TITLE[:150])},
            {"type": "section", "text": plain(_PLAIN_BODY.strip())},
            {"type": "section", "text": {"type": "mrkdwn", "text": f"<{_ADVISORY}|Advisory>"}},
        ],
    }


def test_pushover_and_slack_cut_by_characters_and_keep_the_link():
    body = f"\n{'漏' * 4000}\n- <{_ADVISORY}>"
    entry = {"title": "漏" * 300, "body": body, "tag": "warning", "link": _ADVISORY}
    pushed = _pushover_sent(entry)
    assert pushed["title"] == "漏" * 250
    assert len(pushed["message"]) == 1024
    assert pushed["message"].endswith(f"…\n{_ADVISORY}")
    assert pushed["url"] == _ADVISORY
    blocks = _slack_sent(entry)["blocks"]
    assert blocks[0]["text"]["text"] == "漏" * 150
    assert len(blocks[1]["text"]["text"]) == 3000
    assert blocks[1]["text"]["text"].endswith(f"漏…\n{_ADVISORY}")
    assert blocks[2]["text"]["text"] == f"<{_ADVISORY}|Advisory>"


def test_slack_escapes_the_link_and_pushover_omits_an_oversized_url():
    entry = {"title": "T", "body": "b", "tag": "warning", "link": "https://vendor.example.com/a?x=1&y=2"}
    assert _slack_sent(entry)["blocks"][-1]["text"]["text"] == "<https://vendor.example.com/a?x=1&amp;y=2|Advisory>"
    long_link = "https://vendor.example.com/" + "a" * 3000
    assert "url" not in _pushover_sent({**entry, "link": long_link})
    assert len(_slack_sent({**entry, "link": long_link})["blocks"]) == 2


@pytest.mark.parametrize(
    "link",
    ["", "https://127.0.0.1/a", "https://intranet/a", "https://feed-mirror.example.com/a", "http://example.com/a"],
)
def test_pushover_and_slack_send_no_hidden_or_private_link(monkeypatch, link):
    monkeypatch.setattr(core, "HIDDEN_SOURCE_HOSTS", frozenset({"feed-mirror.example.com"}))
    entry = {"title": "T", "body": f"\nbody {core._autolink(link)}", "tag": "warning", "link": link}
    pushed = _pushover_sent(entry)
    assert "url" not in pushed and "url_title" not in pushed
    blocks = _slack_sent(entry)["blocks"]
    assert [block["type"] for block in blocks] == ["header", "section"]
    calls: list = []
    NtfyNotifier("n", "https://ntfy.example", "alerts").send(entry, recording_http(calls))
    for message in (pushed["message"], blocks[1]["text"]["text"], json.loads(calls[0][3])["message"]):
        assert message.startswith("body ")
        assert not link.startswith("https://") or message == "body …"


@pytest.mark.parametrize(
    "link",
    [
        "https://127.0.0.1/private?ref=x1y2",
        "https://127.0.0.1/x1y2/" + "a" * 3000,
        "https://v.example.com/x1y2/" + "a" * 3000,
    ],
)
def test_no_plain_text_channel_shows_a_private_or_cut_link_of_a_rendered_message(monkeypatch, caplog, link):
    import smtplib

    title, body = core.render(
        "warning", core.Decider(), "Demo", [], link, kev_known=True, thresholds=DEFAULT_THRESHOLDS
    )
    entry = {"title": title, "body": body, "tag": "warning", "link": link}
    mails: list = []

    class FakeSMTP:
        def __init__(self, *args, **kwargs): ...

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def ehlo(self): ...

        def send_message(self, message):
            mails.append(message.get_content())
            return {}

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    SmtpNotifier("s", "h", 25, "a@example.com", ["b@example.com"], None, None, False, False).send(entry, None)
    calls: list = []
    NtfyNotifier("n", "https://ntfy.example", "alerts").send(entry, recording_http(calls))
    with caplog.at_level("INFO"):
        LogNotifier("l").send(entry, None)
    shown = [
        mails[0],
        caplog.text,
        json.loads(calls[0][3])["message"],
        _pushover_sent(entry)["message"],
        _slack_sent(entry)["blocks"][1]["text"]["text"],
        json.loads(_matrix_call(entry)[3])["body"],
    ]
    assert all("Affected: unknown" in text for text in shown)
    assert not [text for text in shown if "x1y2" in text or "127.0.0.1" in text]


def test_a_push_message_never_ends_in_a_part_of_a_link():
    long_link = "https://vendor.example.com/" + "a" * 1100
    body = f"\n- Advisory: {core._autolink(long_link)}\n- more"
    entry = {"title": "T", "body": body, "tag": "warning", "link": long_link}
    assert _pushover_sent(entry)["message"] == "- Advisory: …"
    # 1000 characters of two bytes each: within the 1024 characters, so the link stays whole.
    wide_link = "https://vendor.example.com/" + "é" * 900
    entry = {"title": "T", "body": f"\n{'x' * 200}\n{core._autolink(wide_link)}", "tag": "warning", "link": wide_link}
    assert _pushover_sent(entry)["message"] == f"{'x' * 95}…\n{wide_link}"


@pytest.mark.parametrize("room", range(560, 1240, 7))
def test_no_copy_of_a_repeated_link_is_cut(room):
    link = "https://vendor.example.com/" + "a" * 573
    other = "HTTPS://other.example.com/" + "b" * 200
    body = (
        f"\n- Advisory: {core._autolink(link)}\n{'é' * (room - 540)}\n- Channel: {core._autolink(link)} {other}\n- end"
    )
    entry = {"title": "T", "body": body, "tag": "warning", "link": link}
    calls: list = []
    NtfyNotifier("n", "https://ntfy.example", "alerts").send(
        {**entry, "body": body + "é" * 3000}, recording_http(calls)
    )
    texts = [
        _pushover_sent(entry)["message"],
        json.loads(calls[0][3])["message"],
        _slack_sent({**entry, "body": "x" * (room + 1200) + body})["blocks"][1]["text"]["text"],
        json.loads(_matrix_call({**entry, "body": "x" * (room + 2200) + body})[3])["body"],
    ]
    assert all(len(text) <= limit for text, limit in zip(texts, (1024, 3500, 3000, 4000), strict=True))
    for text in texts:
        assert link in text
        shown = re.findall(r"https?://\S*", text, re.IGNORECASE)
        assert set(shown) <= {link, other}
        assert not re.search(r"(?i)\bh(t(t(p(s(:/?)?)?)?)?)?…", text)


@pytest.mark.parametrize(
    "entry",
    [delivery.digest_message([_hostile_entry()]), delivery_test_entry("en"), {**_hostile_entry(), "body": "\n"}],
    ids=["digest", "test-message", "empty-body"],
)
def test_pushover_and_slack_send_digest_test_and_empty_messages(entry):
    title = to_plain(entry["title"])
    expected = to_plain(entry["body"]).strip() or title
    assert _pushover_sent(entry)["message"] == expected
    assert _slack_sent(entry)["blocks"][1]["text"]["text"] == expected


@pytest.mark.parametrize("priority", [2, -3, 1.5, True, "high", ""])
def test_pushover_refuses_a_priority_outside_its_limits(priority):
    with pytest.raises(ValueError, match="-2 to 1.*receipt"):
        build_notifier({"id": "p", "type": "pushover", "token": "t", "key": "k", "priority": priority}, {})


def test_pushover_priority_and_required_keys():
    assert _pushover_sent(_hostile_entry(), priority="-2")["priority"] == -2
    for missing in ("token", "key"):
        cfg = {"id": "p", "type": "pushover", "token": "t", "key": "k"}
        del cfg[missing]
        with pytest.raises(KeyError):
            build_notifier(cfg, {})
    with pytest.raises(KeyError):
        build_notifier({"id": "s", "type": "slack_webhook"}, {})


@pytest.mark.parametrize("url", ["http://hooks.example.com/services/secret-path", "hooks.example.com/secret-path"])
def test_slack_refuses_a_url_that_is_not_https_without_printing_it(url):
    with pytest.raises(ValueError, match="https") as caught:
        SlackWebhookNotifier("s", url)
    assert "secret-path" not in str(caught.value)


@pytest.mark.parametrize("answer", [b"", b'{"stat', b"<html>"])
def test_pushover_counts_a_200_whose_body_was_lost(answer):
    """Anything else would send an alert again that the receiver may already have."""
    assert PushoverNotifier("p", "t", "k").send(_hostile_entry(), _pushover_http([], answer=answer)) == 200


def test_a_pushover_digest_that_is_cut_says_so():
    calls = []
    entry = {"title": "digest", "body": "\n" + "- WARNING: Example advisory\n" * 60, "tag": "warning", "link": ""}
    PushoverNotifier("p", "t", "k").send(entry, _pushover_http(calls))
    message = json.loads(calls[0][3])["message"]
    assert len(message) == 1024 and message.endswith("…")


@pytest.mark.parametrize("answer", [b'{"status":0}', b"{}"])
def test_pushover_does_not_count_a_200_without_status_1(answer):
    notifier = PushoverNotifier("p", "app-token", "user-key")
    with pytest.raises(RuntimeError, match="status 1") as caught:
        notifier.send(_hostile_entry(), _pushover_http([], answer=answer))
    assert "app-token" not in str(caught.value) and "user-key" not in str(caught.value)


def test_pushover_and_slack_return_a_refusal_status():
    assert PushoverNotifier("p", "t", "k").send(_hostile_entry(), _pushover_http([], 429, b"")) == 429
    slack = SlackWebhookNotifier("s", "https://hooks.example.com/services/x")
    assert slack.send(_hostile_entry(), _pushover_http([], 404, b"no_service")) == 404


def _matrix_call(entry: dict, status: int = 200, url: str = "https://matrix.example.com/") -> tuple:
    calls: list = []
    notifier = MatrixNotifier("m", url, "access-token", "!abc:example.org")
    assert notifier.send(entry, _pushover_http(calls, status, b"")) == status
    return calls[0]


def test_matrix_sends_the_golden_plain_request_with_the_token_only_in_the_header():
    method, url, headers, body = _matrix_call({**_hostile_entry(), "queued_at": 1})
    prefix = "https://matrix.example.com/_matrix/client/v3/rooms/%21abc%3Aexample.org/send/m.room.message/"
    assert method == "PUT"
    assert url.startswith(prefix) and re.fullmatch("[0-9a-f]{64}", url.removeprefix(prefix))
    assert headers == {"Content-Type": "application/json", "Authorization": "Bearer access-token"}
    assert "access-token" not in url and b"access-token" not in body
    assert json.loads(body) == {
        "msgtype": "m.text",
        "body": f"{_PLAIN_TITLE}\n{_PLAIN_BODY.strip()}",
        "m.mentions": {},
    }


def test_matrix_keeps_the_transaction_id_over_retries_and_changes_it_for_another_message():
    entry = {**_hostile_entry(), "queued_at": 1000}
    first = _matrix_call(entry)[1]
    retried = {**entry, "attempts": 3, "first_attempt_at": 1010, "last_status": 0, "sent_to": ["other"]}
    assert _matrix_call(retried)[1] == first
    assert _matrix_call({**entry, "queued_at": 87400})[1] != first
    test = delivery_test_entry("en")
    assert _matrix_call(test)[1] != _matrix_call(test)[1]


def test_matrix_keeps_a_digest_transaction_id_until_its_advisories_change():
    entry = {**_hostile_entry(), "queued_at": 1000}
    first = _matrix_call(delivery.digest_message([entry]))[1]
    assert _matrix_call(delivery.digest_message([{**entry, "attempts": 1}]))[1] == first
    assert _matrix_call(delivery.digest_message([{**entry, "queued_at": 87400}]))[1] != first
    assert _matrix_call(delivery.digest_message([entry, entry]))[1] != first
    # A queue entry of an old release has only the time of its first attempt.
    old = {**_hostile_entry(), "first_attempt_at": 1000}
    assert _matrix_call(delivery.digest_message([old]))[1] == _matrix_call(delivery.digest_message([old]))[1]


def test_matrix_cuts_by_utf8_bytes_and_keeps_the_advisory_link():
    entry = {"title": "T", "body": f"\n{'漏' * 30000}\n- <{_ADVISORY}>", "tag": "warning", "link": _ADVISORY}
    body = _matrix_call(entry)[3]
    message = json.loads(body)["body"]
    assert len(message.encode()) <= 4096 and len(body) < 65536
    assert message.startswith("T\n漏漏") and message.endswith(f"…\n{_ADVISORY}")


@pytest.mark.parametrize("status", [401, 403, 429])
def test_matrix_returns_a_refusal_status(status):
    assert _matrix_call(_hostile_entry(), status)[0] == "PUT"


@pytest.mark.parametrize(("room", "reason"), [("#ops:example.org", "alias"), ("ops:example.org", "room id")])
def test_matrix_refuses_a_room_that_is_not_a_room_id_without_printing_it(room, reason):
    with pytest.raises(ValueError, match=reason) as caught:
        build_notifier({"id": "m", "type": "matrix", "url": "https://x.example.com", "token": "t", "room": room}, {})
    assert room not in str(caught.value)
