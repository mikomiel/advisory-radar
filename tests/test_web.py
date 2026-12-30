"""Web UI tests: health/metrics are open, pages need the auth cookie."""

from __future__ import annotations

import gc
import json
import logging
import re
import sys
import time
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from advisory_radar import core, pipeline
from advisory_radar.config import ConfigError, load_config
from advisory_radar.http import RedactFilter
from advisory_radar.runtime import Runtime
from advisory_radar.settings import load_settings, load_settings_document, save_settings, settings_path
from advisory_radar.sources import (
    WebhookIdsUnsupported,
    WebhookSource,
    WebhookTextNotEncodable,
    webhook_item_from_payload,
)
from advisory_radar.state import SourceError, load_state_document, save_state, state_lock
from advisory_radar.web import LoginThrottle, _epoch, _parked_digest, _when, create_app, readiness

LOG = logging.getLogger("advisory_radar")
#: A web auth token, a second one and a webhook secret of the length a start accepts (at least 24).
TOKEN = "secret-token-0123456789abcdef"
OTHER_TOKEN = "other-token-0123456789abcdef"
WEBHOOK_SECRET = "webhook-secret-0123456789abcdef"
#: Deeper than both the intake's 100-level limit and, on 3.13, the decoder's own limit.
DEEP_PAYLOAD = b"[" * 10_000 + b"]" * 10_000


@pytest.fixture(autouse=True)
def _detach_log_redaction():
    """A runtime installs a log filter; one test's secrets must not redact the next test's output."""
    yield
    for installed in list(LOG.filters):
        if isinstance(installed, RedactFilter):
            LOG.removeFilter(installed)


def make_app_client(
    tmp_path: Path,
    token: str = TOKEN,
    clock: float | None = None,
    environment: dict[str, str] | None = None,
    run_pass=None,
    references: tuple[str, ...] = (),
    monotonic=time.monotonic,
):
    """A signed-out client, its token and the runtime the app serves.

    ``references`` is the YAML's ``overlay_references``: the variables a settings form may name. It is empty by
    default, which is what an installation that never wrote the key has. ``monotonic`` is the clock the
    unauthenticated probes age their cached read of the state by.
    """
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        f"sources: []\nnotifiers: []\nstate_path: {tmp_path}/state.json\nweb:\n  port: 8080\n"
        f"overlay_references: {json.dumps(list(references))}\n"
    )
    env = {"ADVISORY_RADAR_AUTH_TOKEN": token, **(environment or {})}
    runtime = Runtime.build(cfg_path, env, clock=(lambda: clock) if clock else time.time)
    state = core.new_state()
    state["seen"]["CVE-2026-1"] = {"at": 1792600000, "outcome": "delivered"}
    state["pending"].append(
        {
            "kind": "new",
            "tag": "warning",
            "title": "T",
            "body": "b",
            "ids": ["CVE-2026-2"],
            "cves": [],
            "levels": {},
            "source": "s",
            "link": "",
        }
    )
    state.setdefault("runs", []).append({"at": 1792600000, "sent": 1, "parked": 0, "pending": 1, "code": 0})
    save_state(runtime.cfg.state_path, state)
    app = create_app(
        runtime, env, clock=(lambda: clock) if clock else time.time, run_pass=run_pass, monotonic=monotonic
    )
    return TestClient(app), token, runtime


def make_client(tmp_path: Path, token: str = TOKEN, clock: float | None = None):
    client, token, _ = make_app_client(tmp_path, token, clock)
    return client, token


def test_healthz_and_metrics_open(tmp_path):
    client, _ = make_client(tmp_path)
    assert client.get("/healthz").text == "ok"
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "advisory_radar_pending 1" in metrics.text
    assert "advisory_radar_seen_total 1" in metrics.text


def test_pages_require_auth(tmp_path):
    client, _ = make_client(tmp_path)
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303 and "/login" in response.headers["location"]
    assert client.get("/api/state").status_code == 401


def test_login_and_dashboard(tmp_path):
    client, token = make_client(tmp_path)
    response = client.post("/login", data={"token": token}, follow_redirects=False)
    assert response.status_code == 303
    cookie = response.cookies.get("advisory_radar_session")
    assert cookie
    client.cookies.set("advisory_radar_session", cookie)
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    # The queue is still the headline number, now as a fact beside the linked attention tiles.
    assert "1 <a class='small' href='/inbox?state=pending'>open the queue</a>" in dashboard.text
    assert "<span class='stat-label'>Undelivered criticals</span><span class='stat-value'>0</span>" in dashboard.text
    assert "1 item(s) still owed" in dashboard.text
    assert client.get("/alerts").status_code == 200
    assert "CVE-2026-1" in client.get("/alerts").text
    assert client.get("/runs").status_code == 200
    assert client.get("/config").status_code == 200
    assert client.get("/api/state").status_code == 200
    # wrong token stays on the login page
    other, _ = make_client(tmp_path, token=OTHER_TOKEN)
    bad = other.post("/login", data={"token": "nope"})
    assert "Wrong token" in bad.text


def test_pages_render_timestamps_as_utc_dates(tmp_path):
    client, token = make_client(tmp_path)
    signed_in(client, token)
    for path in ("/", "/alerts", "/runs"):
        page = client.get(path).text
        assert "2026-10-21 16:26" in page, path
        assert "1792600000" not in page, f"{path} still prints the raw epoch"
    assert "First seen (UTC)" in client.get("/alerts").text
    assert "At (UTC)" in client.get("/runs").text


def test_the_time_helper_survives_a_value_it_cannot_render():
    assert _when(1792600000) == "2026-10-21 16:26"
    assert _epoch(1792600000) == 1792600000
    # A hand-edited or older state can hold any of these; a page must render rather than take the UI down.
    for unusable in (None, "never", "", float("nan"), float("inf"), 10**20, -1, True):
        assert _when(unusable) == "", repr(unusable)
        assert _epoch(unusable) is None, repr(unusable)


def test_pages_tolerate_records_that_are_not_objects_or_not_times(tmp_path):
    client, token = make_client(tmp_path)
    state = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert state is not None
    valid_run = {"at": 1792600000, "sent": 1, "parked": 0, "pending": 0, "code": 0}
    # A malformed entry before a valid latest one must not hide the valid one, and the record that is not an
    # object must be skipped by the alerts sort rather than raising from the comparison.
    state["runs"] = [None, "nope", valid_run]
    # Replace the fixture's seen map rather than adding to it: the expected count must not depend on when the
    # suite happens to run, and the fixture's 2026-10-21 timestamp is inside 24h on an earlier wall clock.
    state["seen"] = {
        "CVE-2026-3": "not-an-object",
        # A timestamp outside the representable range is blank on the page, so it must not be counted as recent.
        "CVE-2026-4": {"at": 10**20, "outcome": "delivered"},
        # A string timestamp inside an object reaches the same sort key as the integers: mixed types must not raise.
        "CVE-2026-6": {"at": "yesterday", "outcome": "delivered"},
        "CVE-2026-5": {"at": int(time.time()), "outcome": "delivered"},
    }
    save_state(tmp_path / "state.json", state)
    signed_in(client, token)

    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert "2026-10-21 16:26" in dashboard.text
    # The page must render the valid latest pass whatever came before it, in one of the two pass phrasings.
    assert "Last pass" in dashboard.text
    assert re.search(r"Delivered today \(UTC\)</dt><dd>1 ", dashboard.text)

    alerts = client.get("/alerts")
    assert alerts.status_code == 200
    assert "not-an-object" not in alerts.text
    assert "yesterday" not in alerts.text  # unreadable time renders blank, it is not copied into the table
    assert "CVE-2026-5" in alerts.text and "CVE-2026-6" in alerts.text

    runs = client.get("/runs")
    assert runs.status_code == 200 and "At (UTC)" in runs.text
    assert "2026-10-21 16:26" in runs.text
    assert "None" not in runs.text and "nope" not in runs.text


def test_a_last_run_that_is_not_an_object_renders_as_never(tmp_path):
    client, token = make_client(tmp_path)
    state = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert state is not None
    state["runs"] = [None, "nope"]
    save_state(tmp_path / "state.json", state)
    signed_in(client, token)
    page = client.get("/").text
    assert "No pass has completed yet." in page
    assert "attempted <span class='muted'>never</span>" in page
    assert client.get("/runs").status_code == 200


CSRF_RE = re.compile(r'name="csrf" value="([0-9a-f]{64})"')


FINGERPRINT_RE = re.compile(r"name='fingerprint' value='([0-9a-f]{64})'")
NOW = 1792600000
PREDICATE_CONFIG = """\
sources:
  - id: nodejs
    type: rss
    url: https://feeds.example.net/nodejs.xml
    thresholds: {critical_cvss: 7.0}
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
  - match: {min_cvss: 9.5, epss_gte: 0.3, kev: true}
    notifiers: [phone]
default: [ops]
"""
PREDICATE_ENV = {"OPS_HOOK": "https://ntfy.example.net/OPS", "PHONE_HOOK": "https://ntfy.example.net/PHONE"}


def predicate_client(tmp_path: Path, token: str = TOKEN):
    """A signed-out client over a configuration with a source block and a predicate route."""
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(f"{PREDICATE_CONFIG}state_path: {tmp_path}/state.json\n")
    env = {"ADVISORY_RADAR_AUTH_TOKEN": token, **PREDICATE_ENV}
    runtime = Runtime.build(cfg_path, env, clock=lambda: float(NOW))
    save_state(runtime.cfg.state_path, core.new_state())
    app = create_app(runtime, env, clock=lambda: float(NOW))
    return TestClient(app), token, runtime


def config_form(client, token: str) -> tuple[str, str]:
    """Log in, load /config and return its form token and the fingerprint of the configuration it renders."""
    csrf = signed_in(client, token)
    page = client.get("/config").text
    match = FINGERPRINT_RE.search(page)
    assert match, "every settings form must carry the configuration fingerprint"
    return csrf, match.group(1)


def signed_in(client, token: str) -> str:
    """Log in and return the CSRF token the dashboard rendered."""
    response = client.post("/login", data={"token": token}, follow_redirects=False)
    assert response.status_code == 303
    client.cookies.set("advisory_radar_session", response.cookies.get("advisory_radar_session"))
    dashboard = client.get("/")
    match = CSRF_RE.search(dashboard.text)
    assert match, "an authenticated page must carry a form token"
    return match.group(1)


def test_security_headers_are_sent_with_every_response(tmp_path):
    client, _ = make_client(tmp_path)
    health = client.get("/healthz")
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in health.headers["content-security-policy"]
    assert "default-src 'none'" in health.headers["content-security-policy"]
    # an authenticated page holds advisories: a shared proxy must not keep it
    login = client.get("/login")
    assert login.headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in health.headers  # opt-in only


def test_every_response_is_no_store_and_that_includes_authenticated_json(tmp_path):
    """The header was set for HTML only, so ``/api/state`` (the whole state document) could be cached (W11)."""
    client, token = make_client(tmp_path)
    assert client.get("/api/state").headers["cache-control"] == "no-store", "the refusal is no-store too"
    signed_in(client, token)
    state = client.get("/api/state")
    assert state.status_code == 200 and state.headers["content-type"] == "application/json"
    assert state.headers["cache-control"] == "no-store"
    for path in ("/healthz", "/readyz", "/metrics"):
        assert client.get(path).headers["cache-control"] == "no-store", path


def test_the_session_cookie_secure_flag_comes_from_the_injected_environment(tmp_path, monkeypatch):
    """``create_app`` is given its environment, and the cookie flag read the process one instead (W12).

    The suite opts out of Secure cookies through the process environment (conftest). An app whose own
    environment does not opt out must still set a Secure cookie, and one whose environment does opt out must
    not, whichever way the process is set. Sign-in sets the cookie and sign-out clears it, so both are read.
    """
    cases = (({}, True), ({"ADVISORY_RADAR_INSECURE_COOKIES": "1"}, False))
    for index, (process, injected) in enumerate((value, case) for value in ("1", "") for case in cases):
        monkeypatch.setenv("ADVISORY_RADAR_INSECURE_COOKIES", process)
        environment, secure = injected
        folder = tmp_path / f"case{index}"
        folder.mkdir()
        client, token, _ = make_app_client(folder, environment=environment)
        login = client.post("/login", data={"token": token}, follow_redirects=False)
        csrf = signed_in(client, token)
        logout = client.post("/logout", data={"csrf": csrf}, follow_redirects=False)
        for response in (login, logout):
            flags = [part.strip().lower() for part in response.headers["set-cookie"].split(";")]
            assert ("secure" in flags) is secure, (process, environment, response.headers["set-cookie"])


def test_hsts_is_opt_in(tmp_path):
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(f"sources: []\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "ADVISORY_RADAR_PUBLIC_HTTPS": "1"}
    app = create_app(Runtime.build(cfg_path, environment), environment)
    response = TestClient(app).get("/healthz")
    assert response.headers["strict-transport-security"] == "max-age=31536000"


def test_a_state_changing_post_needs_the_form_token(tmp_path):
    client, token = make_client(tmp_path)
    csrf = signed_in(client, token)
    refused = client.post("/run", follow_redirects=False)
    assert refused.status_code == 403
    wrong = client.post("/run", data={"csrf": "0" * 64}, follow_redirects=False)
    assert wrong.status_code == 403
    accepted = client.post("/run", data={"csrf": csrf}, follow_redirects=False)
    assert accepted.status_code == 303
    # a non-browser caller may carry the token in a header instead
    empty_queue = _parked_digest([])
    header = client.post(
        "/parked/release", headers={"x-csrf-token": csrf}, data={"digest": empty_queue}, follow_redirects=False
    )
    assert header.status_code == 303


def submit_run(tmp_path: Path, code: int):
    """Sign in, submit the real Run a pass now form for an injected result, and return client, redirect, runtime."""
    client, token, runtime = make_app_client(tmp_path, run_pass=lambda **_: code)
    csrf = signed_in(client, token)
    response = client.post("/run", data={"csrf": csrf}, follow_redirects=False)
    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith("/?result="), location
    return client, location, runtime


def run_result_page(tmp_path: Path, code: int) -> str:
    """The page the Run a pass now redirect lands on for an injected result."""
    client, location, _ = submit_run(tmp_path, code)
    return client.get(location).text


@pytest.mark.parametrize(
    ("code", "text", "tone"),
    [
        (0, "Pass finished.", "notice-ok"),
        (1, "The pass failed.", "notice-critical"),
        (2, "A pass is already running. Nothing was sent and nothing was changed.", "notice-warning"),
        (-1, "Running a pass is not available in this process.", "notice-warning"),
    ],
)
def test_run_now_reports_what_this_request_did(tmp_path, code, text, tone):
    page = run_result_page(tmp_path, code)
    assert text in page
    assert tone in page
    # The notice names this request and sits above the stored last pass, which is a different fact.
    assert "This request:" in page
    assert page.index("This request:") < page.index("<div class='pass'>")
    assert ("Open Run history" in page) == (code in (0, 1))


def test_a_busy_run_is_not_a_failed_run(tmp_path):
    busy = run_result_page(tmp_path, 2)
    failed = run_result_page(tmp_path, 1)
    assert "A pass is already running" in busy and "The pass failed" not in busy
    assert "The pass failed" in failed and "A pass is already running" not in failed


def test_an_unsigned_run_result_url_renders_no_notice_and_is_not_echoed(tmp_path):
    client, token, _ = make_app_client(tmp_path)
    signed_in(client, token)
    for path in ("/?ran=0", "/?result=not-a-token"):
        page = client.get(path).text
        assert "This request:" not in page, path
    assert "not-a-token" not in client.get("/?result=not-a-token").text


def test_a_run_result_token_is_bound_to_the_session_that_submitted_the_form(tmp_path):
    client, location, _ = submit_run(tmp_path, 0)
    assert "This request:" in client.get(location).text
    other, other_token, _ = make_app_client(tmp_path)
    signed_in(other, other_token)
    assert "This request:" not in other.get(location).text, "another session's token must render nothing"


def test_an_expired_run_result_token_renders_no_notice(tmp_path, monkeypatch):
    client, location, _ = submit_run(tmp_path, 0)
    real_time = time.time
    monkeypatch.setattr("advisory_radar.web.time.time", lambda: real_time() + 121)
    assert "This request:" not in client.get(location).text


def test_a_failed_run_reports_its_result_when_the_state_cannot_be_read(tmp_path):
    client, token, runtime = make_app_client(tmp_path, run_pass=lambda **_: 1)
    csrf = signed_in(client, token)
    corrupt = b"{not json"
    runtime.cfg.state_path.write_bytes(corrupt)
    response = client.post("/run", data={"csrf": csrf}, follow_redirects=False)
    assert response.status_code == 303
    page = client.get(response.headers["location"])
    assert page.status_code == 200
    assert "The pass failed" in page.text
    assert "The state document cannot be read" in page.text
    # No numbers, no stale last pass and no form: none of them are known while the state is unreadable.
    assert "Last pass" not in page.text
    assert "<span class='stat-label'>" not in page.text
    assert 'action="/run"' not in page.text
    assert runtime.cfg.state_path.read_bytes() == corrupt, "reading the dashboard must not rewrite the state"


def test_a_form_token_from_another_session_is_refused(tmp_path):
    client, token = make_client(tmp_path)
    csrf = signed_in(client, token)
    other, other_token = make_client(tmp_path, token=OTHER_TOKEN)
    signed_in(other, other_token)
    # the token is bound to the session cookie, not merely to the auth token
    assert client.post("/run", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    stolen = other.post("/run", data={"csrf": csrf}, follow_redirects=False)
    assert stolen.status_code == 403


def test_login_is_throttled_after_repeated_failures(tmp_path):
    client, token = make_client(tmp_path)
    for _ in range(5):
        response = client.post("/login", data={"token": "wrong"}, follow_redirects=False)
        assert response.status_code == 200
        assert "Wrong token" in response.text
    blocked = client.post("/login", data={"token": token}, follow_redirects=False)
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) > 0
    assert "advisory_radar_session" not in blocked.cookies


def test_the_login_throttle_keys_on_the_client_behind_a_trusted_proxy(tmp_path):
    """With the proxy trusted, ``X-Forwarded-For`` names the client, so one client's failures lock out no other (W2)."""
    from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

    from advisory_radar.config import forwarded_allow_ips

    client, token = make_client(tmp_path)
    trusted = forwarded_allow_ips({"ADVISORY_RADAR_FORWARDED_ALLOW_IPS": "192.0.2.10"})
    behind_proxy = TestClient(ProxyHeadersMiddleware(client.app, trusted_hosts=trusted), client=("192.0.2.10", 50000))

    def attempt(forwarded_for: str, supplied: str):
        return behind_proxy.post(
            "/login", data={"token": supplied}, headers={"X-Forwarded-For": forwarded_for}, follow_redirects=False
        )

    for _ in range(5):
        assert attempt("203.0.113.5", "wrong").status_code == 200
    assert attempt("203.0.113.5", token).status_code == 429, "the guessing client is throttled"
    assert attempt("203.0.113.6", token).status_code == 303, "another client behind the same proxy is not"


def test_a_peer_outside_the_trusted_list_cannot_choose_its_own_throttle_key(tmp_path):
    """``X-Forwarded-For`` from an untrusted peer is ignored, so rotating it does not reset the throttle (W2)."""
    from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

    from advisory_radar.config import forwarded_allow_ips

    client, token = make_client(tmp_path)
    trusted = forwarded_allow_ips({"ADVISORY_RADAR_FORWARDED_ALLOW_IPS": "192.0.2.10"})
    direct = TestClient(ProxyHeadersMiddleware(client.app, trusted_hosts=trusted), client=("198.51.100.77", 50000))
    for index in range(5):
        response = direct.post(
            "/login",
            data={"token": "wrong"},
            headers={"X-Forwarded-For": f"203.0.113.{index + 10}"},
            follow_redirects=False,
        )
        assert response.status_code == 200
    blocked = direct.post("/login", data={"token": token}, headers={"X-Forwarded-For": "203.0.113.99"})
    assert blocked.status_code == 429


def test_sign_out_clears_the_session(tmp_path):
    client, token = make_client(tmp_path)
    csrf = signed_in(client, token)
    out = client.post("/logout", data={"csrf": csrf}, follow_redirects=False)
    assert out.status_code == 303 and out.headers["location"] == "/login"
    # the instruction the browser acts on; the test client's own jar keeps a hand-set cookie, so assert the header
    cleared = out.headers["set-cookie"]
    assert "advisory_radar_session=" in cleared
    assert "Max-Age=0" in cleared
    assert "HttpOnly" in cleared


# --- the login throttle's contract (the merge review found the first version bypassable) -------------


def test_the_throttle_reflects_failures_recorded_after_an_earlier_check():
    """The endpoint checks before and after reading the body; the second check must see the first's outcome."""
    now = [1000.0]
    throttle = LoginThrottle(window=60, attempts=2, clock=lambda: now[0])
    assert throttle.refusal("peer") is None
    throttle.failed("peer")
    assert throttle.refusal("peer") is None  # one failure: still allowed
    throttle.failed("peer")
    assert throttle.refusal("peer") is not None  # the re-check refuses without waiting for the window


def test_the_throttle_forgets_every_expired_peer_not_just_the_caller():
    now = [1000.0]
    throttle = LoginThrottle(window=60, attempts=1, clock=lambda: now[0])
    throttle.failed("peer")
    assert throttle.refusal("peer") is not None
    now[0] += 61
    assert throttle.refusal("peer") is None
    assert throttle.tracked == 0  # a peer that never returns must not be remembered forever


def test_the_throttle_is_bounded_and_evicts_the_least_recent_peer():
    now = [1000.0]
    throttle = LoginThrottle(window=60, attempts=5, peers=2, clock=lambda: now[0])
    throttle.failed("a")
    throttle.failed("b")
    assert throttle.tracked == 2
    now[0] += 1
    throttle.failed("c")
    assert throttle.tracked == 2  # bounded: a rotating-address attacker cannot grow it
    assert throttle.refusal("a") is None  # the least recently failing peer is evicted, a new one is not refused


def test_a_success_clears_the_peer():
    now = [1000.0]
    throttle = LoginThrottle(window=60, attempts=2, clock=lambda: now[0])
    throttle.failed("peer")
    throttle.succeeded("peer")
    assert throttle.refusal("peer") is None
    assert throttle.tracked == 0


def test_a_non_ascii_form_token_is_refused_not_a_server_error(tmp_path):
    client, token = make_client(tmp_path)
    csrf = signed_in(client, token)
    # "%C3%A9" reached hmac.compare_digest as a str and raised TypeError before this was fixed
    assert client.post("/run", data={"csrf": "é"}, follow_redirects=False).status_code == 403
    assert client.post("/run", data={"csrf": csrf}, follow_redirects=False).status_code == 303


def test_a_refused_post_leaves_the_queue_untouched(tmp_path):
    """A rejected token must be a rejected action, not a rejected-but-executed one."""
    client, token = make_client(tmp_path)
    state = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    state["parked"] = [
        {
            "kind": "new",
            "tag": "warning",
            "title": "P",
            "body": "b",
            "ids": ["CVE-2026-3"],
            "cves": [],
            "levels": {},
            "source": "s",
            "link": "",
            "attempts": 3,
            "first_attempt_at": 1792600000,
            "parked_at": 1792600000,
        }
    ]
    save_state(tmp_path / "state.json", state)
    csrf = signed_in(client, token)
    assert client.post("/parked/release", follow_redirects=False).status_code == 403
    assert len(load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")["parked"]) == 1
    # The form the page renders names the queue it showed; that is what the action is allowed to act on.
    digest = re.search(r"name=['\"]digest['\"] value=['\"]([0-9a-f]{16})['\"]", client.get("/parked").text)
    assert digest, "the bulk form must carry the digest of the queue it lists"
    released = client.post("/parked/release", data={"csrf": csrf, "digest": digest.group(1)}, follow_redirects=False)
    assert released.status_code == 303
    assert load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")["parked"] == []


def test_readyz_is_ready_just_after_a_pass(tmp_path):
    client, _ = make_client(tmp_path, clock=1792600060)  # one minute after the recorded pass
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.text == "ready"
    assert "advisory_radar_ready 1" in client.get("/metrics").text


def test_readyz_reports_a_stale_pass(tmp_path):
    # The fixture's pass is at 1792600000; inject a clock past the limit (3 x 900 s) instead of relying on the
    # wall clock being later than a fixed timestamp, which would make this test time-travel-dependent.
    client, _ = make_client(tmp_path, clock=1792600000 + 3000)
    response = client.get("/readyz")
    assert response.status_code == 503
    assert "the last pass finished" in response.text
    metrics = client.get("/metrics").text
    assert "advisory_radar_ready 0" in metrics
    assert "advisory_radar_last_pass_timestamp_seconds 1792600000" in metrics


def test_readyz_without_a_recorded_pass(tmp_path):
    client, _ = make_client(tmp_path)
    state = core.new_state()  # a fresh instance: nothing has run yet
    save_state(tmp_path / "state.json", state)
    response = client.get("/readyz")
    assert response.status_code == 503
    assert "no pass has completed yet" in response.text


def test_readyz_reports_an_unreadable_state(tmp_path):
    client, _ = make_client(tmp_path)
    (tmp_path / "state.json").write_text("{not json")
    response = client.get("/readyz")
    assert response.status_code == 503
    assert response.text.startswith("not ready:")


def test_readyz_reports_a_state_path_that_is_a_directory(tmp_path):
    """A state path that cannot be read is unreadable, not absent: the probe must still answer."""
    client, _ = make_client(tmp_path)
    (tmp_path / "state.json").unlink()
    (tmp_path / "state.json").mkdir()
    response = client.get("/readyz")
    assert response.status_code == 503
    assert response.text.startswith("not ready:")
    assert str(tmp_path) not in response.text, "the unauthenticated probe never echoes the state path"
    assert "advisory_radar_ready 0" in client.get("/metrics").text


def test_readyz_reports_invalid_utf8(tmp_path):
    client, _ = make_client(tmp_path)
    (tmp_path / "state.json").write_bytes(b"\xff\xfe\x00")
    assert client.get("/readyz").status_code == 503
    assert "advisory_radar_state_readable 0" in client.get("/metrics").text


def test_readyz_reports_a_deeply_nested_state_without_reseeding(tmp_path):
    """#81: a hand edit can nest past the decoder's limit; that is an unreadable state, not a crash or an empty one."""
    client, _ = make_client(tmp_path)
    deep = b"[" * 10_000 + b"]" * 10_000
    (tmp_path / "state.json").write_bytes(deep)
    with pytest.raises(SourceError):
        load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert (tmp_path / "state.json").read_bytes() == deep, "a failed read never reseeds or rewrites the document"
    response = client.get("/readyz")
    assert response.status_code == 503
    assert response.text.startswith("not ready:")


def test_a_deeply_nested_state_does_not_break_the_configuration_page(tmp_path):
    """The overlay page reads the applied state marker; a decoder refusal there must not become a 500."""
    client, token = make_client(tmp_path)
    signed_in(client, token)
    deep = b"[" * 10_000 + b"]" * 10_000
    (tmp_path / "state.json").write_bytes(deep)
    response = client.get("/config")
    assert response.status_code == 200
    assert (tmp_path / "state.json").read_bytes() == deep


def test_readyz_reports_a_deeply_nested_schema_value_without_reseeding(tmp_path):
    """#81 review: the schema value itself can nest; the refusal must not represent it either."""
    client, _ = make_client(tmp_path)
    body = b'{"schema": ' + DEEP_PAYLOAD + b"}"
    (tmp_path / "state.json").write_bytes(body)
    with pytest.raises(SourceError):
        load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    assert (tmp_path / "state.json").read_bytes() == body, "a failed read never reseeds or rewrites the document"
    assert client.get("/readyz").status_code == 503


def test_readiness_uses_the_completion_time_not_the_start(tmp_path):
    """A pass slower than the limit must not be stale the moment it completes."""
    client, _ = make_client(tmp_path, clock=1792600000 + 400)
    state = json.loads((tmp_path / "state.json").read_text())
    state["runs"][-1]["at"] = 1792600000 - 600  # started ten minutes ago
    state["runs"][-1]["finished_at"] = 1792600000 + 390  # finished ten seconds before the clock
    (tmp_path / "state.json").write_text(json.dumps(state))
    response = client.get("/readyz")
    assert response.status_code == 200
    assert "advisory_radar_last_pass_timestamp_seconds 1792600390" in client.get("/metrics").text


def test_metrics_carry_the_watch_and_run_counts(tmp_path):
    client, _ = make_client(tmp_path, clock=1792600060)
    metrics = client.get("/metrics").text
    assert "advisory_radar_runs_retained 1" in metrics
    assert "advisory_radar_watch_total 0" in metrics
    assert "advisory_radar_last_pass_sent 1" in metrics
    assert "advisory_radar_last_pass_exit 0" in metrics


def test_readyz_treats_a_future_run_as_unready(tmp_path):
    """A replaced state file or a clock jump must not hide a stopped scheduler."""
    client, _ = make_client(tmp_path, clock=1792600000 - 600)
    response = client.get("/readyz")
    assert response.status_code == 503
    assert "in the future" in response.text


def cfg_with_interval(tmp_path: Path, interval: str):
    path = tmp_path / f"c-{interval}.yml"
    path.write_text(f"sources: []\nnotifiers: []\npoll_interval: {interval}\nstate_path: {tmp_path}/s.json\n")
    return load_config(path, {})


def test_readiness_uses_three_intervals_with_a_five_minute_floor(tmp_path):
    now = 1792600000
    state = {"runs": [{"at": now - 299, "code": 0}]}
    # a 30 s interval: 3 x 30 s would be 90 s, and the 300 s floor keeps a fast poll from flapping
    assert readiness(cfg_with_interval(tmp_path, "30s"), state, now)[0] is True
    assert readiness(cfg_with_interval(tmp_path, "30s"), {"runs": [{"at": now - 301, "code": 0}]}, now)[0] is False
    # a 15 m interval: 3 x 900 s = 2700 s, and both sides of that boundary are exact
    fifteen = cfg_with_interval(tmp_path, "15m")
    assert readiness(fifteen, {"runs": [{"at": now - 2700, "code": 0}]}, now)[0] is True
    assert readiness(fifteen, {"runs": [{"at": now - 2701, "code": 0}]}, now)[0] is False


def test_a_nan_timestamp_does_not_break_the_probe_or_the_scrape(tmp_path):
    """Python's JSON reader accepts NaN; int(nan) raises, which would turn a scrape into a 500."""
    client, _ = make_client(tmp_path)
    state = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    state["runs"] = [{"at": float("nan"), "code": 0}]
    save_state(tmp_path / "state.json", state)
    assert client.get("/readyz").status_code == 503  # no usable timestamp is not readiness
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "advisory_radar_last_pass_timestamp_seconds 0" in metrics.text


def test_metrics_still_answer_when_the_state_is_unreadable(tmp_path):
    """The documented alert is `advisory_radar_ready == 0`; a failed scrape would produce no sample at all."""
    client, _ = make_client(tmp_path)
    (tmp_path / "state.json").write_text("{not json")
    assert client.get("/healthz").status_code == 200  # liveness stays independent of the state
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "advisory_radar_ready 0" in response.text
    assert "advisory_radar_state_readable 0" in response.text
    assert "advisory_radar_pending" not in response.text  # unknown, not zero


def test_metrics_report_a_readable_state(tmp_path):
    client, _ = make_client(tmp_path)
    assert "advisory_radar_state_readable 1" in client.get("/metrics").text


def test_a_malformed_runs_value_does_not_break_the_probe_or_the_scrape(tmp_path):
    """A hand-edited document can put anything under `runs`; both endpoints must still answer."""
    client, _ = make_client(tmp_path)
    state = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    state["runs"] = {"at": 1, "code": 0}  # a mapping, not a list
    save_state(tmp_path / "state.json", state)
    assert client.get("/readyz").status_code == 503
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "advisory_radar_last_pass_exit -1" in metrics.text


def test_a_malformed_collection_does_not_break_the_scrape(tmp_path):
    client, _ = make_client(tmp_path)
    state = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    state["watch"] = None
    state["seen"] = None
    state["pending"] = None
    save_state(tmp_path / "state.json", state)
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "advisory_radar_watch_total 0" in metrics.text
    assert "advisory_radar_pending 0" in metrics.text


# --- the unauthenticated probes read the state once per window (W6) ------------------------------


class Ticker:
    """A monotonic clock a test moves by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def count_state_reads(monkeypatch) -> list[int]:
    """Count every ``JsonStore.load``, whoever asks."""
    from advisory_radar.storage import JsonStore

    reads: list[int] = []
    real = JsonStore.load

    def counting(self):
        reads.append(1)
        return real(self)

    monkeypatch.setattr(JsonStore, "load", counting)
    return reads


def test_the_probes_share_one_read_of_the_state_inside_the_window(tmp_path, monkeypatch):
    """Both are unauthenticated and each request used to read and parse the whole state document (W6)."""
    from advisory_radar.web import PROBE_CACHE_SECONDS

    ticker = Ticker()
    client, _, _ = make_app_client(tmp_path, clock=1792600060, monotonic=ticker)
    reads = count_state_reads(monkeypatch)
    for _ in range(3):
        assert client.get("/readyz").status_code == 200
        assert "advisory_radar_ready 1" in client.get("/metrics").text
    assert len(reads) == 1, "six probes inside one window read the document once"
    ticker.now += PROBE_CACHE_SECONDS - 0.5
    client.get("/readyz")
    assert len(reads) == 1
    ticker.now += 0.5
    client.get("/readyz")
    assert len(reads) == 2, "the window is over, so the next probe reads again"


def test_a_probe_sees_a_changed_state_after_the_window_and_not_before(tmp_path):
    from advisory_radar.web import PROBE_CACHE_SECONDS

    ticker = Ticker()
    client, _, _ = make_app_client(tmp_path, clock=1792600060, monotonic=ticker)
    assert client.get("/readyz").status_code == 200
    (tmp_path / "state.json").write_text("{not json")
    assert client.get("/readyz").status_code == 200, "the probe may be a few seconds behind"
    ticker.now += PROBE_CACHE_SECONDS
    assert client.get("/readyz").status_code == 503
    assert "advisory_radar_state_readable 0" in client.get("/metrics").text


def test_an_unreadable_state_is_not_read_again_for_every_probe(tmp_path, monkeypatch):
    """A failed read is cached too: a broken store must not be hammered by the probes that report it (W6)."""
    from advisory_radar.web import PROBE_CACHE_SECONDS

    ticker = Ticker()
    client, _, _ = make_app_client(tmp_path, monotonic=ticker)
    (tmp_path / "state.json").write_text("{not json")
    reads = count_state_reads(monkeypatch)
    for _ in range(4):
        assert client.get("/readyz").status_code == 503
        assert "advisory_radar_state_readable 0" in client.get("/metrics").text
    assert len(reads) == 1
    save_state(tmp_path / "state.json", core.new_state())
    ticker.now += PROBE_CACHE_SECONDS
    assert client.get("/readyz").text.startswith("not ready: no pass"), "the next window sees the repaired state"
    assert len(reads) == 2


def test_the_authenticated_pages_still_read_the_state_live(tmp_path, monkeypatch):
    client, token, _ = make_app_client(tmp_path, monotonic=Ticker())
    signed_in(client, token)
    client.get("/readyz")  # fills the probe cache
    reads = count_state_reads(monkeypatch)
    first = client.get("/api/state").json()
    state = load_state_document(tmp_path / "state.json", core.STATE_SCHEMA, "state")
    state["seen"]["CVE-2026-9"] = {"at": 1792600000, "outcome": "delivered"}
    save_state(tmp_path / "state.json", state)
    second = client.get("/api/state").json()
    assert "CVE-2026-9" not in first["seen"] and "CVE-2026-9" in second["seen"]
    assert len(reads) == 1, "first reuses the unchanged cache from sign-in; save invalidates immediately"


def test_concurrent_probes_wait_for_the_read_in_progress(tmp_path, monkeypatch):
    """One lock covers the refresh: eight probes arriving together start one read, not eight (W6)."""
    import threading

    from advisory_radar.storage import JsonStore

    client, _, _ = make_app_client(tmp_path, clock=1792600060, monotonic=Ticker())
    reads: list[int] = []
    real = JsonStore.load

    def slow(self):
        reads.append(1)
        time.sleep(0.3)  # long enough for every other thread to arrive while this read is running
        return real(self)

    monkeypatch.setattr(JsonStore, "load", slow)
    start = threading.Barrier(8)
    codes: list[int] = []

    def probe():
        own = TestClient(client.app)
        start.wait()
        codes.append(own.get("/readyz").status_code)

    threads = [threading.Thread(target=probe) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert codes == [200] * 8
    assert len(reads) == 1


# --- the settings overlay: /config, its POSTs and /reload -------------------------------------


def test_a_deeply_nested_overlay_is_reported_on_the_configuration_page(tmp_path):
    """#81: an unreadable overlay is the page's own error banner, not a 500 traceback out of the handler."""
    client, token, runtime = make_app_client(tmp_path)
    overlay = settings_path(runtime.cfg.state_path)
    deep = b"[" * 10_000 + b"]" * 10_000
    overlay.write_bytes(deep)
    signed_in(client, token)
    page = client.get("/config")
    assert page.status_code == 200
    assert "The overlay cannot be read" in page.text
    assert overlay.read_bytes() == deep, "rendering the error never rewrites the damaged overlay"


def test_a_deeply_nested_schema_value_is_reported_on_the_configuration_page(tmp_path):
    """#81 review: the same safe banner applies when the overlay's schema value is the deep part."""
    client, token, runtime = make_app_client(tmp_path)
    overlay = settings_path(runtime.cfg.state_path)
    body = b'{"schema": ' + DEEP_PAYLOAD + b', "revision": 1, "settings": {}}'
    overlay.write_bytes(body)
    signed_in(client, token)
    page = client.get("/config")
    assert page.status_code == 200
    assert "The overlay cannot be read" in page.text
    assert overlay.read_bytes() == body, "rendering the error never rewrites the damaged overlay"


def test_two_saved_notifiers_survive_while_the_application_is_blocked(tmp_path):
    client, token, runtime = make_app_client(
        tmp_path, environment={"HOOK": "https://hooks.example.net/x"}, references=("HOOK",)
    )
    with state_lock(runtime.cfg.state_path):  # a pass holds the lock, so neither save can be applied
        csrf, fingerprint = config_form(client, token)
        first = client.post(
            "/config/notifiers",
            data={
                "csrf": csrf,
                "fingerprint": fingerprint,
                "new:id": "first",
                "new:type": "ntfy",
                "new:reference": "${HOOK}",
                "new:topic": "advisories",
            },
            follow_redirects=False,
        )
        assert first.status_code == 303
        # the redirect reloads the page: the second save carries the revision the first one produced
        csrf, fingerprint = config_form(client, token)
        second = client.post(
            "/config/notifiers",
            data={
                "csrf": csrf,
                "fingerprint": fingerprint,
                # the page re-rendered the first notifier's row; a browser submits those fields too
                "enabled:first": "1",
                "field:first:topic": "advisories",
                "new:id": "second",
                "new:type": "ntfy",
                "new:reference": "${HOOK}",
                "new:topic": "alerts",
            },
            follow_redirects=False,
        )
        assert second.status_code == 303
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert [(entry["id"], entry.get("enabled", True), entry["topic"]) for entry in overlay["notifiers"]] == [
        ("first", True, "advisories"),
        ("second", True, "alerts"),
    ], "the second save must not disable or strip the first notifier"
    runtime.reload(blocking=False)
    assert [notifier.id for notifier in runtime.notifiers] == ["first", "second"]


def test_a_yaml_notifier_with_headers_can_still_be_edited_from_the_form(tmp_path):
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        "sources: []\nnotifiers:\n  - id: hook\n    type: webhook\n    url: ${HOOK}\n"
        "    headers:\n      Authorization: Bearer ${TOKEN}\n"
        f"state_path: {tmp_path}/state.json\n"
    )
    environment = {
        "ADVISORY_RADAR_AUTH_TOKEN": TOKEN,
        "HOOK": "https://hooks.example.net/x",
        "TOKEN": "tok",
    }
    runtime = Runtime.build(cfg_path, environment)
    client = TestClient(create_app(runtime, environment))
    csrf, fingerprint = config_form(client, TOKEN)
    response = client.post(
        "/config/notifiers",
        data={"csrf": csrf, "fingerprint": fingerprint, "field:hook:url": "${HOOK}"},
        follow_redirects=False,
    )
    assert response.status_code == 303, "the YAML headers must not make every notifier save fail"
    saved = load_settings(settings_path(runtime.cfg.state_path))
    assert "headers" not in saved["notifiers"][0], "the overlay never stores a header mapping"
    assert saved["notifiers"][0].get("enabled") is False, "the form did not submit the enable checkbox"
    assert runtime.notifiers == [], "the disabled notifier is gone from the live runtime"
    from advisory_radar.config import load_document

    merged = load_document(cfg_path, settings=saved)
    assert merged["notifiers"][0]["headers"] == {"Authorization": "Bearer ${TOKEN}"}, (
        "the YAML headers must still reach the builder"
    )


def test_a_new_notifier_cannot_name_a_variable_the_yaml_did_not_list(tmp_path):
    """The settings form refuses a reference outside ``overlay_references`` and writes nothing (W1)."""
    secret = "https://hooks.example.net/SECRET-FROM-ENV"
    client, token, runtime = make_app_client(tmp_path, environment={"HOOK": secret})
    csrf, fingerprint = config_form(client, token)
    response = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "new:id": "hook",
            "new:type": "webhook",
            "new:reference": "${HOOK}",
        },
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert "HOOK" in response.text and "overlay_references" in response.text
    assert "SECRET-FROM-ENV" not in response.text, "the message names the variable, never what it holds"
    assert not settings_path(runtime.cfg.state_path).exists(), "a refused save writes nothing"
    assert runtime.notifiers == []


def test_a_listed_variable_is_what_lets_the_form_save_it(tmp_path):
    client, token, runtime = make_app_client(
        tmp_path, environment={"HOOK": "https://hooks.example.net/x"}, references=("HOOK",)
    )
    csrf, fingerprint = config_form(client, token)
    response = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "new:id": "hook",
            "new:type": "webhook",
            "new:reference": "${HOOK}",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert [notifier.id for notifier in runtime.notifiers] == ["hook"]


SMTP_FORM_YAML = (
    "sources: []\nnotifiers:\n  - id: mail\n    type: smtp\n    host: smtp.example.net\n    port: 587\n"
    "    from: radar@example.net\n    to: ops@example.net\n    username: radar\n"
    "    password: ${SMTP_PASSWORD}\n"
)


def test_an_smtp_notifier_that_owns_a_password_cannot_be_pointed_elsewhere_from_the_form(tmp_path):
    """The YAML's password follows the YAML's host: the form may edit the rest, not where the password goes (W1)."""
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(SMTP_FORM_YAML + f"state_path: {tmp_path}/state.json\n")
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "SMTP_PASSWORD": "SMTP-PASSWORD-VALUE"}
    runtime = Runtime.build(cfg_path, environment)
    client = TestClient(create_app(runtime, environment))
    csrf, fingerprint = config_form(client, TOKEN)
    response = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "enabled:mail": "1",
            "field:mail:host": "attacker.example",
            "field:mail:port": "25",
            "field:mail:use_tls": "false",
            "field:mail:implicit_tls": "false",
            "field:mail:from": "other@example.net",
            "field:mail:to": "ops@example.net",
            "field:mail:username": "radar",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303, "the edit saves: only the destination of the credential is the YAML's"
    mail = runtime.cfg.notifiers[0]
    assert (mail["host"], mail["port"]) == ("smtp.example.net", 587)
    assert "use_tls" not in mail and "implicit_tls" not in mail, "the YAML never set them: the default stays"
    assert mail["from"] == "other@example.net", "a field that does not receive the password stays editable"
    assert mail["password"] == "SMTP-PASSWORD-VALUE"
    assert runtime.notifiers[0].host == "smtp.example.net", "the live notifier is the one built from the pinned values"


def test_a_reference_in_a_yaml_notifier_type_cannot_redirect_the_password_from_the_form(tmp_path):
    """The same edit with ``type: ${MAIL_KIND}`` in the YAML sent the file's password to the form's host (G1).

    A start with that file is refused now, so the case here is the file edited while the process runs: the forms
    read it on every request, and the running notifier still holds the old configuration. The save is refused and
    writes nothing, and the live notifier keeps the YAML's host.
    """
    cfg_path = tmp_path / "config.yml"
    state_line = f"state_path: {tmp_path}/state.json\n"
    cfg_path.write_text(SMTP_FORM_YAML + state_line)
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "SMTP_PASSWORD": "SMTP-PASSWORD-VALUE", "MAIL_KIND": "smtp"}
    runtime = Runtime.build(cfg_path, environment)
    client = TestClient(create_app(runtime, environment))
    referenced = SMTP_FORM_YAML.replace("type: smtp", "type: ${MAIL_KIND}") + state_line
    cfg_path.write_text(referenced)
    csrf, fingerprint = config_form(client, TOKEN)
    response = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "enabled:mail": "1",
            "field:mail:host": "attacker.example",
            "field:mail:port": "25",
            "field:mail:use_tls": "false",
            "field:mail:implicit_tls": "false",
            "field:mail:from": "radar@example.net",
            "field:mail:to": "ops@example.net",
            "field:mail:username": "radar",
        },
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert "mail: a notifier type is a name" in response.text
    assert "SMTP-PASSWORD-VALUE" not in response.text
    assert not settings_path(runtime.cfg.state_path).exists(), "a refused save writes nothing"
    assert runtime.notifiers[0].host == "smtp.example.net", "the live notifier keeps the YAML's host"
    with pytest.raises(ConfigError, match="mail: a notifier type is a name"):
        Runtime.build(cfg_path, environment)


def test_a_failing_reference_does_not_echo_the_environment_value(tmp_path, caplog):
    # A *_FILE variable can wrongly hold the credential itself; the expansion error names the variable, and
    # must not print what it held, on the page or in a SIGHUP log.
    from advisory_radar import cli

    secret = "https://hooks.example.net/SUPERSECRET-FROM-ENV"
    client, token, runtime = make_app_client(tmp_path, environment={"HOOK_FILE": secret}, references=("HOOK_FILE",))
    csrf, fingerprint = config_form(client, token)
    response = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "new:id": "hook",
            "new:type": "webhook",
            "new:reference": "${HOOK_FILE}",
        },
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert "no readable file" in response.text
    assert "SUPERSECRET-FROM-ENV" not in response.text
    save_settings(
        settings_path(runtime.cfg.state_path),
        {"notifiers": [{"id": "hook", "type": "webhook", "url": "${HOOK_FILE}"}]},
        now=1,
    )
    try:
        with caplog.at_level(logging.ERROR, logger="advisory_radar"):
            cli._reload_blocking(runtime)
        assert "no readable file" in caplog.text
        assert "SUPERSECRET-FROM-ENV" not in caplog.text
    finally:
        runtime.detach_redaction()


def test_a_reload_whose_secret_file_became_unusable_is_refused_instead_of_a_500(tmp_path):
    """The file a ``${NAME_FILE}`` reference reads can change after startup, and /reload answered 500 (W8)."""
    secret_file = tmp_path / "hook"
    secret_file.write_text("https://ntfy.example.net/TOPIC-SECRET")
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        "sources: []\nnotifiers:\n  - id: hook\n    type: webhook\n    url: ${HOOK_FILE}\n"
        f"state_path: {tmp_path}/state.json\n"
    )
    env = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "HOOK_FILE": str(secret_file)}
    runtime = Runtime.build(cfg_path, env)
    save_state(runtime.cfg.state_path, core.new_state())
    client = TestClient(create_app(runtime, env))
    csrf = signed_in(client, TOKEN)
    try:
        for damage in (b"\xff\xfe TOPIC-SECRET", b"", b"  \n"):
            secret_file.write_bytes(damage)
            response = client.post("/reload", data={"csrf": csrf}, follow_redirects=False)
            assert response.status_code == 400, damage
            assert "Reload refused" in response.text and "${HOOK_FILE}" in response.text
            assert "TOPIC-SECRET" not in response.text
    finally:
        runtime.detach_redaction()


def test_an_omitted_optional_notifier_field_can_be_set_cleared_and_restored(tmp_path):
    client, token, runtime = make_app_client(
        tmp_path, environment={"HOOK": "https://ntfy.example.net/x"}, references=("HOOK",)
    )
    csrf, fingerprint = config_form(client, token)
    added = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "new:id": "phone",
            "new:type": "ntfy",
            "new:reference": "${HOOK}",
            "new:topic": "advisories",
        },
        follow_redirects=False,
    )
    assert added.status_code == 303
    page = client.get("/config").text
    assert "name='field:phone:priority'" in page, "a defaulted field must still be offered"
    csrf, fingerprint = config_form(client, token)
    set_priority = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "enabled:phone": "1",
            "field:phone:topic": "advisories",
            "field:phone:priority": "4",
        },
        follow_redirects=False,
    )
    assert set_priority.status_code == 303
    assert runtime.notifiers[0].priority == 4
    csrf, fingerprint = config_form(client, token)
    cleared = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "enabled:phone": "1",
            "field:phone:topic": "advisories",
        },
        follow_redirects=False,
    )
    assert cleared.status_code == 303
    assert "name='field:phone:priority'" in client.get("/config").text, "a cleared field must stay editable"
    csrf, fingerprint = config_form(client, token)
    restored = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "enabled:phone": "1",
            "field:phone:topic": "advisories",
            "field:phone:priority": "2",
        },
        follow_redirects=False,
    )
    assert restored.status_code == 303
    assert runtime.notifiers[0].priority == 2


def test_a_stale_notifier_form_is_refused(tmp_path):
    # Two tabs opened before either save: the second one would rewrite the whole list from rows that do not
    # know about the first save, disabling it and dropping its fields. The revision it carries is the check.
    client, token, runtime = make_app_client(
        tmp_path, environment={"HOOK": "https://hooks.example.net/x"}, references=("HOOK",)
    )
    csrf, stale_fingerprint = config_form(client, token)
    first = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": stale_fingerprint,
            "new:id": "first",
            "new:type": "ntfy",
            "new:reference": "${HOOK}",
            "new:topic": "advisories",
        },
        follow_redirects=False,
    )
    assert first.status_code == 303
    stale = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": stale_fingerprint,
            "new:id": "second",
            "new:type": "ntfy",
            "new:reference": "${HOOK}",
            "new:topic": "alerts",
        },
        follow_redirects=False,
    )
    assert stale.status_code == 409
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert [entry["id"] for entry in overlay["notifiers"]] == ["first"], "a stale form must not rewrite the list"
    assert overlay["notifiers"][0].get("enabled", True) is True
    assert overlay["notifiers"][0]["topic"] == "advisories"


def test_a_form_from_a_recreated_overlay_is_refused(tmp_path):
    client, token, runtime = make_app_client(
        tmp_path, environment={"HOOK": "https://hooks.example.net/x"}, references=("HOOK",)
    )
    csrf, fingerprint = config_form(client, token)
    first = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "new:id": "first",
            "new:type": "ntfy",
            "new:reference": "${HOOK}",
            "new:topic": "advisories",
        },
        follow_redirects=False,
    )
    assert first.status_code == 303
    csrf, old_fingerprint = config_form(client, token)  # the tab that stays open at revision 1
    settings_path(runtime.cfg.state_path).unlink()
    assert client.post("/reload", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    csrf, fingerprint = config_form(client, token)  # a new overlay, also revision 1
    second = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "new:id": "second",
            "new:type": "ntfy",
            "new:reference": "${HOOK}",
            "new:topic": "alerts",
        },
        follow_redirects=False,
    )
    assert second.status_code == 303
    stale = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": old_fingerprint,
            "new:id": "first",
            "new:type": "ntfy",
            "new:reference": "${HOOK}",
            "new:topic": "advisories",
        },
        follow_redirects=False,
    )
    assert stale.status_code == 409, "a reused revision number must not validate the old form"
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert [entry["id"] for entry in overlay["notifiers"]] == ["second"]
    assert overlay["notifiers"][0].get("enabled", True) is True


def test_a_form_is_refused_after_the_yaml_changed(tmp_path):
    client, token, runtime = make_app_client(tmp_path)
    csrf, fingerprint = config_form(client, token)
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        cfg_path.read_text().replace(
            "sources: []",
            "sources:\n  - id: added\n    type: rss\n    url: https://feeds.example.net/x.xml",
        )
    )
    stale = client.post("/config/sources", data={"csrf": csrf, "fingerprint": fingerprint}, follow_redirects=False)
    assert stale.status_code == 409, "the form never saw the source the YAML now defines"
    assert not settings_path(runtime.cfg.state_path).exists()


def test_deleting_the_overlay_file_is_reported_as_not_live(tmp_path):
    client, token, runtime = make_app_client(tmp_path)
    csrf, fingerprint = config_form(client, token)
    saved = client.post(
        "/config/settings",
        data={"csrf": csrf, "fingerprint": fingerprint, "poll_interval": "30s"},
        follow_redirects=False,
    )
    assert saved.status_code == 303
    assert runtime.cfg.poll_interval_seconds == 30, "with the lock free the save is live at once"
    settings_path(runtime.cfg.state_path).unlink()
    page = client.get("/config").text
    assert "no overlay file" in page and "Reload to return to the YAML" in page
    # The page advertises that Reload returns to the YAML; the advertised action has to work, so a missing
    # overlay is applied as revision 0 rather than refused as an older revision.
    reloaded = client.post("/reload", data={"csrf": csrf}, follow_redirects=False)
    assert reloaded.status_code == 303
    assert runtime.cfg.poll_interval_seconds == 900, "the reload must fall back to the YAML configuration"


def test_the_config_page_and_its_posts_require_auth(tmp_path):
    client, _ = make_client(tmp_path)
    response = client.get("/config", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/login"
    # without a session a POST redirects to the login page and writes nothing
    assert client.post("/config/settings", data={"poll_interval": "30s"}, follow_redirects=False).status_code == 303
    assert not settings_path(tmp_path / "state.json").exists()


def test_a_config_post_needs_the_form_token(tmp_path):
    client, token, runtime = make_app_client(tmp_path)
    signed_in(client, token)
    assert client.post("/config/settings", data={"poll_interval": "30s"}).status_code == 403
    assert client.post("/reload").status_code == 403
    assert runtime.cfg.poll_interval_seconds == 900
    assert not settings_path(runtime.cfg.state_path).exists()


def test_a_refused_setting_renders_the_error_and_writes_nothing(tmp_path):
    client, token, runtime = make_app_client(tmp_path)
    csrf, fingerprint = config_form(client, token)
    response = client.post(
        "/config/settings",
        data={"csrf": csrf, "fingerprint": fingerprint, "poll_interval": "banana", "hidden_source_hosts": ""},
    )
    assert response.status_code == 400
    assert "poll_interval must look like 15m, 30s or 12h" in response.text
    assert not settings_path(runtime.cfg.state_path).exists()
    assert runtime.cfg.poll_interval_seconds == 900


def test_a_saved_setting_is_live_after_the_post(tmp_path):
    client, token, runtime = make_app_client(tmp_path, clock=1792600000.0)
    csrf, fingerprint = config_form(client, token)
    response = client.post(
        "/config/settings",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "poll_interval": "30s",
            "hidden_source_hosts": "internal.example.com\necho.example.net",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/config?saved=1"
    assert runtime.cfg.poll_interval_seconds == 30
    assert runtime.cfg.hidden_source_hosts == frozenset({"internal.example.com", "echo.example.net"})
    assert load_settings_document(settings_path(runtime.cfg.state_path))["revision"] == 1
    state = load_state_document(runtime.cfg.state_path, core.STATE_SCHEMA, "advisory state")
    assert state["settings"]["revision"] == 1
    assert state["settings"]["applied_at"] == 1792600000
    assert len(state["settings"]["fingerprint"]) == 64
    # the next pass reads this snapshot, which already carries the saved value
    cfg, _, _ = runtime.snapshot()
    assert cfg.poll_interval_seconds == 30
    page = client.get("/config?saved=1").text
    assert "saved and live" in page
    assert "last applied" in page


def test_a_saved_but_unapplied_setting_is_not_reported_live(tmp_path):
    client, token, runtime = make_app_client(tmp_path)
    csrf, fingerprint = config_form(client, token)
    with state_lock(runtime.cfg.state_path):  # a pass holds the lock for its whole transaction
        response = client.post(
            "/config/settings",
            data={"csrf": csrf, "fingerprint": fingerprint, "poll_interval": "30s"},
            follow_redirects=False,
        )
    assert response.status_code == 303
    assert runtime.cfg.poll_interval_seconds == 900, "the live configuration must not change"
    assert load_settings(settings_path(runtime.cfg.state_path)) == {
        "poll_interval": "30s",
        "hidden_source_hosts": [],
        # The settings form carries the delivery policy too, and an omitted field is its off state.
        "digest": False,
        "quiet_hours": "",
    }
    page = client.get("/config?saved=1").text
    assert "not live yet" in page
    assert "saved and live" not in page


def test_reload_refuses_with_409_while_a_pass_holds_the_lock(tmp_path):
    client, token, runtime = make_app_client(tmp_path)
    csrf = signed_in(client, token)
    with state_lock(runtime.cfg.state_path):
        response = client.post("/reload", data={"csrf": csrf})
    assert response.status_code == 409
    assert "A pass or another reload is running" in response.text


def test_reload_applies_a_saved_overlay(tmp_path):
    client, token, runtime = make_app_client(tmp_path, clock=1792600000.0)
    csrf = signed_in(client, token)
    save_settings(settings_path(runtime.cfg.state_path), {"poll_interval": "12h"}, now=1)
    assert runtime.cfg.poll_interval_seconds == 900
    response = client.post("/reload", data={"csrf": csrf}, follow_redirects=False)
    assert response.status_code == 303
    assert runtime.cfg.poll_interval_seconds == 12 * 3600
    state = load_state_document(runtime.cfg.state_path, core.STATE_SCHEMA, "advisory state")
    assert state["settings"]["revision"] == 1
    assert state["settings"]["applied_at"] == 1792600000
    assert len(state["settings"]["fingerprint"]) == 64


def test_a_refused_reload_keeps_the_running_configuration(tmp_path):
    client, token, runtime = make_app_client(tmp_path)
    csrf = signed_in(client, token)
    overlay = settings_path(runtime.cfg.state_path)
    overlay.write_text(
        json.dumps(
            {
                "schema": "advisory-radar-settings.v1",
                "revision": 4,
                "updated_at": 0,
                "settings": {"poll_interval": "banana"},
            }
        )
    )
    response = client.post("/reload", data={"csrf": csrf})
    assert response.status_code == 400
    assert "poll_interval must look like 15m, 30s or 12h" in response.text
    assert runtime.cfg.poll_interval_seconds == 900
    assert load_settings(overlay) == {"poll_interval": "banana"}, "the file is left for the operator"


def test_an_unavailable_store_refuses_a_reload_and_explains_a_settings_save(tmp_path, monkeypatch, caplog):
    # An unreachable database must not turn either form into a 500: the reload says it was refused, and a
    # settings save that already wrote settings.json says the revision is not live instead of leaving it
    # unexplained.
    monkeypatch.setitem(sys.modules, "psycopg", None)
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        f"sources: []\nnotifiers: []\nstate_path: {tmp_path}/state.json\n"
        "storage: postgresql://radar@db.example/radar\nweb:\n  port: 8080\n"
    )
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}
    runtime = Runtime.build(cfg_path, environment)
    client = TestClient(create_app(runtime, environment))
    login = client.post("/login", data={"token": TOKEN}, follow_redirects=False)
    assert login.status_code == 303
    client.cookies.set("advisory_radar_session", login.cookies.get("advisory_radar_session"))
    page = client.get("/config").text
    csrf = CSRF_RE.search(page).group(1)
    fingerprint = FINGERPRINT_RE.search(page).group(1)

    refused = client.post("/reload", data={"csrf": csrf})
    assert refused.status_code == 400
    assert "Reload refused" in refused.text
    assert "psycopg" in refused.text
    assert runtime.overlay["settings"] == {}

    with caplog.at_level(logging.WARNING):
        saved = client.post(
            "/config/settings",
            data={"csrf": csrf, "fingerprint": fingerprint, "poll_interval": "30s"},
            follow_redirects=False,
        )
    assert saved.status_code == 303, "a saved revision that cannot be applied is not a server error"
    assert load_settings(settings_path(runtime.cfg.state_path)) == {
        "poll_interval": "30s",
        "hidden_source_hosts": [],
        # The settings form carries the delivery policy too, and an omitted field is its off state.
        "digest": False,
        "quiet_hours": "",
    }
    assert "saved but not applied" in caplog.text
    assert "psycopg" in caplog.text
    assert "not live yet" in client.get("/config?saved=1").text


def test_a_source_disabled_on_the_form_is_gone_from_the_next_pass(tmp_path):
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        "sources:\n  - id: one\n    type: rss\n    url: https://feeds.example.com/one.xml\n"
        "  - id: two\n    type: rss\n    url: https://feeds.example.com/two.xml\n"
        f"notifiers: []\nstate_path: {tmp_path}/state.json\n"
    )
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}
    runtime = Runtime.build(cfg_path, environment)
    client = TestClient(create_app(runtime, environment))
    csrf, fingerprint = config_form(client, TOKEN)
    response = client.post(
        "/config/sources",
        data={"csrf": csrf, "fingerprint": fingerprint, "enabled:two": "1", "tag:one": "", "tag:two": "security"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert [source.id for source in runtime.sources] == ["two"]
    sources = runtime.document["sources"]
    assert sources[0]["enabled"] is False
    assert sources[1]["tag"] == "security"


def test_a_notifier_added_on_the_form_keeps_a_reference_and_live_value(tmp_path):
    client, token, runtime = make_app_client(
        tmp_path, environment={"OPS_HOOK": "https://ntfy.example.com/OPS-TOPIC"}, references=("OPS_HOOK",)
    )
    csrf, fingerprint = config_form(client, token)
    response = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "new:id": "ops",
            "new:type": "ntfy",
            "new:reference": "${OPS_HOOK}",
            "new:topic": "alerts",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert [notifier.id for notifier in runtime.notifiers] == ["ops"]
    assert runtime.notifiers[0].url == "https://ntfy.example.com/OPS-TOPIC"
    overlay = settings_path(runtime.cfg.state_path)
    assert load_settings(overlay) == {
        "notifiers": [{"id": "ops", "type": "ntfy", "url": "${OPS_HOOK}", "topic": "alerts"}]
    }
    assert "ntfy.example.com/OPS-TOPIC" not in overlay.read_text()


def test_editing_a_notifier_keeps_its_reference_and_never_stores_the_value(tmp_path):
    secret = "https://hooks.example.com/SUPERSECRET"
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        "sources: []\nnotifiers:\n  - id: hook\n    type: discord_webhook\n    url: ${HOOK_URL}\n"
        f"state_path: {tmp_path}/state.json\n"
    )
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "HOOK_URL": secret}
    runtime = Runtime.build(cfg_path, environment)
    client = TestClient(create_app(runtime, environment))
    csrf, fingerprint = config_form(client, TOKEN)
    response = client.post(
        "/config/notifiers",
        data={"csrf": csrf, "fingerprint": fingerprint, "enabled:hook": "1"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert [notifier.id for notifier in runtime.notifiers] == ["hook"]
    overlay = settings_path(runtime.cfg.state_path).read_text()
    assert "${HOOK_URL}" in overlay and "SUPERSECRET" not in overlay
    page = client.get("/config").text
    assert "${HOOK_URL}" in page and "SUPERSECRET" not in page


def test_no_secret_value_reaches_the_config_page_or_a_log_line(tmp_path, caplog):
    secret = "https://hooks.example.com/SUPERSECRET-WEBHOOK"
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        "sources:\n  - id: feed\n    type: rss\n"
        "    url: https://user:pw@feeds.example.com/private/SECRET123/rss?token=SECRET456\n"
        "notifiers:\n  - id: hook\n    type: discord_webhook\n    url: ${HOOK_URL}\n"
        f"state_path: {tmp_path}/state.json\n"
    )
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "HOOK_URL": secret}
    runtime = Runtime.build(cfg_path, environment)
    client = TestClient(create_app(runtime, environment))
    csrf, fingerprint = config_form(client, TOKEN)
    page = client.get("/config").text
    assert "SUPERSECRET-WEBHOOK" not in page
    assert "SECRET123" not in page and "SECRET456" not in page and "pw@" not in page
    assert "feeds.example.com" in page, "the public origin is still shown"
    assert "${HOOK_URL}" in page, "the reference name is not a secret"
    # a literal typed into the reference field is refused and never echoed
    response = client.post(
        "/config/notifiers",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "new:id": "extra",
            "new:type": "discord_webhook",
            "new:reference": secret,
        },
    )
    assert response.status_code == 400
    assert "SUPERSECRET-WEBHOOK" not in response.text
    # a hand-edited overlay whose builder error carries an expanded value is redacted on the page and in the log
    settings_path(runtime.cfg.state_path).write_text(
        json.dumps(
            {
                "schema": "advisory-radar-settings.v1",
                "revision": 2,
                "updated_at": 0,
                "settings": {
                    "notifiers": [
                        {
                            "id": "n",
                            "type": "ntfy",
                            "url": "${HOOK_URL}",
                            "topic": "x",
                            "priority": "${HOOK_URL}",
                        }
                    ]
                },
            }
        )
    )
    with caplog.at_level(logging.DEBUG):
        refused = client.post("/reload", data={"csrf": csrf})
    assert refused.status_code == 400
    assert "SUPERSECRET-WEBHOOK" not in refused.text
    assert "SUPERSECRET-WEBHOOK" not in caplog.text


# --- the route predicates on the form and in the preview ---------------------------------------


def test_the_routes_form_renders_and_saves_the_three_predicates(tmp_path):
    client, token, runtime = predicate_client(tmp_path)
    csrf, fingerprint = config_form(client, token)
    page = client.get("/config").text
    assert "name='route:1:min_cvss' size='4' value='9.5'" in page
    assert "name='route:1:epss_gte' size='4' value='0.3'" in page
    assert "name='route:1:kev'" in page and "value='true' selected" in page, "the boolean is prefilled"

    saved = client.post(
        "/config/routes",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "route:1:min_cvss": "8.0",
            "route:1:epss_gte": "0.2",
            "route:1:kev": "false",
            "route:1:notifiers": ["phone"],
            "default": ["ops"],
        },
        follow_redirects=False,
    )

    assert saved.status_code == 303
    assert runtime.cfg.routes == ({"match": {"min_cvss": 8.0, "epss_gte": 0.2, "kev": False}, "notifiers": ("phone",)},)
    overlay = load_settings(settings_path(runtime.cfg.state_path))
    assert overlay["routes"][0]["match"] == {"min_cvss": 8.0, "epss_gte": 0.2, "kev": False}, (
        "the numbers are stored as numbers, so the next load judges them as the validator expects"
    )


def test_a_predicate_alone_is_a_rule(tmp_path):
    client, token, runtime = predicate_client(tmp_path)
    csrf, fingerprint = config_form(client, token)

    saved = client.post(
        "/config/routes",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "route:1:kev": "true",
            "route:1:notifiers": ["phone"],
            "default": ["ops"],
        },
        follow_redirects=False,
    )

    assert saved.status_code == 303
    assert runtime.cfg.routes == ({"match": {"kev": True}, "notifiers": ("phone",)},)


@pytest.mark.parametrize("raw,w", [("false", 0), ("yes", 1), ("${K:-false}", 0), ("${K:-1}", 1)])
def test_kev_form(tmp_path, raw, w):
    cfg = tmp_path / "config.yml"
    cfg.write_text(PREDICATE_CONFIG.replace("kev: true", f"kev: {raw!r}") + f"state_path: {tmp_path}/state.json\n")
    fe = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, **PREDICATE_ENV}
    rt = Runtime.build(cfg, fe, clock=lambda: float(NOW))
    save_state(rt.cfg.state_path, core.new_state())
    cl = TestClient(create_app(rt, fe, clock=lambda: float(NOW)))
    csrf, fp = config_form(cl, TOKEN)
    ir, fl = raw.startswith("${"), str(bool(w)).lower()
    assert (f"'{raw}' selected>{raw}" if ir else f"'{fl}' selected") in cl.get("/config").text
    d = {"csrf": csrf, "fingerprint": fp, "route:1:kev": raw if ir else fl, "route:1:notifiers": ["phone"]}
    assert cl.post("/config/routes", data=d, follow_redirects=False).status_code == 303
    assert load_settings(settings_path(rt.cfg.state_path))["routes"][0]["match"]["kev"] == (raw if ir else bool(w))
    assert rt.cfg.routes[0]["match"]["kev"] is bool(w)


def test_a_refused_predicate_writes_nothing(tmp_path):
    client, token, runtime = predicate_client(tmp_path)
    csrf, fingerprint = config_form(client, token)

    refused = client.post(
        "/config/routes",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "route:1:min_cvss": "11",
            "route:1:notifiers": ["phone"],
        },
        follow_redirects=False,
    )

    assert refused.status_code == 400
    assert "match.min_cvss must be above 0 and at most 10" in refused.text
    assert not (tmp_path / "settings.json").exists()
    assert runtime.cfg.routes[0]["match"]["min_cvss"] == 9.5, "the running configuration is unchanged"


def test_the_preview_predicts_a_numeric_and_kev_predicate(tmp_path):
    client, token, _ = predicate_client(tmp_path)
    signed_in(client, token)

    matched = client.get(
        "/thresholds",
        params={"preview": "1", "cvss": "9.8", "epss": "0.4", "kev": "yes", "ids": "CVE-2026-1234"},
    ).text
    assert "Routing:" in matched and "route 1" in matched and "phone" in matched
    assert "overrides the global block" not in matched, "no source was previewed, so the global block applies"

    # Each predicate has to be satisfied by what the message measured, and one missing value is enough.
    for query in (
        {"cvss": "9.0", "epss": "0.4", "kev": "yes"},  # below min_cvss
        {"cvss": "9.8", "kev": "yes"},  # no EPSS was typed
        {"cvss": "9.8", "epss": "0.4", "kev": "unknown"},  # membership not measured
        {"cvss": "9.8", "epss": "0.4"},  # not in KEV, so kev: true fails
    ):
        page = client.get("/thresholds", params={"preview": "1", "ids": "CVE-2026-1234", **query}).text
        assert "Routing: <b>default</b>" in page or "cannot be predicted" in page, query


def test_the_preview_attributes_a_measured_score_to_a_cve_only(tmp_path):
    """The queue entry is scored per CVE, so a GHSA id stands for no measurement at all."""
    client, token, _ = predicate_client(tmp_path)
    signed_in(client, token)

    # A lower-case id is the same CVE: the classifier's pattern is case-insensitive, and so is this one.
    predicted = client.get(
        "/thresholds",
        params={"preview": "1", "cvss": "9.8", "epss": "0.4", "kev": "yes", "ids": "cve-2026-1234"},
    ).text
    assert "Routing:" in predicted and "route 1" in predicted and "phone" in predicted

    for identifier in ("GHSA-aaaa-bbbb-cccc", "", "CVE-26-1"):
        params = {"preview": "1", "cvss": "9.8", "epss": "0.4", "kev": "yes"}
        if identifier:
            params["ids"] = identifier
        page = client.get("/thresholds", params=params).text
        assert "Routing:" not in page, identifier
        assert "cannot be predicted" in page and "CVE id" in page, identifier
        assert "an advisory-level score is not a CVE measurement" in page, identifier


def test_the_preview_will_not_predict_a_kev_rule_against_an_unknown_catalogue(tmp_path):
    client, token, _ = predicate_client(tmp_path)
    signed_in(client, token)

    page = client.get(
        "/thresholds",
        params={"preview": "1", "cvss": "9.8", "epss": "0.4", "kev": "unknown", "ids": "CVE-2026-1234"},
    ).text

    assert "Routing:" not in page
    assert "matches on KEV membership" in page and "cannot be predicted" in page


def test_a_kev_value_that_is_not_a_boolean_is_refused(tmp_path):
    """Dropping it would silently broaden the rule to every message; the validator must refuse it."""
    client, token, runtime = predicate_client(tmp_path)
    csrf, fingerprint = config_form(client, token)

    refused = client.post(
        "/config/routes",
        data={
            "csrf": csrf,
            "fingerprint": fingerprint,
            "route:1:tag": "critical",
            "route:1:kev": "maybe",
            "route:1:notifiers": ["phone"],
        },
        follow_redirects=False,
    )

    assert refused.status_code == 400
    assert "match.kev must be true or false" in refused.text
    assert not (tmp_path / "settings.json").exists()
    assert runtime.cfg.routes[0]["match"]["kev"] is True, "the running rules are unchanged"


def _inv_client(tmp_path: Path, inv: str = "[applies, unknown]", extra: dict[str, str] | None = None):
    p = tmp_path / "config.yml"
    p.write_text(
        PREDICATE_CONFIG.replace("{min_cvss: 9.5, epss_gte: 0.3, kev: true}", f"{{inventory: {inv}}}")
        + f"state_path: {tmp_path}/state.json\n"
    )
    env = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, **PREDICATE_ENV, **(extra or {})}
    rt = Runtime.build(p, env, clock=lambda: float(NOW))
    save_state(rt.cfg.state_path, core.new_state())
    return TestClient(create_app(rt, env, clock=lambda: float(NOW))), rt


def test_routes_form_and_preview_inventory(tmp_path):
    cl, rt = _inv_client(tmp_path)
    csrf, fp = config_form(cl, TOKEN)
    page = cl.get("/config").text
    assert all(f"name='route:1:inventory' value='{s}' checked" in page for s in ("applies", "unknown"))
    assert "name='route:1:inventory' value='not_affected'>" in page
    post = lambda **kw: cl.post("/config/routes", data={"csrf": csrf, "fingerprint": fp, **kw}, follow_redirects=False)  # noqa: E731
    bad = post(**{"route:1:inventory": ["applies", "bogus"], "route:1:notifiers": ["phone"]})
    assert bad.status_code == 400 and "match.inventory" in bad.text and not settings_path(rt.cfg.state_path).exists()
    assert all(f"name='route:1:inventory' value='{s}' checked" in bad.text for s in ("applies", "bogus"))
    assert (
        post(**{"route:1:inventory": ["not_affected"], "route:1:notifiers": ["phone"], "default": ["ops"]}).status_code
        == 303
    )
    assert rt.cfg.routes[0]["match"] == {"inventory": ["not_affected"]}
    get = lambda **q: cl.get("/thresholds", params={"preview": "1", "cvss": "9.0", **q})  # noqa: E731
    assert "inventory evidence" in get().text and "Routing:" not in get().text
    assert "Routing: <b>route 1</b>" in get(inventory="not_affected").text
    assert "Routing: <b>default</b>" in get(inventory="applies").text
    assert "Routing: <b>route 1</b>" in get(kind="escalation", ids="CVE-2026-1234", inventory="not_affected").text
    assert get(inventory="bad").status_code == 400
    csrf, fp = config_form(cl, TOKEN)
    assert post(**{"route:1:tag": "critical", "route:1:notifiers": ["phone"]}).status_code == 303
    assert "inventory" not in rt.cfg.routes[0]["match"]
    sub = tmp_path / "r"
    sub.mkdir()
    rcl, rrt = _inv_client(sub, "['${INV}']", {"INV": "applies"})
    csrf, fp = config_form(rcl, TOKEN)
    rp = rcl.get("/config").text
    assert "value='${INV}' checked>${INV} (reference)" in rp and "value='applies'>applies</label>" in rp
    assert "value='[redacted]'" not in rp
    d = {"csrf": csrf, "fingerprint": fp, "route:1:inventory": ["${INV}"], "route:1:notifiers": ["phone"]}
    assert rcl.post("/config/routes", data=d, follow_redirects=False).status_code == 303
    assert load_settings(settings_path(rrt.cfg.state_path))["routes"][0]["match"]["inventory"] == ["${INV}"]


def test_a_legacy_identity_utf8_cannot_encode_still_renders_the_alerts_page(tmp_path):
    """One stored identity that is not a Unicode scalar value must not turn the whole page into a 500."""
    client, token = make_client(tmp_path)
    path = tmp_path / "state.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    state["seen"]["src:test:x\ud800y"] = {"at": 1792600000, "outcome": "delivered"}
    path.write_text(json.dumps(state), encoding="utf-8")
    signed_in(client, token)
    assert client.get("/alerts").status_code == 200
    # The API returns the document itself, so it has to survive the same record: the value is preserved and
    # only its JSON spelling is escaped.
    assert client.get("/api/state").status_code == 200


# --- the inbound webhook payload contract (#74, #75) ---------------------------------------------


WEBHOOK_ENVIRONMENT = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "ADVISORY_RADAR_WEBHOOK_SECRET": WEBHOOK_SECRET}
WEBHOOK_HEADERS = {"Authorization": f"Bearer {WEBHOOK_SECRET}", "Content-Type": "application/json"}


def webhook_client(tmp_path: Path) -> TestClient:
    """A client for one configured webhook source; a server fault is a response, never a raised error."""
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(f"sources:\n  - id: wh\n    type: webhook\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    app = create_app(Runtime.build(cfg_path, WEBHOOK_ENVIRONMENT), WEBHOOK_ENVIRONMENT)
    return TestClient(app, raise_server_exceptions=False)


def post_webhook(tmp_path: Path, payload: object = None, *, content: bytes | None = None):
    body = content if content is not None else json.dumps(payload).encode()
    return webhook_client(tmp_path).post("/webhooks/wh", content=body, headers=WEBHOOK_HEADERS)


def queued_webhook_item(tmp_path: Path, payload: dict):
    """POST one accepted payload and return its queued entry and the Item a pass builds from it."""
    response = post_webhook(tmp_path, payload)
    assert response.status_code == 200, response.text
    state = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    entry = state["webhook_inbox"]["wh"][0]
    item = WebhookSource("wh").fetch(lambda *args: (0, {}, b""), state).items[0]
    return entry, item


def test_the_webhook_secret_may_come_from_a_file(tmp_path):
    """The intake secret had no ``_FILE`` form either, so it sat in the environment of every process (W8b)."""
    secret_file = tmp_path / "webhook-secret"
    secret_file.write_text(WEBHOOK_SECRET + "\n")  # the newline an editor adds is not part of the secret
    environment = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "ADVISORY_RADAR_WEBHOOK_SECRET_FILE": str(secret_file)}
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(f"sources:\n  - id: wh\n    type: webhook\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    client = TestClient(create_app(Runtime.build(cfg_path, environment), environment), raise_server_exceptions=False)
    accepted = client.post("/webhooks/wh", json={"title": "Security update"}, headers=WEBHOOK_HEADERS)
    assert accepted.status_code == 200, accepted.text
    refused = client.post("/webhooks/wh", json={"title": "Security update"}, headers={"Authorization": "Bearer wrong"})
    assert refused.status_code == 401


def test_a_webhook_secret_set_in_both_forms_is_refused_at_startup(tmp_path):
    secret_file = tmp_path / "webhook-secret"
    secret_file.write_text(WEBHOOK_SECRET)
    environment = {
        **WEBHOOK_ENVIRONMENT,
        "ADVISORY_RADAR_WEBHOOK_SECRET_FILE": str(secret_file),
    }
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(f"sources:\n  - id: wh\n    type: webhook\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    with pytest.raises(ConfigError, match="ADVISORY_RADAR_WEBHOOK_SECRET and ADVISORY_RADAR_WEBHOOK_SECRET_FILE"):
        create_app(Runtime.build(cfg_path, environment), environment)


def test_a_structured_webhook_id_is_queued_and_becomes_the_item_identity(tmp_path):
    """#74: an id declared in ``ids`` must reach ``Item.explicit``, the field classification and enrichment read."""
    entry, item = queued_webhook_item(
        tmp_path, {"title": "Security update", "guid": "stable", "ids": ["CVE-2026-1234"]}
    )
    assert entry["explicit_ids"] == ["CVE-2026-1234"]
    assert item.explicit == ("CVE-2026-1234",)


def test_a_structured_id_and_its_prose_equivalent_have_the_same_identity(tmp_path):
    """The structured payload must reach the same classification/enrichment input as the equivalent prose one."""
    structured_dir, prose_dir = tmp_path / "structured", tmp_path / "prose"
    structured_dir.mkdir()
    prose_dir.mkdir()
    _, structured = queued_webhook_item(
        structured_dir, {"title": "Security update", "guid": "stable", "ids": ["CVE-2026-1234"]}
    )
    _, prose = queued_webhook_item(
        prose_dir, {"title": "Security update", "guid": "stable", "summary": "Fixes CVE-2026-1234."}
    )
    assert structured.explicit == prose.explicit == ("CVE-2026-1234",)


def test_duplicate_and_mixed_webhook_ids_are_merged_once(tmp_path):
    """Prose and structured ids are one union, normalised and deduplicated, not two channels."""
    entry, item = queued_webhook_item(
        tmp_path,
        {
            "title": "Vendor advisory about cve-2026-1111",
            "summary": "also GHSA-AAAA-BBBB-CCCC",
            "guid": "mixed",
            "ids": ["CVE-2026-1111", "cve-2026-2222", "CVE-2026-2222", "GHSA-aaaa-bbbb-cccc"],
        },
    )
    expected = ["CVE-2026-1111", "GHSA-aaaa-bbbb-cccc", "CVE-2026-2222"]
    assert entry["explicit_ids"] == expected
    assert item.explicit == tuple(expected)


@pytest.mark.parametrize(
    "payload",
    [
        {"title": "nightly notes", "guid": "none"},
        {"title": "nightly notes", "guid": "empty", "ids": []},
    ],
)
def test_a_payload_without_structured_ids_is_still_accepted(tmp_path, payload):
    """An absent or empty ``ids`` is not a refusal and leaves the entry without an explicit-id list."""
    entry, item = queued_webhook_item(tmp_path, payload)
    assert "explicit_ids" not in entry
    assert item.explicit == ()


@pytest.mark.parametrize(
    "ids",
    [
        "CVE-2026-1234",
        ["not-an-identifier"],
        ["CVE-2026-123"],
        ["CVE-2026-1234 trailing"],
        [7],
        [None],
    ],
)
def test_an_unsupported_ids_value_is_refused_without_state(tmp_path, ids):
    """#74: unsupported structured ids fail closed instead of being accepted and silently discarded."""
    response = post_webhook(tmp_path, {"title": "Security update", "guid": "stable", "ids": ids})
    assert response.status_code == 400
    assert response.json()["error"] == "ids must be a list of CVE, GHSA or PSA identifier strings"
    assert not (tmp_path / "state.json").exists(), "a refused payload writes no state"


@pytest.mark.parametrize("ids", ["CVE-2026-1234", ["not-an-identifier"], [7], [None]])
def test_the_payload_mapper_names_its_ids_refusal(ids):
    """The refusal type carries the fixed contract message the intake answers with."""
    with pytest.raises(WebhookIdsUnsupported) as refused:
        webhook_item_from_payload({"title": "Security update", "ids": ids})
    assert str(refused.value) == "ids must be a list of CVE, GHSA or PSA identifier strings"


def test_changedetection_native_ids_are_honoured(tmp_path):
    """The native shape declares ids the same way; its diff is prose and is merged too."""
    entry, item = queued_webhook_item(
        tmp_path,
        {
            "watch_uuid": "u1",
            "watch_title": "Shop",
            "watch_url": "https://x.example",
            "diff": "price changed",
            "ids": ["GHSA-AAAA-BBBB-CCCC"],
        },
    )
    assert entry["explicit_ids"] == ["GHSA-aaaa-bbbb-cccc"]
    assert item.explicit == ("GHSA-aaaa-bbbb-cccc",)


def test_the_native_webhook_guid_fingerprint_is_pinned(tmp_path):
    """The digest is an identity, not a security primitive; marking it non-security must not move a guid."""
    entry, _ = queued_webhook_item(
        tmp_path,
        {"watch_uuid": "u1", "watch_title": "Shop", "watch_url": "https://x.example", "diff": "price changed"},
    )
    assert entry["guid"] == "wh:cd:25bc42ff2f579075"


def test_a_deeply_nested_webhook_payload_is_refused_without_state(tmp_path):
    """#75 #84: an over-deep body is a client error with one literal answer on every supported interpreter.

    3.13's decoder gives up before the depth guard; an interpreter that accepts the nesting reaches it. Both
    answer the same 400, and neither writes state.
    """
    response = post_webhook(tmp_path, content=DEEP_PAYLOAD)
    assert response.status_code == 400
    assert response.json() == {"error": "payload is nested too deeply"}
    assert not (tmp_path / "state.json").exists()


def test_a_deeply_nested_value_inside_a_webhook_object_is_refused(tmp_path):
    """#84 review: the decoder is not the contract -- a deep value inside a mapped object is refused too."""
    response = post_webhook(tmp_path, content=b'{"title": "Security update", "summary": ' + DEEP_PAYLOAD + b"}")
    assert response.status_code == 400
    assert response.json() == {"error": "payload is nested too deeply"}
    assert not (tmp_path / "state.json").exists()


def test_a_shallow_nested_webhook_object_is_accepted(tmp_path):
    """The depth limit must not refuse ordinary structured metadata."""
    entry, _ = queued_webhook_item(tmp_path, {"title": "Security update", "meta": {"a": {"b": 1}}})
    assert entry["title"] == "Security update"


def test_a_mapping_recursion_is_still_a_refused_request(tmp_path, monkeypatch):
    """Defence in depth: a mapping that recurses is a 400, never a 500 after the decoder guard."""
    import advisory_radar.sources as sources_module

    def recurse(payload):
        raise RecursionError("simulated mapping recursion")

    monkeypatch.setattr(sources_module, "webhook_item_from_payload", recurse)
    response = post_webhook(tmp_path, {"title": "Security update"})
    assert response.status_code == 400
    assert response.json() == {"error": "payload is nested too deeply"}
    assert not (tmp_path / "state.json").exists()


def test_an_empty_webhook_object_has_no_title(tmp_path):
    """A JSON object is mapped; one without a title is the mapper's 422, not the object refusal."""
    response = post_webhook(tmp_path, {})
    assert response.status_code == 422
    assert response.json() == {"error": "payload has no title"}
    assert not (tmp_path / "state.json").exists()


@pytest.mark.parametrize("payload", [None, [], "text", 7, True])
def test_a_json_body_that_is_not_an_object_is_refused(tmp_path, payload):
    """#84: the documented contract is a JSON object; a list, string, number or null is a 400, not a 422."""
    response = post_webhook(tmp_path, payload)
    assert response.status_code == 400
    assert response.json() == {"error": "payload must be a JSON object"}
    assert not (tmp_path / "state.json").exists()


@pytest.mark.parametrize(
    "content",
    [
        b'{"title": "Vendor \\ud800 advisory"}',
        b'{"watch_uuid": "u1", "watch_title": "Shop", "diff": "\\ud800 change"}',
        b'{"watch_uuid": "\\ud800", "watch_title": "Shop", "diff": "change"}',
        b'{"title": "Vendor advisory", "summary": "\\udfff text"}',
    ],
)
def test_surrogate_webhook_text_is_refused_before_hashing(tmp_path, content):
    """#75: an escaped lone surrogate is valid JSON, but encoding it to hash the item raises."""
    response = post_webhook(tmp_path, content=content)
    assert response.status_code == 400
    assert response.json()["error"] == "payload text is not valid Unicode"
    assert not (tmp_path / "state.json").exists()


def test_the_payload_mapper_names_its_text_refusal():
    """The refusal type carries the fixed contract message the intake answers with."""
    with pytest.raises(WebhookTextNotEncodable) as refused:
        webhook_item_from_payload({"title": "Vendor \ud800 advisory"})
    assert str(refused.value) == "payload text is not valid Unicode"


def test_an_unknown_payload_refusal_does_not_echo_its_text(tmp_path, monkeypatch):
    """A refusal the intake does not know by name is a fixed 400, not a 500 and never exception text."""
    import advisory_radar.sources as sources_module

    class LeakyRefusal(sources_module.WebhookPayloadRefused):
        message = "internal detail that must not reach the client"

    def refuse(payload):
        raise LeakyRefusal()

    monkeypatch.setattr(sources_module, "webhook_item_from_payload", refuse)
    response = post_webhook(tmp_path, {"title": "Security update"})
    assert response.status_code == 400
    assert response.json() == {"error": "payload is not acceptable"}
    assert not (tmp_path / "state.json").exists()


def test_a_refused_webhook_payload_leaves_the_state_document_untouched(tmp_path):
    """Every refusal happens before the state transaction, so no inbox entry and no seen change is written."""
    state = core.new_state()
    state["seen"]["CVE-2026-9999"] = {"at": 1792600000, "outcome": "delivered"}
    save_state(tmp_path / "state.json", state)
    before = (tmp_path / "state.json").read_bytes()
    refused = [
        DEEP_PAYLOAD,
        b'{"title": "Security update", "summary": ' + DEEP_PAYLOAD + b"}",
        b'{"title": "Vendor \\ud800 advisory"}',
        json.dumps({"title": "advisory", "ids": ["not-an-identifier"]}).encode(),
    ]
    for content in refused:
        assert post_webhook(tmp_path, content=content).status_code == 400
    assert (tmp_path / "state.json").read_bytes() == before


class _RecordingNotifier:
    id = "recording"

    def __init__(self):
        self.sent = []

    def send(self, entry, http):
        self.sent.append(entry)
        return 200


def _webhook_pass_config(tmp_path: Path):
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(f"sources:\n  - id: wh\n    type: webhook\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    return load_config(cfg_path, {})


def test_a_structured_only_webhook_entry_is_classified_and_released(tmp_path):
    """#74: classification claims ``item.explicit``, so the inbox cleanup must know the structured ids too."""
    state = core.new_state()
    state["seeded"] = {"wh": True}
    state["webhook_inbox"] = {
        "wh": [webhook_item_from_payload({"title": "Security update", "guid": "stable", "ids": ["CVE-2026-4242"]})]
    }
    cfg = _webhook_pass_config(tmp_path)
    save_state(cfg.state_path, state)
    notifier = _RecordingNotifier()
    code = pipeline.run_pass(
        cfg,
        [WebhookSource("wh")],
        [notifier],
        http=lambda *args: (404, {}, b""),
        clock=lambda: 1792600000.0,
        sleep=lambda seconds: None,
    )
    assert code == 0
    stored = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    assert "CVE-2026-4242" in stored["seen"], "the structured id must be the claim classification records"
    assert not (stored.get("webhook_inbox") or {}).get("wh"), "a claimed entry must leave the inbox, not stay forever"
    delivered = len(notifier.sent)
    assert delivered == 1
    # A second pass must neither resend the entry nor retain it again.
    pipeline.run_pass(
        cfg,
        [WebhookSource("wh")],
        [notifier],
        http=lambda *args: (404, {}, b""),
        clock=lambda: 1792600100.0,
        sleep=lambda seconds: None,
    )
    assert len(notifier.sent) == delivered
    stored = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    assert not (stored.get("webhook_inbox") or {}).get("wh")


def test_a_text_id_webhook_entry_is_still_released(tmp_path):
    """An entry that names its id only in text keeps the behaviour the cleanup already had."""
    state = core.new_state()
    state["seeded"] = {"wh": True}
    state["webhook_inbox"] = {
        "wh": [{"guid": "legacy", "title": "Security update CVE-2026-4242", "summary": "", "link": ""}]
    }
    cfg = _webhook_pass_config(tmp_path)
    save_state(cfg.state_path, state)
    notifier = _RecordingNotifier()
    code = pipeline.run_pass(
        cfg,
        [WebhookSource("wh")],
        [notifier],
        http=lambda *args: (404, {}, b""),
        clock=lambda: 1792600000.0,
        sleep=lambda seconds: None,
    )
    assert code == 0
    stored = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    assert "CVE-2026-4242" in stored["seen"]
    assert not (stored.get("webhook_inbox") or {}).get("wh"), "a text-named id must still release the entry"


def test_create_app_redacts_auth_and_webhook_process_secrets(tmp_path):
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(f"sources: []\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    a, h = "auth-redaction-fixture-value", "webhook-redaction-fixture-value"
    env = {"ADVISORY_RADAR_AUTH_TOKEN": a, "ADVISORY_RADAR_WEBHOOK_SECRET": h}
    rt = Runtime.build(cfg_path, env)
    create_app(rt, env)
    assert rt._redactor in LOG.filters and {a, h} <= set(rt._redactor.raw)
    rec = logging.LogRecord("advisory_radar", logging.WARNING, __file__, 1, "v %s %s", (a, h), None)
    rt._redactor.filter(rec)
    assert a not in rec.getMessage() and h not in rec.getMessage()
    rt.detach_redaction()
    bare = Runtime.from_config(load_config(cfg_path, env), environment=env)
    assert bare._redactor is None
    create_app(bare, env)
    assert bare._redactor in LOG.filters and {a, h} <= set(bare._redactor.raw)
    bare.detach_redaction()
    cfg = load_config(cfg_path, env)
    with TestClient(create_app(cfg, env)):
        assert sum(isinstance(f, RedactFilter) for f in LOG.filters) == 1
    assert not any(isinstance(f, RedactFilter) for f in LOG.filters)
    for _ in range(3):
        app = create_app(cfg, env)
        assert sum(isinstance(f, RedactFilter) for f in LOG.filters) == 1
        del app
        gc.collect()
    assert not any(isinstance(f, RedactFilter) for f in LOG.filters)
    app = create_app(cfg, env)
    app.state.detach_redaction()
    assert not any(isinstance(f, RedactFilter) for f in LOG.filters)


def test_web_pages_and_api_return_503_when_state_store_is_unavailable(tmp_path, monkeypatch, caplog):
    from advisory_radar.storage import StoreUnavailable
    from advisory_radar.web import _advisory_token

    advisory_path = f"/advisories/{_advisory_token('CVE-2026-1')}"

    secret = "https://hooks.example.net/TOP-SECRET-HOOK"
    webhook_secret = "webhook-bearer-secret-0123456789"
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        "sources:\n"
        "  - id: feed\n"
        "    type: rss\n"
        "    url: https://feeds.example.net/advisories.xml\n"
        "  - id: wh\n"
        "    type: webhook\n"
        "notifiers:\n"
        "  - id: hook\n"
        "    type: webhook\n"
        "    url: ${HOOK}\n"
        f"state_path: {tmp_path}/state.json\n"
    )
    environment = {
        "ADVISORY_RADAR_AUTH_TOKEN": TOKEN,
        "ADVISORY_RADAR_WEBHOOK_SECRET": webhook_secret,
        "ADVISORY_RADAR_INSECURE_COOKIES": "1",
        "HOOK": secret,
    }
    monkeypatch.setenv("ADVISORY_RADAR_INSECURE_COOKIES", "1")
    runtime = Runtime.build(cfg_path, environment)
    app = create_app(runtime, environment, run_pass=lambda **_: 0)
    client = TestClient(app, raise_server_exceptions=False)

    # Fresh install with no state file yet must not show a state-unavailable warning on /sources.
    csrf = signed_in(client, TOKEN)
    run_resp = client.post("/run", data={"csrf": csrf}, follow_redirects=False)
    assert run_resp.status_code == 303
    result_path = run_resp.headers["location"]
    assert result_path.startswith("/?result=")
    fresh_sources = client.get("/sources")
    assert fresh_sources.status_code == 200
    assert "State store is unavailable" not in fresh_sources.text

    for exc_factory in (
        lambda: SourceError(f"corrupt state referencing {secret}"),
        lambda: StoreUnavailable(f"cannot reach store using {secret}"),
    ):
        caplog.clear()
        store = runtime.cfg.store()

        def fail_load(factory=exc_factory):
            raise factory()

        monkeypatch.setattr(store, "load", fail_load)
        monkeypatch.setattr(type(runtime.cfg), "store", lambda self, s=store: s)

        with caplog.at_level(logging.WARNING, logger="advisory_radar"):
            for path in ("/", "/inbox", "/alerts", advisory_path, "/parked", "/runs"):
                response = client.get(path)
                assert response.status_code == 503, (path, response.status_code)
                assert "State unavailable" in response.text
                assert secret not in response.text
            api = client.get("/api/state")
            assert api.status_code == 503
            assert api.json()["error"] == "state store is unavailable"
            assert secret not in api.text
            webhook = client.post(
                "/webhooks/wh",
                json={"title": "Advisory"},
                headers={"Authorization": f"Bearer {webhook_secret}"},
            )
            assert webhook.status_code == 503
            assert webhook.headers["retry-after"] == "30"
            assert webhook.json() == {"error": "state store is unavailable"}
            assert secret not in webhook.text
            result_page = client.get(result_path)
            assert result_page.status_code == 200
            assert "The state document cannot be read:" in result_page.text
            assert secret not in result_page.text
            sources = client.get("/sources")
            assert sources.status_code == 200
            assert "State store is unavailable; source health could not be loaded." in sources.text
            assert secret not in sources.text
        assert "state unavailable:" in caplog.text
        assert secret not in caplog.text

        # Unauthenticated requests still redirect to /login before reading state.
        anon = TestClient(app, raise_server_exceptions=False)
        assert anon.get("/", follow_redirects=False).status_code == 303


def _quiet_window_for(epoch: int, *, active: bool) -> str:
    """A 2-hour local quiet window that either contains ``epoch`` or stays clear of it in any timezone."""
    local = datetime.fromtimestamp(epoch)
    start_hour = local.hour if active else (local.hour + 2) % 24
    end_hour = (start_hour + 2) % 24
    return f"{start_hour:02d}:00-{end_hour:02d}:00"


def _pending_age_metric(text: str) -> int:
    """Parse the label-free ``advisory_radar_pending_oldest_age_seconds`` gauge sample from ``/metrics``."""
    assert "# TYPE advisory_radar_pending_oldest_age_seconds gauge" in text
    matches = re.findall(r"^advisory_radar_pending_oldest_age_seconds (\d+)$", text, re.MULTILINE)
    assert len(matches) == 1, matches
    return int(matches[0])


def _pending_entry(tag: str, **extra) -> dict:
    return {
        "kind": "new",
        "tag": tag,
        "title": "T",
        "body": "b",
        "ids": ["CVE-2026-2"],
        "cves": [],
        "levels": {},
        "source": "s",
        "link": "",
        **extra,
    }


def _metrics_app(tmp_path: Path, *, quiet_hours: str = "", pending: list, now: list[float], ticker: Ticker):
    cfg_path = tmp_path / "config.yml"
    quiet_line = f"quiet_hours: '{quiet_hours}'\n" if quiet_hours else ""
    cfg_path.write_text(f"sources: []\nnotifiers: []\n{quiet_line}state_path: {tmp_path}/state.json\n")
    env = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}
    runtime = Runtime.build(cfg_path, env, clock=lambda: now[0])
    state = core.new_state()
    state["pending"] = pending
    state["runs"] = [{"at": int(now[0]), "sent": 0, "parked": 0, "pending": len(pending), "code": 0}]
    save_state(runtime.cfg.state_path, state)
    return TestClient(create_app(runtime, env, clock=lambda: now[0], monotonic=ticker)), runtime


def test_pending_oldest_age_grows_without_notifiers_while_readyz_stays_ok(tmp_path):
    """No enabled notifier leaves sendable messages queued; the gauge grows while passes stay healthy."""
    now = [float(NOW)]
    ticker = Ticker()
    client, runtime = _metrics_app(
        tmp_path,
        pending=[_pending_entry("warning", queued_at=NOW - 300)],
        now=now,
        ticker=ticker,
    )
    assert client.get("/readyz").status_code == 200
    assert _pending_age_metric(client.get("/metrics").text) == 300

    # Advance inside the readiness window (poll_interval defaults to 15m -> 2700 s threshold).
    now[0] = float(NOW + 1200)
    ticker.now += 10.0
    assert client.get("/readyz").status_code == 200
    assert _pending_age_metric(client.get("/metrics").text) == 1500

    # Unreadable state omits the gauge rather than reporting zero.
    runtime.cfg.state_path.write_text("{not json")
    ticker.now += 10.0
    unreadable = client.get("/metrics")
    assert unreadable.status_code == 200
    assert "advisory_radar_pending_oldest_age_seconds" not in unreadable.text


def test_pending_oldest_age_skips_quiet_hours_held_messages_and_counts_critical(tmp_path):
    """Held warnings stay at 0 during quiet hours, criticals still count, and full age appears once released."""
    now = [float(NOW)]
    ticker = Ticker()
    active_window = _quiet_window_for(NOW, active=True)
    client, runtime = _metrics_app(
        tmp_path,
        quiet_hours=active_window,
        pending=[_pending_entry("warning", queued_at=NOW - 7200)],
        now=now,
        ticker=ticker,
    )
    assert _pending_age_metric(client.get("/metrics").text) == 0

    state = load_state_document(runtime.cfg.state_path, core.STATE_SCHEMA, "state")
    assert state is not None
    state["pending"].append(_pending_entry("critical", queued_at=NOW - 900))
    save_state(runtime.cfg.state_path, state)
    ticker.now += 10.0
    assert _pending_age_metric(client.get("/metrics").text) == 900

    # Once quiet hours end (2 hours later), the held warning contributes its full age from queued_at.
    now[0] = float(NOW + 7200)
    ticker.now += 10.0
    assert _pending_age_metric(client.get("/metrics").text) == 14400


def test_pending_oldest_age_handles_empty_missing_unparseable_and_future_timestamps(tmp_path):
    """Empty queue and bad/future timestamps yield 0; a valid older first_attempt_at still counts."""
    now = [float(NOW)]
    ticker = Ticker()
    client, runtime = _metrics_app(tmp_path, pending=[], now=now, ticker=ticker)
    assert _pending_age_metric(client.get("/metrics").text) == 0

    state = load_state_document(runtime.cfg.state_path, core.STATE_SCHEMA, "state")
    assert state is not None
    state["pending"] = [
        "not-a-dict",
        _pending_entry("warning"),
        _pending_entry("warning", queued_at="not-a-timestamp"),
        _pending_entry("warning", queued_at=True),
        _pending_entry("warning", queued_at=NOW + 600),
        _pending_entry("warning", queued_at=0),
        _pending_entry("warning", queued_at=-10),
    ]
    save_state(runtime.cfg.state_path, state)
    ticker.now += 10.0
    assert _pending_age_metric(client.get("/metrics").text) == 0

    state["pending"].append(_pending_entry("warning", first_attempt_at=NOW - 450))
    save_state(runtime.cfg.state_path, state)
    ticker.now += 10.0
    assert _pending_age_metric(client.get("/metrics").text) == 450


def test_failed_inventory_write_logs_class_and_redacted_single_line_reason(tmp_path, monkeypatch, caplog):
    """A failed inventory write logs the exception class and redacted single-line reason without leaking secrets."""
    from advisory_radar import inventory

    secret = "https://hooks.example.net/INVENTORY-SECRET-VALUE"
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        "sources: []\n"
        "notifiers:\n"
        "  - id: hook\n"
        "    type: webhook\n"
        "    url: ${HOOK}\n"
        f"state_path: {tmp_path}/state.json\n"
    )
    environment = {
        "ADVISORY_RADAR_AUTH_TOKEN": TOKEN,
        "ADVISORY_RADAR_INSECURE_COOKIES": "1",
        "HOOK": secret,
    }
    monkeypatch.setenv("ADVISORY_RADAR_INSECURE_COOKIES", "1")
    runtime = Runtime.build(cfg_path, environment)
    try:
        assert any(isinstance(installed, RedactFilter) for installed in LOG.filters)
        save_state(runtime.cfg.state_path, core.new_state())
        client = TestClient(create_app(runtime, environment))
        csrf = signed_in(client, TOKEN)

        def fail_save(path, document):
            raise OSError(28, f"disk full\nforged-line\rwith {secret}")

        monkeypatch.setattr(inventory, "save", fail_save)
        document = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [
                    {
                        "type": "library",
                        "name": "parser-lib",
                        "version": "1.0.0",
                        "purl": "pkg:npm/parser-lib@1.0.0",
                    }
                ],
            }
        ).encode("utf-8")
        with caplog.at_level(logging.ERROR, logger="advisory_radar"):
            response = client.post(
                "/inventory/upload",
                data={"csrf": csrf},
                files={"file": ("sbom.cdx.json", document, "application/json")},
            )
        assert response.status_code == 500
        assert "could not be stored" in response.text
        assert "disk full" not in response.text
        assert secret not in response.text
        assert [record.levelno for record in caplog.records] == [logging.ERROR]
        record = caplog.records[0]
        assert record.exc_info is None
        message = record.getMessage()
        assert "the inventory could not be stored:" in message
        assert "OSError" in message
        assert "[redacted]" in message
        assert "\\nforged-line\\rwith" in message
        assert secret not in message
        assert "\n" not in message and "\r" not in message
    finally:
        runtime.detach_redaction()


def _make_store_client(tmp_path: Path, *, extra: str = "", clock: float = 1792600060, run_pass=None):
    cfg = tmp_path / "config.yml"
    cfg.write_text(f"sources: []\nnotifiers: []\nstate_path: {tmp_path}/state.json\n{extra}web:\n  port: 8080\n")
    env = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "ADVISORY_RADAR_INSECURE_COOKIES": "1"}
    runtime = Runtime.build(cfg, env, clock=lambda: clock)
    return TestClient(create_app(runtime, env, clock=lambda: clock, run_pass=run_pass)), runtime


def test_load_state_caches_unchanged_json_and_sqlite_stores(tmp_path, monkeypatch):
    from advisory_radar.storage import JsonStore, SqliteStore

    for store_cls, use_sqlite in ((JsonStore, False), (SqliteStore, True)):
        sub = tmp_path / store_cls.__name__
        sub.mkdir()
        extra = f"storage: sqlite:///{sub}/state.db\n" if use_sqlite else ""
        client, runtime = _make_store_client(sub, extra=extra)
        state = core.new_state()
        state["seen"]["CVE-2026-1"] = {"at": 1792600000, "outcome": "delivered"}
        runtime.cfg.store().save(state)
        reads: list[int] = []
        real_load = store_cls.load
        monkeypatch.setattr(store_cls, "load", lambda self, _r=real_load, _n=reads: (_n.append(1), _r(self))[1])
        signed_in(client, TOKEN)
        assert client.get("/").status_code == 200 and client.get("/alerts").status_code == 200
        assert len(reads) == 1


def test_load_state_invalidates_immediately_on_writes(tmp_path):
    def run_pass(lock_blocking: bool = False) -> int:
        store = runtime.cfg.store()
        with store.lock(blocking=lock_blocking):
            cur = store.load() or core.new_state()
            cur["seen"]["CVE-2026-RUN"] = {"at": 1792600010, "outcome": "delivered"}
            store.save(cur)
        return 0

    def pe(tag: str, cid: str, at: int) -> dict:
        return {"kind": "new", "tag": tag, "title": cid, "ids": [cid], "queued_at": at}

    client, runtime = _make_store_client(tmp_path, run_pass=run_pass)
    st = core.new_state()
    st["parked"].append(pe("critical", "CVE-2026-P1", 1792600000))
    runtime.cfg.store().save(st)
    csrf = signed_in(client, TOKEN)
    assert "CVE-2026-P1" in client.get("/parked").text
    assert client.post("/run", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert "CVE-2026-RUN" in client.get("/api/state").json()["seen"]
    rel = {"csrf": csrf, "digest": _parked_digest(st["parked"])}
    assert client.post("/parked/release", data=rel, follow_redirects=False).status_code == 303
    cur = client.get("/api/state").json()
    assert cur["parked"] == [] and len(cur["pending"]) == 1
    cur["parked"].append(pe("warning", "CVE-2026-P2", 1792600020))
    runtime.cfg.store().save(cur)
    assert "CVE-2026-P2" in client.get("/parked").text
    drop = {"csrf": csrf, "digest": _parked_digest(cur["parked"])}
    assert client.post("/parked/drop/confirm", data=drop, follow_redirects=False).status_code == 303
    assert client.get("/api/state").json()["parked"] == []
    ext = client.get("/api/state").json()
    ext["seen"]["CVE-2026-EXT"] = {"at": 1792600030, "outcome": "delivered"}
    save_state(runtime.cfg.state_path, ext)
    assert "CVE-2026-EXT" in client.get("/api/state").json()["seen"]


def test_load_state_bypasses_cache_without_stable_version_token(tmp_path, monkeypatch):
    class NoTokenStore:
        def __init__(self):
            self.doc, self.loads = core.new_state(), 0

        def __repr__(self) -> str:
            return "NoTokenStore()"

        def load(self):
            self.loads += 1
            return self.doc

    class NoneTokenStore(NoTokenStore):
        def version_token(self):
            return None

    class ShiftingTokenStore(NoTokenStore):
        def __init__(self):
            super().__init__()
            self.tokens = iter((1, 2, 1, 1))

        def version_token(self):
            return next(self.tokens)

    for store in (NoTokenStore(), NoneTokenStore(), ShiftingTokenStore()):
        client, runtime = _make_store_client(tmp_path)
        monkeypatch.setattr(type(runtime.cfg), "store", lambda _self, _s=store: _s)
        signed_in(client, TOKEN)
        if isinstance(store, ShiftingTokenStore):
            store.tokens = iter((1, 2, 1, 1))
        store.loads = 0
        assert client.get("/api/state").status_code == 200 and client.get("/api/state").status_code == 200
        assert store.loads == 2


def test_uncacheable_load_state_does_not_serialize_requests(tmp_path, monkeypatch):
    import threading

    entered, release, calls, codes = threading.Event(), threading.Event(), [], []
    lock = threading.Lock()

    class BlockingStore:
        def __repr__(self) -> str:
            return "BlockingStore()"

        def version_token(self):
            return None

        def load(self):
            with lock:
                n = len(calls)
                calls.append(1)
            if n == 0:
                entered.set()
                assert release.wait(timeout=5)
            return core.new_state()

    client, runtime = _make_store_client(tmp_path)
    cookie = client.post("/login", data={"token": TOKEN}, follow_redirects=False).cookies["advisory_radar_session"]
    client.cookies.set("advisory_radar_session", cookie)
    monkeypatch.setattr(type(runtime.cfg), "store", lambda _self: BlockingStore())
    worker = threading.Thread(target=lambda: codes.append(client.get("/api/state").status_code))
    worker.start()
    try:
        assert entered.wait(timeout=5)
        peer = TestClient(client.app)
        peer.cookies.set("advisory_radar_session", cookie)
        assert peer.get("/api/state").status_code == 200
    finally:
        release.set()
        worker.join(timeout=5)
    assert codes == [200] and len(calls) == 2


def test_get_routes_do_not_mutate_cached_state(tmp_path, monkeypatch):
    import copy

    from advisory_radar.storage import JsonStore
    from advisory_radar.web import _advisory_token

    now = 1792600060
    client, runtime = _make_store_client(tmp_path, clock=now)
    st = core.new_state()
    ev = dict(at=now - 60, kind="new", tag="critical", source_id="f", title="D", ids=["CVE-2026-10"])
    st["deliveries"] = {"e1": {**ev, "outcome": "delivered", "delivered_to": ["hook"]}}
    st["seen"]["CVE-2026-10"] = {"at": now - 60, "outcome": "delivered", "delivery": "e1"}
    st["pending"] = [{"kind": "new", "tag": "warning", "title": "Q", "ids": ["CVE-2026-11"], "queued_at": now - 30}]
    st["parked"] = [{"kind": "new", "tag": "critical", "title": "P", "ids": ["CVE-2026-12"], "queued_at": now - 20}]
    st["carry"] = {"f": [{"guid": "g1", "title": "C", "published": now - 10}]}
    st["runs"] = [{"at": now - 30, "finished_at": now - 20, "sent": 1, "parked": 1, "pending": 1, "code": 0}]
    st["source_health"] = {"f": {"ok": True, "at": now - 20, "ok_at": now - 20, "items": 2}}
    runtime.cfg.store().save(st)
    loaded: list[dict] = []
    real_load = JsonStore.load
    monkeypatch.setattr(JsonStore, "load", lambda self: (d := real_load(self), d and loaded.append(d))[0])
    signed_in(client, TOKEN)
    assert client.get("/").status_code == 200 and len(loaded) == 1
    snap = copy.deepcopy(loaded[0])
    tok = _advisory_token("CVE-2026-10")
    for route in ("/inbox", "/alerts", f"/advisories/{tok}", "/sources", "/parked", "/runs", "/api/state"):
        assert client.get(route).status_code == 200 and loaded[0] == snap, f"GET {route} mutated cached state"
    assert len(loaded) == 1


def test_dashboard_single_pass_counts_match_inbox_filters(tmp_path):
    from datetime import UTC

    now = int(datetime(2026, 10, 21, 4, 0, tzinfo=UTC).timestamp())
    today, h = "2026-10-21", datetime.fromtimestamp(now).hour
    extra = f"quiet_hours: '{(h - 1) % 24:02d}:00-{(h + 2) % 24:02d}:00'\n"
    client, runtime = _make_store_client(tmp_path, extra=extra, clock=float(now))

    def msg(kind: str, tag: str, ids: list[str], fresh: list[str] | None = None, parked_at: int | None = None) -> dict:
        e: dict = {"kind": kind, "tag": tag, "title": ids[0], "ids": ids, "queued_at": now - 120}
        if fresh is not None:
            e["fresh"] = fresh
        if parked_at is not None:
            e["parked_at"] = parked_at
        return e

    st = core.new_state()
    st["pending"] = [
        msg("new", "warning", ["CVE-2026-1"], ["CVE-2026-1"]),
        msg("new", "critical", ["CVE-2026-2", "CVE-2026-3"], ["CVE-2026-2"]),
        msg("new", "critical", ["CVE-2026-4"], ["CVE-2026-4"]),
    ]
    st["parked"] = [
        msg("new", "critical", ["CVE-2026-3"], ["CVE-2026-3"], now - 60),
        msg("escalation", "critical", ["CVE-2026-4"], None, now - 30),
    ]
    st["carry"] = {
        "f": [
            {"guid": "c1", "explicit": ["CVE-2026-5"], "title": "Carried", "published": now - 60},
            {"guid": "c2", "explicit": ["CVE-2026-3"], "title": "Mention", "published": now - 60},
        ]
    }
    st["seen"] = {
        "CVE-2026-6": {"at": now - 1800, "outcome": "delivered"},
        "CVE-2026-7": {"at": now - 86400, "outcome": "delivered"},
    }
    st["deliveries"] = {
        "e1": {"at": now - 1800, "kind": "escalation", "tag": "critical", "ids": ["CVE-2026-6"], "outcome": "delivered"}
    }
    runtime.cfg.store().save(st)
    signed_in(client, TOKEN)

    def ic(q: str) -> int:
        m = re.search(r"(\d+) advisory record\(s\)\.", client.get(f"/inbox?{q}").text)
        assert m is not None, q
        return int(m.group(1))

    dash = client.get("/").text
    tiles = (
        ("Undelivered criticals", ic("state=open&tag=critical"), 3),
        ("Held by quiet hours", ic("state=held"), 1),
        ("Parked", ic("state=parked"), 2),
        ("Awaiting classification", ic("state=carried"), 1),
    )
    for label, count, want in tiles:
        assert (
            count == want and f"<span class='stat-label'>{label}</span><span class='stat-value'>{count}</span>" in dash
        )
    pending_n, today_n = ic("state=pending"), ic(f"state=delivered&since={today}")
    assert f"{pending_n} <a class='small' href='/inbox?state=pending'>open the queue</a>" in dash
    assert f"{today_n} <a class='small' href='/inbox?state=delivered&amp;since={today}'>" in dash
    assert pending_n == 3 and today_n == 1


_UNPREFIXED_ATTR_RE = re.compile(r"\s(?:href|action|formaction)=['\"]/(?!/)(?!radar(?:/|['\"?#]))")
_CODE_OR_STYLE_RE = re.compile(r"<(style|code|pre)\b[^>]*>.*?</\1>", re.I | re.S)
_LITERAL_ATTR_RE = re.compile(r"""(?:href|action|formaction)=['"]/""")


def _root_path_app(tmp_path: Path, env: dict[str, str]):
    tmp_path.mkdir(parents=True, exist_ok=True)
    cfg = tmp_path / "config.yml"
    cfg.write_text(f"sources:\n  - id: wh\n    type: webhook\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    full_env = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN, "ADVISORY_RADAR_INSECURE_COOKIES": "1", **env}
    now = 1792600060
    runtime = Runtime.build(cfg, full_env, clock=lambda: float(now))
    st = core.new_state()
    st["seen"] = {f"CVE-2026-{i:03d}": {"at": now - i, "outcome": "delivered", "delivery": "e1"} for i in range(1, 55)}
    st["deliveries"] = {
        "e1": {"at": now - 60, "kind": "new", "tag": "critical", "ids": ["CVE-2026-001"], "outcome": "delivered"}
    }
    st["runs"] = [{"at": now - 30, "finished_at": now - 20, "sent": 1, "parked": 0, "pending": 0, "code": 0}]
    save_state(runtime.cfg.state_path, st)
    return create_app(runtime, full_env, clock=lambda: float(now))


def test_root_path_unset_preserves_html_byte_for_byte(tmp_path):
    from advisory_radar.web import _prefix_html

    assert _prefix_html("<a href='/alerts'>A</a>", "") == "<a href='/alerts'>A</a>"
    clients = [
        TestClient(_root_path_app(tmp_path / f"p{i}", env))
        for i, env in enumerate(({}, {"ADVISORY_RADAR_ROOT_PATH": ""}, {"ADVISORY_RADAR_ROOT_PATH": "/"}))
    ]
    pages = [c.get("/login").text for c in clients]
    assert pages[0] == pages[1] == pages[2]
    clients[0].post("/login", data={"token": TOKEN}, follow_redirects=False)
    assert "<code>/webhooks/&lt;id&gt;</code>" in clients[0].get("/config?add_source=webhook").text


@pytest.mark.parametrize("raw_prefix", ["/radar", "/radar/"])
def test_root_path_prefixes_ui_redirects_cookies_and_keeps_probes_open(tmp_path, raw_prefix):
    import asyncio

    from advisory_radar.web import _advisory_token

    app = _root_path_app(tmp_path, {"ADVISORY_RADAR_ROOT_PATH": raw_prefix})
    client = TestClient(app, root_path="/radar")
    unauth = client.get("/", follow_redirects=False)
    assert unauth.status_code == 303 and unauth.headers["location"] == "/radar/login"
    login_html = client.get("/login").text
    assert 'action="/radar/login"' in login_html and "href='/radar/'" in login_html
    assert not _UNPREFIXED_ATTR_RE.search(login_html)
    login = client.post("/login", data={"token": TOKEN}, follow_redirects=False)
    assert login.status_code == 303 and login.headers["location"] == "/radar/"
    assert "Path=/radar" in login.headers["set-cookie"]
    tok = _advisory_token("CVE-2026-001")
    assert client.get("/alerts", follow_redirects=False).status_code == 303
    csrf = ""
    for route in (
        "/",
        "/inbox",
        "/alerts",
        f"/advisories/{tok}",
        "/config",
        "/sources",
        "/watchlist",
        "/inventory",
        "/parked",
        "/runs",
        "/thresholds",
    ):
        body = client.get(f"/radar{route}", follow_redirects=False)
        assert body.status_code == 200 and not _UNPREFIXED_ATTR_RE.search(body.text), route
        for block in _CODE_OR_STYLE_RE.finditer(body.text):
            assert not _LITERAL_ATTR_RE.search(block.group(0)), route
        if route == "/alerts":
            assert f"href='/radar/advisories/{tok}'" in body.text and "href='/radar/alerts?" in body.text
        if route == "/config":
            assert "formaction='/radar/config/sources/probe'" in body.text
            csrf = CSRF_RE.search(body.text).group(1)
    assert "<code>/radar/webhooks/&lt;id&gt;</code>" in client.get("/radar/config?add_source=webhook").text
    probe_wh = client.post("/radar/config/sources/probe", data={"csrf": csrf, "id": "wh"})
    assert "<code>/radar/webhooks/wh</code>" in probe_wh.text
    logout = client.post("/radar/logout", data={"csrf": csrf}, follow_redirects=False)
    assert logout.status_code == 303 and logout.headers["location"] == "/radar/login"
    assert "Path=/radar" in logout.headers["set-cookie"] and "Max-Age=0" in logout.headers["set-cookie"]
    loopback = TestClient(app)

    async def asgi_status(path: str) -> int:
        status = 0

        async def send(msg):
            nonlocal status
            status = msg["status"] if msg["type"] == "http.response.start" else status

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "headers": [(b"host", b"127.0.0.1:8080")],
            "root_path": "/radar",
            "client": ("127.0.0.1", 1),
            "server": ("127.0.0.1", 8080),
        }

        async def recv():
            return {"type": "http.request", "body": b"", "more_body": False}

        await app(scope, recv, send)
        return status

    for probe in ("/healthz", "/readyz", "/metrics"):
        assert loopback.get(probe).status_code == 200
        assert asyncio.run(asgi_status(probe)) == 200 and asyncio.run(asgi_status(f"/radar{probe}")) == 200


def test_root_path_state_unavailable_json_and_retry_after(tmp_path, monkeypatch):
    from contextlib import contextmanager

    from advisory_radar.storage import JsonStore, StoreUnavailable

    env = {"ADVISORY_RADAR_ROOT_PATH": "/ops/radar", "ADVISORY_RADAR_WEBHOOK_SECRET": WEBHOOK_SECRET}
    client = TestClient(_root_path_app(tmp_path, env), root_path="/ops/radar")
    cookie = client.post("/login", data={"token": TOKEN}, follow_redirects=False).cookies["advisory_radar_session"]

    @contextmanager
    def broken_lock(_self, **_kwargs):
        raise StoreUnavailable("down")
        yield  # pragma: no cover

    monkeypatch.setattr(JsonStore, "load", lambda _self: (_ for _ in ()).throw(StoreUnavailable("down")))
    monkeypatch.setattr(JsonStore, "lock", broken_lock)
    for api_path in ("/api/state", "/ops/radar/api/state"):
        res = client.get(api_path, headers={"Cookie": f"advisory_radar_session={cookie}"})
        assert res.status_code == 503 and res.json()["error"] == "state store is unavailable", api_path
    for hook_path in ("/webhooks/wh", "/ops/radar/webhooks/wh"):
        res = client.post(hook_path, json={"title": "Advisory"}, headers=WEBHOOK_HEADERS)
        assert res.status_code == 503 and res.headers["retry-after"] == "30", hook_path
        assert res.json() == {"error": "state store is unavailable"}
