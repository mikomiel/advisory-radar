"""``advisory-radar healthcheck``: the one probe the image, the compose file and the quadlet all run.

The command exists because an inline ``python -c`` probe could not be written the same way in all three places: the
Quadlet generator dropped the closing quote of the one in the unit, so the container was unhealthy for good. These
tests run it against a real socket, because a stubbed transport would not notice a proxy, a timeout or a wrong path.

The probe reads ``web.port`` from YAML (expanding ``${NAME}``, ``${NAME:-default}``, and ``${NAME_FILE}`` on
``web.port`` only). It merges no settings overlay and validates no other setting.
"""

from __future__ import annotations

import contextlib
import logging
import socket
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import uvicorn

from advisory_radar import cli, settings
from advisory_radar.config import ConfigError, load_config, root_path
from advisory_radar.runtime import Runtime, read_config
from advisory_radar.web import create_app

NO_NOTIFIERS = "notifiers: []\n"


def write_config(directory: Path, port: int, notifiers: str = NO_NOTIFIERS, extra: str = "") -> Path:
    """A configuration whose web UI is on ``port``; ``extra`` is more top-level YAML, as whole lines."""
    path = directory / "config.yml"
    path.write_text(
        f"sources: []\n{notifiers}{extra}state_path: {directory}/state.json\nweb:\n  port: {port}\n",
        encoding="utf-8",
    )
    return path


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@contextlib.contextmanager
def answering(status: int = 200, body: bytes = b"ok") -> Iterator[tuple[int, list[tuple[str, dict[str, str]]]]]:
    """A loopback server that answers every GET with ``status``; yields its port and the requests it saw."""
    seen: list[tuple[str, dict[str, str]]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append((self.path, dict(self.headers)))
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # keep the test output quiet
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def probe(config: Path) -> int:
    # An empty environment: the probe needs no token and no secret, and must not read either.
    return cli.main(["--config", str(config), "healthcheck"], env={})


def assert_one_plain_error(caplog: pytest.LogCaptureFixture) -> None:
    """One log line that says why, and no traceback: the container runtime shows this text as the health output."""
    assert [record.levelno for record in caplog.records] == [logging.ERROR]
    assert caplog.records[0].exc_info is None


def test_a_200_from_healthz_exits_zero_and_sends_no_credential(tmp_path):
    with answering() as (port, seen):
        config = write_config(tmp_path, port)
        before = sorted(path.name for path in tmp_path.iterdir())
        assert probe(config) == 0
    assert [path for path, _ in seen] == ["/healthz"]
    assert not {name.lower() for name in seen[0][1]} & {"authorization", "cookie"}
    # The probe only reads: no state file, lock or overlay appears beside the configuration.
    assert sorted(path.name for path in tmp_path.iterdir()) == before


def test_the_config_path_comes_from_the_environment_when_no_flag_is_given(tmp_path, monkeypatch):
    """The image sets ADVISORY_RADAR_CONFIG and passes no --config, so the variable has to be live."""
    with answering() as (port, _):
        config = write_config(tmp_path, port)
        monkeypatch.setenv("ADVISORY_RADAR_CONFIG", str(config))
        assert cli._parser().parse_args(["run"]).config == config
        assert cli.main(["healthcheck"], env={}) == 0


@pytest.mark.parametrize("status", [404, 500, 503])
def test_any_answer_other_than_200_is_unhealthy(tmp_path, caplog, status):
    with answering(status) as (port, _):
        assert probe(write_config(tmp_path, port)) == 1
    assert_one_plain_error(caplog)
    assert str(status) in caplog.text


def test_a_refused_connection_is_unhealthy(tmp_path, caplog):
    assert probe(write_config(tmp_path, free_port())) == 1
    assert_one_plain_error(caplog)


def test_a_server_that_never_answers_is_unhealthy_within_the_timeout(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(cli, "HEALTHCHECK_TIMEOUT", 0.3)
    with socket.socket() as silent:
        silent.bind(("127.0.0.1", 0))
        silent.listen(1)  # the kernel completes the handshake; nothing ever reads or answers
        config = write_config(tmp_path, silent.getsockname()[1])
        started = time.monotonic()
        assert probe(config) == 1
    assert time.monotonic() - started < 5
    assert_one_plain_error(caplog)


def test_a_missing_configuration_is_unhealthy_without_a_traceback(tmp_path, caplog):
    assert probe(tmp_path / "absent.yml") == 1
    assert_one_plain_error(caplog)


@pytest.mark.parametrize("port", [0, 70000])
def test_a_port_the_configuration_would_refuse_is_unhealthy(tmp_path, caplog, port):
    assert probe(write_config(tmp_path, port)) == 1
    assert_one_plain_error(caplog)
    assert "web.port" in caplog.text


def test_an_unset_secret_reference_does_not_make_a_running_service_unhealthy(tmp_path):
    """The probe reads web.port only: a ${NAME} a notifier needs is the service's concern, not the probe's."""
    notifiers = "notifiers:\n  - id: discord\n    type: discord_webhook\n    url: ${DISCORD_WEBHOOK_URL}\n"
    with answering() as (port, _):
        assert probe(write_config(tmp_path, port, notifiers)) == 0


def test_a_value_the_overlay_replaces_does_not_need_its_reference_to_be_set(tmp_path):
    """The service merges the settings overlay before it expands, so the probe has to cope with the same two files.

    ``poll_interval: ${POLL_INTERVAL}`` with no such variable is a configuration the service starts with once the
    UI has saved a ``poll_interval``. A probe that read the YAML without the overlay judged the literal reference
    and refused it, so a service that was answering ``/healthz`` was reported unhealthy.
    """
    with answering() as (port, _):
        config = write_config(tmp_path, port, extra="poll_interval: ${POLL_INTERVAL}\n")
        settings.save_settings(settings.settings_path(tmp_path / "state.json"), {"poll_interval": "10m"}, now=1)
        # The premise: the service itself starts from exactly these two files, with nothing in its environment.
        assert read_config(config, {})[0].poll_interval_seconds == 600
        assert probe(config) == 0


def test_the_probe_opens_no_file_the_configuration_names(tmp_path, monkeypatch):
    """A ``${NAME_FILE}`` reference names a secret, and the probe has no use for it."""
    secret = tmp_path / "hook-url"
    secret.write_text("not-a-real-secret\n", encoding="utf-8")
    notifiers = "notifiers:\n  - id: hook\n    type: webhook\n    url: ${HOOK_URL_FILE}\n"
    opened: list[Path] = []
    real_read_text = Path.read_text

    def recording(self: Path, *args: object, **kwargs: object) -> str:
        opened.append(self)
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", recording)
    with answering() as (port, _):
        config = write_config(tmp_path, port, notifiers)
        assert cli.main(["--config", str(config), "healthcheck"], env={"HOOK_URL_FILE": str(secret)}) == 0
    assert secret not in opened


@pytest.mark.parametrize(
    "extra",
    [
        "poll_interval: not-an-interval\n",
        "language: xx\n",
        "storage: 42\n",
        "digest: maybe\n",
        "unknown_setting: 1\n",
    ],
)
def test_the_probe_judges_the_answer_and_not_the_settings_it_does_not_read(tmp_path, extra):
    """The service validates its configuration when it starts, and a service that did not start answers nothing.

    A probe that repeated that validation could only add false alarms, so what it does not read, it does not judge.
    """
    with answering() as (port, _):
        config = write_config(tmp_path, port, extra=extra)
        with pytest.raises(ConfigError):
            load_config(config, {})  # the premise: the service would refuse to start from this file
        assert probe(config) == 0


def write_web(directory: Path, web: str) -> Path:
    """A configuration that holds only the ``web`` block under test: YAML text as whole lines, or nothing."""
    path = directory / "config.yml"
    path.write_text(f"sources: []\nnotifiers: []\nstate_path: {directory}/state.json\n{web}", encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "web",
    [
        "",
        "web:\n",
        "web: {}\n",
        "web: []\n",
        "web:\n  host: 127.0.0.1\n",
        "web:\n  port: 1\n",
        "web:\n  port: 9090\n",
        "web:\n  port: '8080'\n",
        "web:\n  port: 65535\n",
    ],
)
def test_the_port_the_probe_asks_is_the_port_the_service_binds(tmp_path, web):
    """The probe cannot reuse the validator's reading of ``web.port`` without running all of the validation.

    So it carries the same rule, and this table holds the two together: a missing or empty ``web`` block is the
    default port, and a number is that number.
    """
    path = write_web(tmp_path, web)
    assert cli._web_port(path) == load_config(path, {}).web_port


@pytest.mark.parametrize(
    "web",
    [
        "web:\n  port: 0\n",
        "web:\n  port: 65536\n",
        "web:\n  port: -1\n",
        "web:\n  port: true\n",
        "web:\n  port: false\n",
        "web:\n  port: 8080.5\n",
        "web:\n  port:\n",
        "web: 3\n",
        "web: [8080]\n",
    ],
)
def test_a_web_block_the_service_would_refuse_is_refused_by_the_probe_too(tmp_path, web):
    path = write_web(tmp_path, web)
    with pytest.raises(ConfigError):
        load_config(path, {})
    with pytest.raises(ConfigError, match="web"):
        cli._web_port(path)


def test_a_port_ref_expands_on_web_port_only(tmp_path, monkeypatch):
    p = write_config(tmp_path, 8080, "notifiers:\n  - {id: h, type: webhook, url: '${UNSET}'}\n")
    p.write_text(p.read_text().replace("8080", "'${PORT:-8080}'"))
    monkeypatch.delenv("UNSET", raising=False)
    for val, want in ((None, 8080), ("9090", 9090)):
        monkeypatch.setenv("PORT", val) if val else monkeypatch.delenv("PORT", raising=False)
        assert cli._web_port(p) == load_config(p, {"UNSET": "u", **({"PORT": val} if val else {})}).web_port == want

    req = write_web(tmp_path, "web: {port: '${PORT}'}\n")
    monkeypatch.setenv("PORT", "secret-port")
    for fn in (cli._web_port, lambda q: load_config(q, {"PORT": "secret-port"})):
        with pytest.raises(ConfigError, match=r"web\.port") as caught:
            fn(req)
        assert "secret-port" not in str(caught.value)

    pf = tmp_path / "port-file"
    pf.write_text("9090\n")
    monkeypatch.setenv("PORT_FILE", str(pf))
    from_file = write_web(tmp_path, "web: {port: '${PORT_FILE}'}\n")
    assert cli._web_port(from_file) == load_config(from_file, {"PORT_FILE": str(pf)}).web_port == 9090


def test_healthcheck_main_uses_injected_env(tmp_path, monkeypatch):
    with answering() as (port, _):
        monkeypatch.setenv("PORT", str(free_port()))
        p_var = write_web(tmp_path, "web: {port: '${PORT}'}\n")
        assert cli.main(["--config", str(p_var), "healthcheck"], env={"PORT": str(port)}) == 0

        pf = tmp_path / "pf"
        pf.write_text(f"{port}\n")
        monkeypatch.delenv("PORT_FILE", raising=False)
        p_file = write_web(tmp_path, "web: {port: '${PORT_FILE}'}\n")
        assert cli.main(["--config", str(p_file), "healthcheck"], env={"PORT_FILE": str(pf)}) == 0


def test_the_overlay_cannot_carry_the_web_binding_so_the_yaml_is_the_only_place_to_look(tmp_path):
    """The probe never reads the overlay. That is complete only while the overlay cannot set ``web``.

    If this test fails, ``web`` has become an overlay key and ``cli._web_port`` has to learn where the overlay is.
    """
    config = write_config(tmp_path, 9090)
    with pytest.raises(ConfigError, match="unknown overlay keys"):
        load_config(config, {}, settings={"web": {"port": 9091}})


@pytest.mark.parametrize(
    "content", [b"\xff\xfe\x00\xc3(", b"", b"# only a comment\n", b"- not\n- a mapping\n", b"web: [unclosed\n"]
)
def test_a_configuration_that_is_not_a_readable_mapping_is_unhealthy_in_one_line(tmp_path, caplog, content):
    """Not UTF-8, empty, comments only, a list, or YAML that does not parse: one line of health output each.

    The service refuses every one of them as well, on the path it starts by (``read_config``), so none of them can be
    a running service that the probe reports as unhealthy.
    """
    path = tmp_path / "config.yml"
    path.write_bytes(content)
    with pytest.raises((ConfigError, UnicodeDecodeError)):
        read_config(path, {})
    assert probe(path) == 1
    assert_one_plain_error(caplog)
    assert "\n" not in caplog.text.strip()


def test_the_probe_ignores_proxy_settings(tmp_path, monkeypatch):
    """A proxy in the container environment must not carry a loopback request somewhere else."""
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{free_port()}")
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    with answering() as (port, seen):
        assert probe(write_config(tmp_path, port)) == 0
    assert [path for path, _ in seen] == ["/healthz"]


def test_the_probe_reaches_the_real_healthz_route(tmp_path):
    """The real app, over a real socket: a Host header or a middleware that refused the probe would show here."""
    env = {"ADVISORY_RADAR_AUTH_TOKEN": "probe-token-0123456789abcdef"}
    config = write_config(tmp_path, 8080)  # never bound: the server below takes an ephemeral port
    app = create_app(Runtime.build(config, env), env)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.started, "the application server did not start"
        port = server.servers[0].sockets[0].getsockname()[1]
        assert probe(write_config(tmp_path, port)) == 0
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def test_run_scheduler_logs_exception_class_frame_and_redacted_reason_and_continues(tmp_path, monkeypatch, caplog):
    """An unexpected pass failure logs its class, innermost frame and redacted single-line reason, then continues."""
    import inspect

    from advisory_radar.http import RedactFilter

    secret = "https://hooks.example.net/PASS-SECRET-VALUE"
    config = write_config(
        tmp_path,
        8080,
        notifiers="notifiers:\n  - id: hook\n    type: webhook\n    url: ${HOOK}\n",
    )
    runtime = Runtime.build(config, {"HOOK": secret})
    logger = logging.getLogger("advisory_radar")
    stopping = threading.Event()
    calls = 0
    raise_line: list[int] = []

    def boom() -> None:
        frame = inspect.currentframe()
        assert frame is not None
        raise_line.append(frame.f_lineno + 1)
        raise RuntimeError(f"boom\nforged-line\rwith {secret}")

    def fake_pass(cfg, sources, notifiers, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            boom()
        stopping.set()
        return 0

    monkeypatch.setattr(cli.pipeline, "run_pass", fake_pass)
    monkeypatch.setattr(cli, "_wait_for_next_pass", lambda rt, ev: None)
    try:
        assert any(isinstance(installed, RedactFilter) for installed in logger.filters)
        with caplog.at_level(logging.ERROR, logger="advisory_radar"):
            cli.run_scheduler(runtime, stopping)
        assert calls == 2
        assert [record.levelno for record in caplog.records] == [logging.ERROR]
        record = caplog.records[0]
        assert record.exc_info is None
        message = record.getMessage()
        assert "RuntimeError" in message
        assert f"test_healthcheck.py:{raise_line[0]}" in message
        assert "[redacted]" in message
        assert "\\nforged-line\\rwith" in message
        assert secret not in message
        assert "\n" not in message and "\r" not in message
    finally:
        runtime.detach_redaction()


def test_cli_log_lines_include_level_prefix(tmp_path):
    """The CLI logging format prefixes every application log line with its level."""
    import subprocess
    import sys

    absent = tmp_path / "absent.yml"
    script = (
        "import logging; from advisory_radar import cli; "
        f"cli.main(['--config', {str(absent)!r}, 'healthcheck'], env={{}}); "
        "logging.getLogger('advisory_radar').info('scheduler ready')"
    )
    completed = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)
    lines = completed.stderr.splitlines()
    assert len(lines) == 2, completed.stderr
    assert lines[0].startswith("advisory-radar: ERROR: "), lines[0]
    assert lines[1] == "advisory-radar: INFO: scheduler ready", lines[1]


def _write_watchlist(path: Path, *, product_id: str = "example-app") -> Path:
    import json

    path.write_text(
        json.dumps(
            {
                "schema": "security-watchlist.v1",
                "debian_source_packages": ["*"],
                "excluded_products": [],
                "products": [{"id": product_id, "aliases": ["Example App"], "domains": [], "metadata_only": False}],
            }
        ),
        encoding="utf-8",
    )
    return path


def _forbid_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*args: object, **kwargs: object) -> None:
        raise AssertionError("network access is forbidden during advisory-radar check")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(cli.urllib.request, "urlopen", blocked)


def test_check_valid_config_prints_summary_with_timezone_and_writes_nothing(tmp_path, monkeypatch, capsys):
    import os

    _forbid_network(monkeypatch)
    previous_tz = os.environ.get("TZ")
    os.environ["TZ"] = "UTC"
    if hasattr(time, "tzset"):
        time.tzset()
    try:
        sources = (
            "sources:\n"
            "  - id: feed-on\n"
            "    type: rss\n"
            "    url: https://feeds.example.net/advisories.xml\n"
            "  - id: feed-off\n"
            "    type: rss\n"
            "    url: https://feeds.example.net/disabled.xml\n"
            "    enabled: false\n"
        )
        notifiers = (
            "notifiers:\n"
            "  - id: hook-on\n"
            "    type: webhook\n"
            "    url: ${HOOK_URL}\n"
            "  - id: hook-off\n"
            "    type: webhook\n"
            "    url: ${UNUSED_HOOK_URL}\n"
            "    enabled: false\n"
        )
        extra = "poll_interval: 30m\npass_budget: 5m\nquiet_hours: 22:00-07:00\n"
        config = write_config(tmp_path, 8080, notifiers=notifiers, extra=extra).read_text(encoding="utf-8")
        config = config.replace("sources: []\n", sources)
        cfg_path = tmp_path / "config.yml"
        cfg_path.write_text(config, encoding="utf-8")
        settings.save_settings(settings.settings_path(tmp_path / "state.json"), {"digest": True}, now=1)
        before = sorted(path.name for path in tmp_path.iterdir())
        hook_secret = "https://hooks.example.net/check-secret-token"
        env = {
            "HOOK_URL": hook_secret,
            "ADVISORY_RADAR_AUTH_TOKEN": "auth-token-0123456789abcdef",
            "ADVISORY_RADAR_WEBHOOK_SECRET": "hook-token-0123456789abcdef",
            "ADVISORY_RADAR_FORWARDED_ALLOW_IPS": "192.0.2.10,2001:db8::/32",
        }

        def forbid_http(*args: object, **kwargs: object) -> tuple[int, dict[str, str], bytes]:
            raise AssertionError("http transport must not be called during check")

        logger = logging.getLogger("advisory_radar")
        filters_before = list(logger.filters)
        code = cli.main(["check", "--config", str(cfg_path)], env=env, http=forbid_http, clock=lambda: 1_700_000_000.0)
        captured = capsys.readouterr()

        assert code == 0
        assert f"ok: config valid ({cfg_path})" in captured.out
        assert "overlay revision: 1" in captured.out
        assert "storage backend: json" in captured.out
        assert "poll interval: 30m" in captured.out
        assert "pass budget: 5m" in captured.out
        assert "quiet hours: 22:00-07:00 (local timezone: " in captured.out
        assert "UTC+00:00" in captured.out
        assert "sources: 1/2 enabled" in captured.out
        assert "notifiers: 1/2 enabled" in captured.out
        assert "watchlist: default" in captured.out
        for secret in (hook_secret, env["ADVISORY_RADAR_AUTH_TOKEN"], env["ADVISORY_RADAR_WEBHOOK_SECRET"]):
            assert secret not in captured.out
            assert secret not in captured.err
        assert sorted(path.name for path in tmp_path.iterdir()) == before
        assert list(logger.filters) == filters_before
    finally:
        if previous_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = previous_tz
        if hasattr(time, "tzset"):
            time.tzset()


@pytest.mark.parametrize(
    ("storage_line", "expected_backend"),
    [
        ("", "json"),
        ("storage: sqlite:///{dir}/state.db\n", "sqlite"),
        ("storage: postgresql://radar:{password}@db.example/radar\n", "postgresql"),
    ],
)
def test_check_reports_storage_backend_without_leaking_url_or_creating_files(
    tmp_path, monkeypatch, capsys, storage_line, expected_backend
):
    _forbid_network(monkeypatch)
    password = "pg-super-secret-password-987654"
    extra = storage_line.format(dir=tmp_path, password=password)
    cfg_path = write_config(tmp_path, 8080, extra=extra)
    before = sorted(path.name for path in tmp_path.iterdir())

    code = cli.main(["--config", str(cfg_path), "check"], env={}, clock=lambda: 1_700_000_000.0)
    captured = capsys.readouterr()

    assert code == 0
    assert "overlay revision: 0" in captured.out
    assert f"storage backend: {expected_backend}" in captured.out
    assert "quiet hours: disabled (local timezone: " in captured.out
    assert password not in captured.out
    assert password not in captured.err
    assert "postgresql://" not in captured.out
    assert "sqlite:///" not in captured.out
    assert sorted(path.name for path in tmp_path.iterdir()) == before


def test_check_validates_configured_and_saved_watchlist(tmp_path, monkeypatch, capsys):
    _forbid_network(monkeypatch)
    saved = _write_watchlist(tmp_path / "watchlist.json", product_id="saved-app")
    cfg_path = write_config(tmp_path, 8080)
    assert cli.main(["--config", str(cfg_path), "check"], env={}, clock=lambda: 1_700_000_000.0) == 0
    assert "watchlist: saved (1 product(s))" in capsys.readouterr().out

    saved.unlink()
    custom = _write_watchlist(tmp_path / "custom-scope.json", product_id="custom-app")
    cfg_path = write_config(tmp_path, 8080, extra=f"watchlist: {custom}\n")
    assert cli.main(["--config", str(cfg_path), "check"], env={}, clock=lambda: 1_700_000_000.0) == 0
    assert "watchlist: configured (1 product(s))" in capsys.readouterr().out


def test_check_never_prints_secrets_from_yaml_file_db_or_env(tmp_path, monkeypatch, capsys):
    _forbid_network(monkeypatch)
    yaml_secret = "https://hooks.example.net/YAML-VAR-SECRET-VALUE"
    file_secret = "https://hooks.example.net/FILE-VAR-SECRET-VALUE"
    db_secret = "db-password-SECRET-VALUE"
    auth_token = "auth-token-SECRET-VALUE-0123456789"
    webhook_secret = "webhook-secret-SECRET-VALUE-0123456789"
    secret_file = tmp_path / "hook-file-secret"
    secret_file.write_text(file_secret + "\n", encoding="utf-8")
    notifiers = (
        "notifiers:\n"
        "  - id: from-env\n"
        "    type: webhook\n"
        "    url: ${HOOK_ENV}\n"
        "  - id: from-file\n"
        "    type: webhook\n"
        "    url: ${HOOK_FILE}\n"
    )
    extra = f"storage: postgresql://radar:{db_secret}@db.example/radar\n"
    cfg_path = write_config(tmp_path, 8080, notifiers=notifiers, extra=extra)
    env = {
        "HOOK_ENV": yaml_secret,
        "HOOK_FILE": str(secret_file),
        "ADVISORY_RADAR_AUTH_TOKEN": auth_token,
        "ADVISORY_RADAR_WEBHOOK_SECRET": webhook_secret,
    }

    code = cli.main(["--config", str(cfg_path), "check"], env=env, clock=lambda: 1_700_000_000.0)
    captured = capsys.readouterr()

    assert code == 0
    combined = captured.out + captured.err
    for secret in (yaml_secret, file_secret, db_secret, auth_token, webhook_secret):
        assert secret not in combined


@pytest.mark.parametrize(
    "case",
    [
        "invalid_yaml",
        "broken_overlay",
        "missing_env_var",
        "unreadable_env_file",
        "invalid_configured_watchlist",
        "invalid_saved_watchlist",
        "bad_forwarded_ips_wildcard",
        "bad_forwarded_ips_syntax",
        "short_auth_token",
        "conflicting_auth_token",
        "short_webhook_secret",
        "conflicting_webhook_secret",
    ],
)
def test_check_rejects_invalid_inputs_with_exit_one_and_no_secret_leak(tmp_path, monkeypatch, caplog, case):
    _forbid_network(monkeypatch)
    notifiers = NO_NOTIFIERS
    extra = ""
    env: dict[str, str] = {}
    leaked_markers: list[str] = []

    if case == "invalid_yaml":
        cfg_path = tmp_path / "config.yml"
        cfg_path.write_text("sources: [unclosed\n", encoding="utf-8")
    else:
        if case == "broken_overlay":
            (tmp_path / "settings.json").write_text("{not-json", encoding="utf-8")
        elif case == "missing_env_var":
            notifiers = "notifiers:\n  - id: hook\n    type: webhook\n    url: ${MISSING_HOOK_URL}\n"
        elif case == "unreadable_env_file":
            notifiers = "notifiers:\n  - id: hook\n    type: webhook\n    url: ${HOOK_URL_FILE}\n"
            missing_file = tmp_path / "secret-dir-marker" / "absent"
            env["HOOK_URL_FILE"] = str(missing_file)
            leaked_markers.append(str(missing_file))
        elif case == "invalid_configured_watchlist":
            bad_wl = tmp_path / "bad.json"
            bad_wl.write_text('{"schema": "wrong"}', encoding="utf-8")
            extra = f"watchlist: {bad_wl}\n"
        elif case == "invalid_saved_watchlist":
            (tmp_path / "watchlist.json").write_text('{"schema": "wrong"}', encoding="utf-8")
        elif case == "bad_forwarded_ips_wildcard":
            env["ADVISORY_RADAR_FORWARDED_ALLOW_IPS"] = "*"
        elif case == "bad_forwarded_ips_syntax":
            env["ADVISORY_RADAR_FORWARDED_ALLOW_IPS"] = "not-an-ip"
        elif case == "short_auth_token":
            env["ADVISORY_RADAR_AUTH_TOKEN"] = "too-short-auth"
            leaked_markers.append("too-short-auth")
        elif case == "conflicting_auth_token":
            token_file = tmp_path / "auth-token"
            token_file.write_text("a" * 32, encoding="utf-8")
            env["ADVISORY_RADAR_AUTH_TOKEN"] = "b" * 32
            env["ADVISORY_RADAR_AUTH_TOKEN_FILE"] = str(token_file)
            leaked_markers.extend(["b" * 32, str(token_file)])
        elif case == "short_webhook_secret":
            env["ADVISORY_RADAR_WEBHOOK_SECRET"] = "too-short-hook"
            leaked_markers.append("too-short-hook")
        elif case == "conflicting_webhook_secret":
            hook_file = tmp_path / "hook-secret"
            hook_file.write_text("c" * 32, encoding="utf-8")
            env["ADVISORY_RADAR_WEBHOOK_SECRET"] = "d" * 32
            env["ADVISORY_RADAR_WEBHOOK_SECRET_FILE"] = str(hook_file)
            leaked_markers.extend(["d" * 32, str(hook_file)])
        cfg_path = write_config(tmp_path, 8080, notifiers=notifiers, extra=extra)

    logger = logging.getLogger("advisory_radar")
    filters_before = list(logger.filters)
    with caplog.at_level(logging.ERROR, logger="advisory_radar"):
        code = cli.main(["--config", str(cfg_path), "check"], env=env, clock=lambda: 1_700_000_000.0)

    assert code == 1
    assert_one_plain_error(caplog)
    for marker in leaked_markers:
        assert marker not in caplog.text
    assert not (tmp_path / "state.json").exists()
    assert not (tmp_path / "state.db").exists()
    assert list(logger.filters) == filters_before


def test_test_notify_uses_shared_delivery_test_entry(tmp_path, monkeypatch):
    cfg_path = write_config(
        tmp_path,
        8080,
        notifiers="notifiers:\n  - id: hook\n    type: webhook\n    url: ${HOOK_URL}\n",
        extra="language: en\n",
    )
    sentinel = {
        "kind": "test",
        "tag": "warning",
        "title": "shared-test-title",
        "body": "shared-test-body",
        "ids": ["TEST"],
        "cves": [],
        "levels": {},
        "source": "advisory-radar",
        "link": "",
    }
    called_with: list[str] = []
    sent: list[dict] = []

    def fake_entry(language: str) -> dict:
        called_with.append(language)
        return sentinel

    def fake_http(method: str, url: str, headers: object, body: bytes | None) -> tuple[int, dict[str, str], bytes]:
        import json

        sent.append(json.loads(body.decode("utf-8")) if body else {})
        return 200, {}, b""

    monkeypatch.setattr(cli.notifiers, "delivery_test_entry", fake_entry)
    code = cli.main(
        ["--config", str(cfg_path), "test-notify"],
        env={"HOOK_URL": "https://hooks.example.net/test"},
        http=fake_http,
    )

    assert code == 0
    assert called_with == ["en"]
    assert sent and sent[0]["title"] == "shared-test-title"


@pytest.mark.parametrize(
    ("apprise_status", "expected_status", "expected_code"),
    [(204, 0, 1), (200, 200, 0), (503, 503, 1), (None, 0, 1)],
)
def test_test_notify_attempts_remaining_notifiers(tmp_path, caplog, apprise_status, expected_status, expected_code):
    cfg_path = write_config(
        tmp_path,
        8080,
        notifiers=(
            "notifiers:\n  - id: apprise\n    type: apprise\n    url: ${APPRISE_URL}\n"
            "    key: ${APPRISE_KEY}\n    password: ${APPRISE_PASSWORD}\n"
            "  - id: later\n    type: discord_webhook\n    url: ${LATER_URL}\n"
        ),
    )
    env = {
        "APPRISE_URL": "https://apprise.example.net",
        "APPRISE_KEY": "fixture-key",
        "APPRISE_PASSWORD": "fixture-password",
        "LATER_URL": "https://discord.example.net/hook",
    }
    sent = []

    def fake_http(method, url, headers, body):
        if url.startswith(env["APPRISE_URL"]):
            sent.append("apprise")
            if apprise_status is None:
                raise RuntimeError(f"synthetic transport failure: {env['APPRISE_PASSWORD']}")
            return apprise_status, {}, b""
        assert url == env["LATER_URL"]
        sent.append("later")
        return 204, {}, b""

    with caplog.at_level(logging.INFO, logger="advisory_radar"):
        code = cli.main(["--config", str(cfg_path), "test-notify"], env=env, http=fake_http)

    assert code == expected_code
    assert sent == ["apprise", "later"]
    assert f"test-notify: apprise={expected_status}, later=204" in caplog.text
    if apprise_status == 204:
        assert "notifier apprise raised RuntimeError" in caplog.text
        assert "HTTP 204" in caplog.text
    if apprise_status is None:
        assert "synthetic transport failure: [redacted]" in caplog.text
    assert not any(value in caplog.text for value in env.values())


def test_test_notify_no_notifiers_returns_failure(tmp_path):
    cfg_path = write_config(tmp_path, 8080)

    def never_send(*args):
        pytest.fail("empty notifier list must not send")

    assert cli.main(["--config", str(cfg_path), "test-notify"], env={}, http=never_send) == 1


_RP, _AT = "ADVISORY_RADAR_ROOT_PATH", "ADVISORY_RADAR_AUTH_TOKEN"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(None, ""), ("", ""), ("/", ""), ("/radar", "/radar"), ("/radar/", "/radar"), ("/ops/radar/", "/ops/radar")],
)
def test_root_path_valid_values(raw, expected):
    assert root_path({} if raw is None else {_RP: raw}) == expected


_BAD_ROOTS = (
    ["radar", "https://evil.example", "/radar?x=1", "/radar#x", "/../x", "/./x", "/radar/.", "//evil.example"]
    + ["/radar//x", "/radar x", "/radar:80", "\\radar", "/radar\\x", "/radar\x00x", "/rad\u00e4r"]
    + ["/api", "/config", "/openapi.json", "/reload", "/webhooks", "/api/v1"]
)


@pytest.mark.parametrize("raw", _BAD_ROOTS)
def test_root_path_rejects_invalid(raw):
    with pytest.raises(ConfigError) as ei:
        root_path({_RP: raw})
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in raw):
        assert raw not in str(ei.value)


def test_check_validates_root_path(tmp_path, monkeypatch, caplog):
    _forbid_network(monkeypatch)
    cfg = write_config(tmp_path, 8080)
    assert cli.main(["--config", str(cfg), "check"], env={_RP: "/ops/radar/"}) == 0
    for bad in ("/radar?x=1", "/radar\x00x"):
        caplog.clear()
        with caplog.at_level(logging.ERROR, logger="advisory_radar"):
            assert cli.main(["--config", str(cfg), "check"], env={_RP: bad}) == 1
        assert_one_plain_error(caplog)
        assert "\x00" not in caplog.text


@pytest.mark.parametrize(("raw", "exp"), [("", ""), ("/", ""), ("/radar/", "/radar"), ("/ops/radar/", "/ops/radar")])
def test_run_passes_root_path(tmp_path, monkeypatch, raw, exp):
    started: dict[str, object] = {}
    monkeypatch.setattr(cli, "install_sighup", lambda _rt: False)
    monkeypatch.setattr(cli.pipeline, "run_pass", lambda *_a, **_kw: 0)
    monkeypatch.setattr(uvicorn, "run", lambda _app, **kw: started.update(kw))
    assert cli.main(["--config", str(write_config(tmp_path, 8080)), "run"], env={_AT: "a" * 32, _RP: raw}) == 0
    assert started["root_path"] == exp


def test_run_rejects_bad_root_path(tmp_path, monkeypatch, caplog):
    called: list[str] = []
    monkeypatch.setattr(cli.pipeline, "run_pass", lambda *_a, **_kw: called.append("pass"))
    monkeypatch.setattr(uvicorn, "run", lambda *_a, **_kw: called.append("uvicorn"))
    env = {_AT: "a" * 32, _RP: "/radar?x=1"}
    with caplog.at_level(logging.ERROR, logger="advisory_radar"):
        assert cli.main(["--config", str(write_config(tmp_path, 8080)), "run"], env=env) == 1
    assert not called
    assert_one_plain_error(caplog)
