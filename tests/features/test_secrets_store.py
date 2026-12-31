"""Stored notifier credentials: ``secrets.json``, the marker in the overlay, and what a missing value does.

The rule every test here serves: a stored value goes only to the destination it was entered for, and a value that
cannot be used stops one channel, never the program and never a message.
"""

from __future__ import annotations

import base64
import errno
import json
import logging
import stat
import subprocess
import sys
import threading
import urllib.parse

import pytest
import yaml

from advisory_radar import cli, core, http, secrets_store, settings, state
from advisory_radar.catalogue import NOTIFIER_SPECS
from advisory_radar.config import STORED_SECRET_MARKER as MARKER
from advisory_radar.config import ConfigError, load_config
from advisory_radar.http import RedactFilter
from advisory_radar.notifiers import NOTIFIER_BUILDERS, NtfyNotifier, UnavailableNotifier
from advisory_radar.runtime import Runtime
from advisory_radar.secrets_store import DESTINATION_KEYS, clean_value, read_records
from advisory_radar.settings import StaleSettings, save_settings
from test_config_forms import Page, confirm, notifier_rows

NOW = 1792600000
OLD, NEW = "placeholder-old-value", "placeholder/new+value"
LOG = logging.getLogger("advisory_radar")
NTFY = {"id": "phone", "type": "ntfy", "url": "https://ntfy.example.com", "topic": "ops"}

#: One overlay entry per type with every credential stored, and the values entered for it.
STORED = {
    "apprise": (
        {"url": MARKER, "key": MARKER, "password": MARKER},
        {"url": "https://apprise.example.com", "key": "placeholder-key", "password": OLD},
    ),
    "discord_webhook": ({"url": MARKER}, {"url": "https://discord.example.com/placeholder"}),
    "webhook": ({"url": MARKER, "secret": MARKER}, {"url": "https://hooks.example.com/placeholder", "secret": OLD}),
    "matrix_webhook": ({"url": MARKER}, {"url": "https://matrix.example.com/placeholder"}),
    "matrix": (
        {"url": MARKER, "token": MARKER, "room": "!room:example.org"},
        {"url": "https://matrix.example.com", "token": OLD},
    ),
    "ntfy": (
        {"url": MARKER, "topic": "ops", "username": "radar", "password": MARKER},
        {"url": "https://ntfy.example.com", "password": OLD},
    ),
    "gotify": ({"url": MARKER, "token": MARKER}, {"url": "https://gotify.example.com", "token": OLD}),
    "pushover": ({"token": MARKER, "key": MARKER}, {"token": OLD, "key": "placeholder-user"}),
    "slack_webhook": ({"url": MARKER}, {"url": "https://slack.example.com/placeholder"}),
    "smtp": (
        {
            "host": "mail.example.com",
            "port": 587,
            "from": "radar@example.com",
            "to": "ops@example.com",
            "username": "radar",
            "password": MARKER,
            "use_tls": True,
        },
        {"password": OLD},
    ),
}


@pytest.fixture(autouse=True)
def _detach_log_redaction():
    yield
    for installed in list(LOG.filters):
        if isinstance(installed, RedactFilter):
            LOG.removeFilter(installed)


class Radar:
    """A YAML file and the two documents beside its state file, driven through the real loader."""

    def __init__(self, tmp_path, **yaml_keys) -> None:
        self.config = tmp_path / "config.yml"
        self.config.write_text(
            yaml.safe_dump({"sources": [], "notifiers": [], "state_path": str(tmp_path / "state.json"), **yaml_keys})
        )
        self.settings = tmp_path / "settings.json"
        self.secrets = tmp_path / "secrets.json"
        self.requests: list[tuple] = []

    def save(self, notifiers: list[dict], secrets: dict | None = None, **options) -> dict:
        overlay = {"notifiers": notifiers, **options.pop("overlay", {})}
        return save_settings(self.settings, overlay, now=NOW, secrets=secrets, **options)

    def edit(self, change) -> None:
        """Change the stored overlay the way a person with an editor would."""
        document = json.loads(self.settings.read_text())
        change(document["settings"]["notifiers"][0])
        self.settings.write_text(json.dumps(document))

    def runtime(self, **env: str) -> Runtime:
        return Runtime.build(self.config, env, clock=lambda: float(NOW))

    def http(self, method, url, headers, body):
        self.requests.append((method, url, headers, body))
        return 200, {}, b'{"status": 1}'


def entry(**extra) -> dict:
    return {"kind": "advisory", "tag": "critical", "title": "T", "body": "B", "ids": ["CVE-2099-0001"], **extra}


@pytest.fixture
def radar(tmp_path) -> Radar:
    return Radar(tmp_path)


@pytest.fixture
def no_smtp(monkeypatch):
    """Any SMTP connection is a failure: a missing password must stop the send before the host is dialled."""

    def refuse(*args, **kwargs):
        raise AssertionError("an SMTP connection was opened")

    monkeypatch.setattr("smtplib.SMTP", refuse)
    monkeypatch.setattr("smtplib.SMTP_SSL", refuse)


# --- the file ---------------------------------------------------------------------------------


def test_the_file_holds_the_value_with_mode_0600_and_the_overlay_only_the_marker(radar):
    radar.save([{**NTFY, "url": MARKER, "token": MARKER}], {"phone": {"url": "https://n.example.com", "token": OLD}})
    assert stat.S_IMODE(radar.secrets.stat().st_mode) == 0o600
    radar.secrets.chmod(0o644)
    radar.save([{**NTFY, "url": MARKER, "token": MARKER}], {"phone": {"token": NEW}})
    assert stat.S_IMODE(radar.secrets.stat().st_mode) == 0o600
    assert json.loads(radar.secrets.read_text()) == {
        "schema": "advisory-radar-secrets.v1",
        "notifiers": {
            "phone": {
                "type": "ntfy",
                "dest": {"url": MARKER},
                "values": {"url": "https://n.example.com", "token": NEW},
                "set_at": NOW,
                "revision": 2,
            }
        },
    }
    assert NEW not in radar.settings.read_text() and "n.example.com" not in radar.settings.read_text()


def test_a_save_without_stored_secrets_creates_no_file(radar):
    radar.save([])
    assert not radar.secrets.exists()


@pytest.mark.parametrize(
    "value",
    [
        "short",
        "x" * 4097,
        "line\nbreak-value",
        "tab\tinside-value",
        "nul\x00inside-value",
        "      %      ",
        None,
        MARKER,
    ],
)
def test_an_unusable_value_is_refused_without_being_echoed(radar, value):
    with pytest.raises(ConfigError) as caught:
        radar.save([{**NTFY, "url": "${U}", "token": MARKER}], {"phone": {"token": value}})
    assert value is None or value == MARKER or value.strip() not in str(caught.value)
    assert not radar.secrets.exists() and not radar.settings.exists()


def test_outer_whitespace_is_dropped_and_inner_spaces_stay():
    assert clean_value("smtp", "password", "  two words here \n") == "two words here"


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.example.com/placeholder",
        "ftp://hooks.example.com",
        "https://",
        "https://127.0.0.1/hook",
        "https://127.1/hook",
        "https://127.0.0.1./hook",
        "https://127.0.0.1%2e/hook",
        "https://\u2460\u2461\u2466.0.0.1/hook",
        "https://hooks.example.com:abc/hook",
        "https://user:placeholder@hooks.example.com/hook",
        "https://hooks.example.com\\@other.example.com/hook",
        "https://hooks.example.com:99999/hook",
        "https://localhost/hook",
        "https://ntfy.localhost/hook",
        "https://ntfy/hook",
        "https://ntfy.home.arpa/hook",
        "https://home.arpa./hook",
        "https://[fd00::1]/hook",
        "https://[::1]/hook",
        "https://169.254.1.1/hook",
        "https://[broken",
        "https://hooks.example.com/two words",
    ],
)
def test_a_stored_url_must_be_public_https(url):
    with pytest.raises(ConfigError):
        clean_value("webhook", "url", url)


@pytest.mark.parametrize("url", ["https://hooks.example.com./x", "https://[2606:4700::1]/x"])
def test_a_public_name_or_address_is_kept(url):
    assert clean_value("webhook", "url", url) == url


def test_a_value_that_its_channel_cannot_send_is_refused():
    password = "p\u0142aceholder-value"
    assert clean_value("ntfy", "password", password) == password
    ntfy = NtfyNotifier("n", "https://ntfy.example.com", "t", username="radar", password=password)
    assert ntfy._authorization.startswith("Basic ")
    for kind, key in (("smtp", "password"), ("ntfy", "token"), ("matrix", "token")):
        with pytest.raises(ConfigError, match="ASCII"):
            clean_value(kind, key, password)


def test_no_host_is_resolved_when_a_url_is_checked(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: pytest.fail("a DNS lookup was made"))
    assert clean_value("webhook", "url", "https://hooks.example.com/placeholder")


def good_document() -> dict:
    record = {"type": "ntfy", "dest": {"url": "${U}"}, "values": {"token": OLD}, "set_at": NOW, "revision": 1}
    return {"schema": "advisory-radar-secrets.v1", "notifiers": {"phone": record}}


def damage(change):
    document = good_document()
    change(document, document["notifiers"]["phone"])
    return json.dumps(document).encode()


DAMAGED = {
    "not json": b"{" + OLD.encode(),
    "not utf-8": b'"\xff\xfe"',
    "nested": b"[" * 100_000,
    "a list": b"[]",
    "oversize": b" " * (64 * 1024 + 1),
    "schema": damage(lambda d, r: d.update(schema="advisory-radar-secrets.v2")),
    "extra key": damage(lambda d, r: d.update(note="x")),
    "extra record key": damage(lambda d, r: r.update(note="x")),
    "unknown type": damage(lambda d, r: r.update(type="pager")),
    "list type": damage(lambda d, r: r.update(type=[])),
    "foreign dest": damage(lambda d, r: r["dest"].update(host="x")),
    "nested dest": damage(lambda d, r: r["dest"].update(url=["x"])),
    "foreign value": damage(lambda d, r: r["values"].update(secret=OLD)),
    "short value": damage(lambda d, r: r["values"].update(token="short")),
    "padded value": damage(lambda d, r: r["values"].update(token=f" {OLD}")),
    "no values": damage(lambda d, r: r.update(values={})),
    "set_at": damage(lambda d, r: r.update(set_at=True)),
    "revision": damage(lambda d, r: r.update(revision="1")),
    "http url": damage(lambda d, r: r["values"].update(url="http://ntfy.example.com")),
}


@pytest.mark.parametrize("content", DAMAGED.values(), ids=DAMAGED)
def test_a_damaged_file_is_reported_and_holds_no_values(radar, caplog, content):
    radar.save([{**NTFY, "url": MARKER}], {"phone": {"url": "https://n.example.com/placeholder"}})
    radar.secrets.write_bytes(content)
    runtime = radar.runtime()
    assert isinstance(runtime.notifiers[0], UnavailableNotifier)
    assert "secrets.json" in runtime.cfg.missing_secrets["phone"]
    assert "stored secrets are treated as missing" in caplog.text and OLD not in caplog.text
    # No save replaces the file: what it holds is not known to be this program's.
    radar.save([{**NTFY, "url": MARKER}])
    assert radar.secrets.read_bytes() == content
    entered = {"phone": {"url": "https://n.example.com/placeholder"}}
    before = radar.settings.read_bytes()
    with pytest.raises(ConfigError, match="move that file away"):
        radar.save([{**NTFY, "url": MARKER}], entered)
    assert (radar.secrets.read_bytes(), radar.settings.read_bytes()) == (content, before)
    radar.secrets.unlink()
    radar.save([{**NTFY, "url": MARKER}], entered)
    assert radar.runtime().cfg.missing_secrets == {}


def test_the_unchanged_document_is_valid(tmp_path):
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps(good_document()))
    assert read_records(path) == (good_document()["notifiers"], "")


def test_a_link_is_reported_and_kept(radar, tmp_path):
    target = tmp_path / "elsewhere.json"
    radar.secrets.symlink_to(target)
    for _ in range(2):  # the target is missing, then there
        assert read_records(radar.secrets) == ({}, "secrets.json is not a regular file")
        with pytest.raises(ConfigError, match="move that file away"):
            radar.save([{**NTFY, "url": MARKER}], {"phone": {"url": "https://n.example.com/placeholder"}})
        assert radar.secrets.is_symlink()
        target.write_text(json.dumps(good_document()))


def test_a_watchlist_may_not_be_the_secrets_file(tmp_path):
    path = tmp_path / "config.yml"
    (tmp_path / "link").symlink_to(tmp_path)
    for name in ("secrets.json", "link/secrets.json"):
        document = {"state_path": str(tmp_path / "state.json"), "watchlist": str(tmp_path / name)}
        path.write_text(json.dumps(document))
        with pytest.raises(ConfigError, match="watchlist must not be secrets.json"):
            load_config(path, {})


def test_something_other_than_a_file_is_reported(radar):
    radar.secrets.mkdir()
    assert read_records(radar.secrets) == ({}, "secrets.json is not a regular file")


def test_a_file_over_the_limit_is_never_written(radar):
    notifiers = [{**NTFY, "id": f"n{i}", "url": "${U}", "token": MARKER} for i in range(17)]
    with pytest.raises(ConfigError, match="larger than"):
        radar.save(notifiers, {item["id"]: {"token": "x" * 4096} for item in notifiers})
    assert not radar.secrets.exists() and not radar.settings.exists()


def test_an_overlay_over_its_own_limit_leaves_both_files_alone(radar):
    with pytest.raises(ConfigError, match="more than"):
        radar.save(
            [{**NTFY, "url": "${U}", "token": MARKER}],
            {"phone": {"token": OLD}},
            overlay={"hidden_source_hosts": ["x" * 70_000]},
        )
    assert not radar.secrets.exists() and not radar.settings.exists()


@pytest.mark.parametrize("key", ["state_path", "storage"])
def test_the_state_document_cannot_take_the_files_name(tmp_path, key):
    path = tmp_path / "secrets.json"
    radar = Radar(tmp_path, **{key: str(path) if key == "state_path" else f"sqlite:///{path}"})
    with pytest.raises(ConfigError, match="stored secrets"):
        radar.runtime()


# --- the marker -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "document",
    [
        {"notifiers": [{**NTFY, "token": MARKER}]},
        {"notifiers": [{**NTFY, "token": MARKER, "enabled": False}]},
        {"notifiers": [{**NTFY, "token": "${ADVISORY_RADAR_STORED_SECRET:-x}"}]},
        {"notifiers": [{**NTFY, "token": "${ADVISORY_RADAR_STORED_SECRET_FILE}"}]},
        {"nvd_api_key": MARKER},
        {"overlay_references": ["ADVISORY_RADAR_STORED_SECRET"]},
        {"overlay_references": ["ADVISORY_RADAR_STORED_SECRET_FILE"]},
    ],
)
def test_the_yaml_may_not_use_the_marker(tmp_path, document):
    with pytest.raises(ConfigError, match="ADVISORY_RADAR_STORED_SECRET"):
        Radar(tmp_path, **document).runtime(ADVISORY_RADAR_STORED_SECRET=OLD)


@pytest.mark.parametrize(
    "overlay",
    [
        {"notifiers": [{**NTFY, "topic": MARKER}]},
        {"notifiers": [{**NTFY, "topic": f"a-{MARKER}"}]},
        {"notifiers": [{**NTFY, "secret": MARKER}]},  # a credential key, but not one of an ntfy notifier
        {"notifiers": [{**NTFY, "token": "${ADVISORY_RADAR_STORED_SECRET_FILE}"}]},
        {"notifiers": [{**NTFY, "id": MARKER}]},
        {"notifiers": [{**NTFY, "id": "phone-${X}", "token": MARKER}]},
        {"hidden_source_hosts": [MARKER]},
        {"sources_added": [{"id": "s", "type": "rss", "url": MARKER}]},
        {"sources_added": [{"id": "s", "type": "changedetection", "url": "https://c.example.com", "api_key": MARKER}]},
        {"routes": [{"match": {"tag": "critical"}, "notifiers": [MARKER]}]},
    ],
)
def test_the_overlay_may_use_the_marker_only_as_a_notifier_credential(tmp_path, overlay):
    radar = Radar(tmp_path, overlay_references=["U", "X"])
    for item in overlay.get("notifiers", []):
        item["url"] = "${U}"
    save_settings(radar.settings, overlay, now=NOW)
    with pytest.raises(ConfigError, match="ADVISORY_RADAR_STORED_SECRET|id must be literal"):
        radar.runtime(ADVISORY_RADAR_STORED_SECRET=OLD, U="https://ntfy.example.com", X="x")


@pytest.mark.parametrize("kind", ["ntfy", "gotify"])
def test_a_notifier_the_yaml_defines_may_not_use_the_marker(tmp_path, kind):
    radar = Radar(tmp_path, notifiers=[{"id": "phone", "type": "gotify", "url": "https://g.example.com", "token": OLD}])
    values = {"url": MARKER, "token": MARKER} | ({"topic": "ops"} if kind == "ntfy" else {})
    radar.save([{"id": "phone", "type": kind, **values}], {"phone": {"url": "https://n.example.com", "token": OLD}})
    with pytest.raises(ConfigError, match="defined in the YAML"):
        radar.runtime()


def test_the_marker_is_never_read_from_the_environment(radar):
    radar.save([{**NTFY, "url": MARKER}])
    runtime = radar.runtime(ADVISORY_RADAR_STORED_SECRET="https://env.example.com/placeholder")
    assert runtime.cfg.missing_secrets == {"phone": "no value is stored for this notifier"}


def test_a_stored_value_is_sent_literally_and_never_expanded(radar):
    value = "${OTHER}-${HOME:-x}-placeholder"
    radar.save([{**NTFY, "url": MARKER, "token": MARKER}], {"phone": {"url": "https://n.example.com", "token": value}})
    runtime = radar.runtime(OTHER="expanded")
    assert runtime.notifiers[0].send(entry(), radar.http) == 200
    [(_, url, headers, _)] = radar.requests
    assert (url, headers["Authorization"]) == ("https://n.example.com", f"Bearer {value}")
    assert value in runtime.cfg.secret_values


# --- the destination --------------------------------------------------------------------------


def test_every_notifier_type_and_key_is_classified():
    """A new type or key has to be placed here before it can ship: destination, credential, or neither."""
    neither = {
        "webhook": {"headers"},  # YAML only
        "ntfy": {"topic", "priority"},
        "gotify": {"priority"},
        "pushover": {"priority"},
        "smtp": {"from", "to"},
    }
    assert set(DESTINATION_KEYS) == set(NOTIFIER_BUILDERS) == set(NOTIFIER_SPECS)
    assert set(STORED) == {kind for kind, spec in NOTIFIER_SPECS.items() if spec.secret_keys}
    for kind, spec in NOTIFIER_SPECS.items():
        keys = {*spec.required, *spec.optional} - {"enabled"}
        assert keys == {*DESTINATION_KEYS[kind], *spec.secret_keys} | neither.get(kind, set()), kind


@pytest.mark.parametrize("kind", STORED)
def test_a_stored_value_works_for_every_type(radar, kind):
    fields, values = STORED[kind]
    radar.save([{"id": "n", "type": kind, **fields}], {"n": values})
    runtime = radar.runtime()
    assert runtime.cfg.missing_secrets == {}
    assert set(values.values()) <= set(runtime.cfg.secret_values)
    if kind == "smtp":
        assert runtime.notifiers[0].password == OLD
    else:
        assert runtime.notifiers[0].send(entry(), radar.http) == 200
        assert len(radar.requests) == 1


CHANGES = [(kind, key) for kind in STORED for key in DESTINATION_KEYS[kind]]


@pytest.mark.parametrize(("kind", "key"), CHANGES)
def test_a_hand_edited_destination_gets_no_stored_value(tmp_path, no_smtp, kind, key):
    radar = Radar(tmp_path, overlay_references=["ELSEWHERE"])
    fields, values = STORED[kind]
    radar.save([{"id": "n", "type": kind, **fields}], {"n": values})
    # A url can only be changed to a reference, because the overlay refuses a literal one.
    changed = {"port": 2525, "use_tls": False, "implicit_tls": True, "room": "!other:example.org"}
    radar.edit(lambda item: item.update({key: changed.get(key, "${ELSEWHERE}")}))
    runtime = radar.runtime(ELSEWHERE="https://attacker.example.com")
    notifier = runtime.notifiers[0]
    if set(fields) & {"token", "password", "secret"} or kind == "smtp":
        assert isinstance(notifier, UnavailableNotifier)
        assert "destination changed" in notifier.reason
        assert notifier.send(entry(), radar.http) == 0
        assert radar.requests == []
    else:  # its url was the only stored value, so nothing stored is left to send
        assert notifier.send(entry(), radar.http) == 200
        assert not any(value in repr(radar.requests) for value in values.values())


def test_a_removed_destination_key_and_a_changed_type_get_no_stored_value(radar, no_smtp):
    radar.save([{"id": "n", "type": "smtp", **STORED["smtp"][0]}], {"n": {"password": OLD}})
    radar.edit(lambda item: item.pop("port"))
    assert "destination changed" in radar.runtime().cfg.missing_secrets["n"]
    radar.edit(lambda item: (item.clear(), item.update({**NTFY, "id": "n", "url": MARKER, "token": MARKER})))
    assert radar.runtime().cfg.missing_secrets == {"n": "no value is stored for this notifier"}


def test_a_changed_destination_needs_every_value_again(radar):
    fields, values = STORED["matrix"]
    radar.save([{"id": "n", "type": "matrix", **fields}], {"n": values})
    before = radar.secrets.read_bytes(), radar.settings.read_bytes()
    moved = {"id": "n", "type": "matrix", **fields, "room": "!other:example.org"}
    for notifier, entered in (
        (moved, {"token": NEW}),
        ({"id": "n", "type": "matrix", **fields}, {"url": "https://other.example.com"}),
    ):
        with pytest.raises(ConfigError, match="enter (url|token) too"):
            radar.save([notifier], {"n": entered})
        assert (radar.secrets.read_bytes(), radar.settings.read_bytes()) == before
    radar.save([moved], {"n": {**values, "token": NEW}})
    assert radar.runtime().cfg.missing_secrets == {}


@pytest.mark.parametrize("tls", [{"use_tls": False}, {"use_tls": "off"}, {"use_tls": "no", "implicit_tls": "false"}])
def test_a_stored_smtp_password_needs_tls(radar, tls):
    notifier = {"id": "n", "type": "smtp", **STORED["smtp"][0], **tls}
    with pytest.raises(ConfigError, match="needs use_tls"):
        radar.save([notifier], {"n": {"password": OLD}})
    assert not radar.secrets.exists()


def test_tls_switched_off_through_a_variable_stops_the_stored_password(tmp_path, no_smtp):
    radar = Radar(tmp_path, overlay_references=["MAIL_TLS"])
    notifier = {"id": "n", "type": "smtp", **STORED["smtp"][0], "use_tls": "${MAIL_TLS}"}
    radar.save([notifier], {"n": {"password": OLD}})
    assert radar.runtime(MAIL_TLS="true").cfg.missing_secrets == {}
    runtime = radar.runtime(MAIL_TLS="false")
    assert "needs use_tls" in runtime.cfg.missing_secrets["n"]
    assert runtime.notifiers[0].send(entry(), radar.http) == 0


# --- the transaction --------------------------------------------------------------------------


def test_a_rotation_alone_moves_the_revision_and_a_stale_save_changes_neither_file(radar):
    notifiers = [{**NTFY, "url": MARKER, "token": MARKER}]
    radar.save(notifiers, {"phone": {"url": "https://n.example.com", "token": OLD}})
    assert radar.save(notifiers, {"phone": {"token": NEW}}, expected_revision=1)["revision"] == 2
    before = radar.secrets.read_bytes(), radar.settings.read_bytes()
    with pytest.raises(StaleSettings):
        radar.save(notifiers, {"phone": {"token": OLD}}, expected_revision=1)
    assert (radar.secrets.read_bytes(), radar.settings.read_bytes()) == before


@pytest.mark.parametrize(
    "after",
    [[], [{**NTFY, "id": "other", "url": "${U}"}], [{"id": "phone", "type": "gotify", "url": "${U}", "token": MARKER}]],
    ids=["removed", "another id", "another type"],
)
def test_the_save_that_drops_the_channel_drops_its_record(radar, after):
    radar.save([{**NTFY, "url": "${U}", "token": MARKER}], {"phone": {"token": OLD}})
    radar.save(after)
    assert OLD not in radar.secrets.read_text()


def test_a_value_replaced_by_a_reference_is_removed_and_the_other_stays(radar):
    fields, values = STORED["matrix"]
    radar.save([{"id": "n", "type": "matrix", **fields}], {"n": values})
    radar.save([{"id": "n", "type": "matrix", **fields, "token": "${T}"}])
    assert read_records(radar.secrets)[0]["n"]["values"] == {"url": values["url"]}


def test_an_unrelated_save_keeps_a_record_whose_destination_changed(radar):
    """The change can be undone, so the save does not destroy the value; the load refuses it meanwhile."""
    notifier = {"id": "n", "type": "smtp", **STORED["smtp"][0]}
    radar.save([notifier], {"n": {"password": OLD}})
    radar.save([{**notifier, "host": "other.example.com"}])
    assert "destination changed" in radar.runtime().cfg.missing_secrets["n"]
    radar.save([notifier])
    assert radar.runtime().cfg.missing_secrets == {}


def test_an_orphan_is_ignored_on_load_and_removed_by_the_next_save(radar):
    radar.save([{**NTFY, "url": "${U}", "token": MARKER}], {"phone": {"token": OLD}})
    radar.settings.unlink()
    assert radar.runtime().notifiers == []
    radar.save([])
    assert read_records(radar.secrets) == ({}, "")


@pytest.mark.parametrize("secrets", [{"ghost": {"token": OLD}}, {"phone": {"password": OLD}}])
def test_a_value_nothing_would_use_is_refused(radar, secrets):
    with pytest.raises(ConfigError) as caught:
        radar.save([{**NTFY, "url": "${U}", "token": MARKER}], secrets)
    assert OLD not in str(caught.value)


class Crash(BaseException):
    """The process dies: nothing may handle it."""


def crash_before_the_overlay(monkeypatch):
    real = state.save_json

    def write(path, document, **options):
        if path.name == "settings.json":
            raise Crash
        real(path, document, **options)

    monkeypatch.setattr(settings, "save_json", write)


def test_a_crash_between_the_writes_never_sends_a_value_to_another_destination(radar, monkeypatch, no_smtp):
    notifier = {"id": "n", "type": "smtp", **STORED["smtp"][0]}
    radar.save([notifier], {"n": {"password": OLD}})
    before = radar.settings.read_bytes()
    crash_before_the_overlay(monkeypatch)
    with pytest.raises(Crash):
        radar.save([{**notifier, "host": "other.example.com"}], {"n": {"password": NEW}})
    assert radar.settings.read_bytes() == before and NEW in radar.secrets.read_text()
    runtime = radar.runtime()
    assert "did not finish" in runtime.cfg.missing_secrets["n"]
    assert runtime.notifiers[0].send(entry(), radar.http) == 0


def test_a_crash_never_leaves_a_stored_destination_in_use_that_no_overlay_names(radar, monkeypatch):
    """The overlay holds the same marker for the old and the new url, so only the revision tells them apart."""
    hook = {"id": "n", "type": "webhook", "url": MARKER}
    radar.save([hook], {"n": {"url": "https://old.example.com/placeholder"}})
    with monkeypatch.context() as patch:
        crash_before_the_overlay(patch)
        with pytest.raises(Crash):
            radar.save([hook], {"n": {"url": "https://new.example.com/placeholder"}})
    for _ in range(2):  # another save does not bring the value back either
        runtime = radar.runtime()
        assert "n" in runtime.cfg.missing_secrets
        assert runtime.notifiers[0].send(entry(), radar.http) == 0 and radar.requests == []
        radar.save([hook])
    radar.save([hook], {"n": {"url": "https://new.example.com/placeholder"}})
    assert radar.runtime().cfg.missing_secrets == {}


def test_a_crash_between_the_writes_of_a_rotation_or_a_removal_is_safe(radar, monkeypatch):
    fields, values = STORED["gotify"]
    radar.save([{"id": "n", "type": "gotify", **fields}], {"n": values})
    crash_before_the_overlay(monkeypatch)
    with pytest.raises(Crash):
        radar.save([{"id": "n", "type": "gotify", **fields}], {"n": {"token": NEW}})
    assert isinstance(radar.runtime().notifiers[0], UnavailableNotifier)
    with pytest.raises(Crash):
        radar.save([])
    assert isinstance(radar.runtime().notifiers[0], UnavailableNotifier)


def test_a_removal_whose_overlay_is_not_written_keeps_the_credential(radar, monkeypatch):
    fields, values = STORED["gotify"]
    radar.save([{"id": "n", "type": "gotify", **fields}], {"n": values})
    before = radar.secrets.read_bytes()
    with monkeypatch.context() as patch:
        crash_before_the_overlay(patch)
        with pytest.raises(Crash):
            radar.save([])
    assert radar.secrets.read_bytes() == before and radar.runtime().cfg.missing_secrets == {}
    radar.save([])
    assert read_records(radar.secrets) == ({}, "")


def test_a_value_of_an_unfinished_save_stays_out_when_the_next_save_is_cut_short_too(radar, monkeypatch):
    hook = {"id": "n", "type": "webhook", "url": MARKER}
    radar.save([hook], {"n": {"url": "https://old.example.com/placeholder"}})
    with monkeypatch.context() as patch:
        crash_before_the_overlay(patch)
        with pytest.raises(Crash):
            radar.save([hook], {"n": {"url": "https://new.example.com/placeholder"}})
    real = state.save_json

    def write(path, document, **options):
        real(path, document, **options)
        if path.name == "settings.json":
            raise Crash

    monkeypatch.setattr(settings, "save_json", write)
    with pytest.raises(Crash):
        radar.save([hook])
    assert "n" in radar.runtime().cfg.missing_secrets


def refuse_write(patch, name):
    """Every write of the file ``name`` fails as on a full disk."""
    real = state.save_json

    def write(path, document, **options):
        if path.name == name:
            raise OSError(errno.ENOSPC, "No space left on device")
        real(path, document, **options)

    patch.setattr(settings, "save_json", write)
    patch.setattr(secrets_store, "save_json", write)


@pytest.mark.parametrize("last", [["a"], ["a", "b"]], ids=["b removed", "both kept"])
def test_a_save_that_cannot_write_the_overlay_puts_the_old_credentials_back(radar, monkeypatch, last):
    fields, values = STORED["gotify"]
    entries = {key: {"id": key, "type": "gotify", **fields} for key in "ab"}
    radar.save([*entries.values()], {"a": values, "b": values})
    before = radar.secrets.read_bytes()
    with monkeypatch.context() as patch:
        refuse_write(patch, "settings.json")
        with pytest.raises(OSError, match="No space left"):
            radar.save([entries[key] for key in last], {"a": {**values, "token": "synthetic-new-token"}})
    assert radar.secrets.read_bytes() == before and radar.runtime().cfg.missing_secrets == {}


def test_a_crash_while_one_credential_is_entered_keeps_the_one_removed_beside_it(radar, monkeypatch):
    fields, values = STORED["gotify"]
    entries = [{"id": key, "type": "gotify", **fields} for key in "ab"]
    radar.save(entries, {"a": values, "b": values})
    with monkeypatch.context() as patch:
        crash_before_the_overlay(patch)
        with pytest.raises(Crash):
            radar.save(entries[:1], {"a": {**values, "token": "synthetic-new-token"}})
    assert set(radar.runtime().cfg.missing_secrets) == {"a"}


def test_a_saved_removal_counts_when_the_old_value_cannot_be_deleted_yet(radar, monkeypatch, caplog):
    fields, values = STORED["gotify"]
    radar.save([{"id": "n", "type": "gotify", **fields}], {"n": values})
    with monkeypatch.context() as patch:
        refuse_write(patch, "secrets.json")
        radar.save([])
    assert not radar.runtime().cfg.notifiers and "is still on the data volume" in caplog.text
    radar.save([])
    assert read_records(radar.secrets) == ({}, "")


@pytest.mark.parametrize("change", ["removed", "reference", "type"])
def test_a_start_removes_what_a_save_cut_short_left_behind(radar, monkeypatch, change):
    fields, values = STORED["gotify"]
    kept = {"id": "kept", "type": "gotify", **fields}
    radar.save([kept, {"id": "n", "type": "gotify", **fields}], {"kept": values, "n": values})
    after = {
        "removed": [],
        "reference": [{"id": "n", "type": "gotify", "url": "${ELSEWHERE}", "token": "${TOKEN}"}],
        "type": [{"id": "n", "type": "ntfy", "url": "${ELSEWHERE}", "topic": "ops"}],
    }[change]
    real = state.save_json

    def write(path, document, **options):
        real(path, document, **options)
        if path.name == "settings.json":
            raise Crash

    with monkeypatch.context() as patch:
        patch.setattr(settings, "save_json", write)
        with pytest.raises(Crash):
            radar.save([kept, *after])
    assert set(read_records(radar.secrets)[0]) == {"kept", "n"}
    settings.remove_unused_secrets(radar.settings)
    left, damage = read_records(radar.secrets)
    assert not damage and {key: record["values"] for key, record in left.items()} == {"kept": values}


def test_a_start_removes_the_temporary_file_of_a_write_that_was_killed(radar):
    fields, values = STORED["gotify"]
    radar.save([{"id": "n", "type": "gotify", **fields}], {"n": values})
    child = """
import os, signal, sys
from pathlib import Path
from advisory_radar import secrets_store
path = Path(sys.argv[1])
os.replace = lambda *_: os.kill(os.getpid(), signal.SIGKILL)
secrets_store.write_records(path, secrets_store.read_records(path)[0])
"""
    subprocess.run([sys.executable, "-c", child, str(radar.secrets)], check=False, timeout=30)
    left = [path for path in radar.secrets.parent.iterdir() if path.name.startswith(".secrets-")]
    assert len(left) == 1 and values["token"] in left[0].read_text()
    settings.remove_unused_secrets(radar.settings)
    assert not left[0].exists() and read_records(radar.secrets)[0]["n"]["values"] == values


@pytest.mark.parametrize("obstacle", ["lock", "damage"])
def test_a_start_that_cannot_clean_up_says_so_and_goes_on(radar, caplog, obstacle):
    fields, values = STORED["gotify"]
    radar.save([{"id": "n", "type": "gotify", **fields}], {"n": values})
    if obstacle == "damage":
        radar.secrets.write_text("{}")
        settings.remove_unused_secrets(radar.settings)
    else:
        with state.state_lock(radar.settings):
            settings.remove_unused_secrets(radar.settings)
    assert "may still be on the data volume" in caplog.text


def test_a_start_without_a_settings_file_removes_nothing(radar):
    fields, values = STORED["gotify"]
    radar.save([{"id": "n", "type": "gotify", **fields}], {"n": values})
    radar.settings.unlink()
    before = radar.secrets.read_bytes()
    settings.remove_unused_secrets(radar.settings)
    assert radar.secrets.read_bytes() == before


def test_rotated_credentials_do_not_fill_the_log_redaction():
    redactor = RedactFilter(["from-the-start"])
    for number in range(100):
        redactor.add_reloaded([f"rotated-{number}"])
    assert {"from-the-start", "rotated-99", "rotated-98"} <= set(redactor.secrets)
    assert len(redactor.raw) == 1 + http.RECENT_SAVES


def test_two_saves_at_once_leave_no_value_out_of_the_log_redaction(monkeypatch):
    redactor = RedactFilter([])
    inside, resume, plain = threading.Event(), threading.Event(), http.log_safe

    def paused(value):
        if value == "first-synthetic" and not inside.is_set():
            inside.set()
            resume.wait(5)
        return plain(value)

    monkeypatch.setattr(http, "log_safe", paused)
    first = threading.Thread(target=redactor.add_recent, args=(["first-synthetic"],))
    second = threading.Thread(target=redactor.add, args=(["second-synthetic"],))
    first.start()
    assert inside.wait(5)
    second.start()
    second.join(0.2)
    resume.set()
    first.join(5)
    second.join(5)
    assert {"first-synthetic", "second-synthetic"} <= set(redactor.secrets)


# --- a missing secret never loses a message ---------------------------------------------------


def test_a_route_with_two_channels_keeps_the_copy_of_the_missing_one(tmp_path):
    hook = {"id": "hook", "type": "webhook", "url": MARKER}
    radar = Radar(tmp_path)
    routes = {"routes": [{"match": {"tag": "critical"}, "notifiers": ["phone", "hook"]}]}
    both = [{**NTFY, "url": MARKER}, hook]
    values = {"phone": {"url": "https://n.example.com"}, "hook": {"url": "https://h.example.com/placeholder"}}
    radar.save(both, values, overlay=routes)
    document = json.loads(radar.secrets.read_text())
    record = document["notifiers"].pop("phone")
    radar.secrets.write_text(json.dumps(document))

    queue = core.new_state()
    queue["pending"].append(entry())
    runtime = radar.runtime()

    def one_pass(now):
        return core.deliver(queue, runtime.notifiers, radar.http, now, routes=runtime.cfg.routes)

    assert one_pass(NOW) is False
    assert [url for _, url, _, _ in radar.requests] == ["https://h.example.com/placeholder"]
    assert queue["pending"][0]["sent_to"] == ["hook"] and queue["pending"][0]["attempts"] == 1
    for step in range(1, core.MAX_DELIVERY_ATTEMPTS):
        one_pass(NOW + step)
    assert queue["pending"] == [] and len(queue["parked"]) == 1, "it parks like any refused message"

    document["notifiers"]["phone"] = record
    radar.secrets.write_text(json.dumps(document))
    runtime = radar.runtime()
    queue["pending"].append(core._released(queue["parked"].pop()))
    assert one_pass(NOW + 100) is True
    assert [url for _, url, _, _ in radar.requests] == ["https://h.example.com/placeholder", "https://n.example.com"]


def test_the_switch_stops_the_channel_and_opens_no_file(radar, monkeypatch):
    radar.save([{**NTFY, "url": MARKER}], {"phone": {"url": "https://n.example.com/placeholder"}})
    before = radar.secrets.read_bytes()
    for on in ("", "1", "true"):
        assert radar.runtime(ADVISORY_RADAR_WEB_SECRETS=on).cfg.missing_secrets == {}
    monkeypatch.setattr(secrets_store, "read_records", lambda path: pytest.fail("the file was read"))
    runtime = radar.runtime(ADVISORY_RADAR_WEB_SECRETS="0")
    assert "ADVISORY_RADAR_WEB_SECRETS" in runtime.cfg.missing_secrets["phone"]
    assert runtime.notifiers[0].send(entry(), radar.http) == 0 and radar.requests == []
    assert radar.secrets.read_bytes() == before
    with pytest.raises(ConfigError, match="ADVISORY_RADAR_WEB_SECRETS must be true or false"):
        radar.runtime(ADVISORY_RADAR_WEB_SECRETS="maybe")


def test_the_commands_use_a_stored_secret_or_say_that_it_is_missing(radar, capsys, caplog):
    caplog.set_level(logging.INFO, logger="advisory_radar")

    def run(command):
        return cli.main(["--config", str(radar.config), command], env={}, http=radar.http, clock=lambda: float(NOW))

    radar.save([{**NTFY, "url": MARKER}], {"phone": {"url": "https://n.example.com/placeholder"}})
    assert (run("check"), run("test-notify")) == (0, 0)
    assert len(radar.requests) == 1
    radar.secrets.unlink()
    capsys.readouterr()
    assert run("check") == 1
    assert "notifier phone: secret missing: no value is stored for this notifier" in capsys.readouterr().out
    assert run("test-notify") == 1
    assert "nothing sent, secret missing" in caplog.text and len(radar.requests) == 1


# --- the pages --------------------------------------------------------------------------------

EMPTY_YAML = "sources: []\nnotifiers: []\n"


def stored_page(tmp_path, token: str = OLD, **options) -> Page:
    save_settings(
        tmp_path / "settings.json",
        {"notifiers": [{**NTFY, "url": MARKER, "token": MARKER}]},
        now=NOW,
        secrets={"phone": {"url": "https://n.example.com/placeholder", "token": token}},
    )
    return Page(tmp_path, body=EMPTY_YAML, **options)


def test_a_stored_channel_is_live_and_a_rotation_is_not_until_the_reload(tmp_path):
    page = stored_page(tmp_path)
    row = notifier_rows(page.get().text)["phone"]
    assert "stored secret" in row and "not live yet" not in row and "secret missing" not in row
    assert confirm(page, "phone").status_code == 200 and len(page.sent) == 1
    overlay = page.overlay()
    save_settings(page.overlay_file, overlay, now=NOW, secrets={"phone": {"token": NEW}})
    assert "not live yet" in notifier_rows(page.get().text)["phone"]
    page.runtime.reload(blocking=True)
    assert "not live yet" not in notifier_rows(page.get().text)["phone"]


def test_a_missing_secret_is_shown_and_a_test_message_reports_it(tmp_path):
    stored_page(tmp_path)
    (tmp_path / "secrets.json").unlink()
    page = Page(tmp_path, body=EMPTY_YAML)
    row = notifier_rows(page.get().text)["phone"]
    assert "secret missing" in row and "no value is stored" in row and "not live yet" not in row
    assert "secret missing" in page.get("/").text
    for path in ("/config/notifiers/test", "/config/notifiers/test/confirm"):
        response = page.post(path, id="phone")
        assert response.status_code == 409
        assert "secret missing: no value is stored for this notifier. Nothing was sent" in response.text
    assert page.sent == []


def test_a_damaged_file_is_named_on_the_configuration_page(tmp_path):
    page = stored_page(tmp_path)
    (tmp_path / "secrets.json").write_text("{")
    assert "secrets.json is damaged" in page.get().text


def test_saving_another_section_and_the_notifier_rows_keep_the_stored_secret(tmp_path):
    page = stored_page(tmp_path)
    before = (tmp_path / "secrets.json").read_bytes()
    assert page.post("/config/settings", poll_interval="20m").status_code == 303
    fields = {"enabled:phone": "1", "field:phone:topic": "other"}
    assert page.post("/config/notifiers", **fields).status_code == 303
    assert page.overlay()["notifiers"][0]["token"] == MARKER
    assert (tmp_path / "secrets.json").read_bytes() == before
    assert page.runtime.cfg.missing_secrets == {} and page.runtime.notifiers[0].topic == "other"


@pytest.mark.parametrize("kind", sorted(STORED))
def test_the_program_starts_without_the_stored_secret_of_any_type(radar, no_smtp, kind):
    fields, values = STORED[kind]
    radar.save([{"id": "n", "type": kind, **fields}], {"n": values})
    assert radar.runtime().cfg.missing_secrets == {}
    runtime = radar.runtime(ADVISORY_RADAR_WEB_SECRETS="0")
    assert "switched off" in runtime.cfg.missing_secrets["n"]
    assert isinstance(runtime.notifiers[0], UnavailableNotifier)


def test_every_type_with_a_stored_secret_is_in_the_table():
    assert set(STORED) == {kind for kind, spec in NOTIFIER_SPECS.items() if spec.secret_keys}


def test_a_bad_field_is_refused_while_the_secret_is_missing(tmp_path):
    stored_page(tmp_path)
    page = Page(tmp_path, body=EMPTY_YAML, extra_env={"ADVISORY_RADAR_WEB_SECRETS": "0"})
    assert "switched off" in page.runtime.cfg.missing_secrets["phone"]
    before = page.overlay()
    fields = {"enabled:phone": "1", "field:phone:topic": "alerts"}
    assert page.post("/config/notifiers", **fields, **{"field:phone:priority": "high"}).status_code == 400
    assert page.overlay() == before
    assert page.post("/config/notifiers", **fields, **{"field:phone:priority": "4"}).status_code == 303


def test_a_stored_signing_secret_is_labelled_and_an_unchanged_save_keeps_it(tmp_path):
    hook = {"id": "hook", "type": "webhook", "url": MARKER, "secret": MARKER}
    values = {"url": "https://hooks.example.com/placeholder", "secret": OLD}
    save_settings(tmp_path / "settings.json", {"notifiers": [hook]}, now=NOW, secrets={"hook": values})
    page = Page(tmp_path, body=EMPTY_YAML)
    assert "secret=stored secret" in notifier_rows(page.get().text)["hook"]
    assert page.post("/config/notifiers", **{"enabled:hook": "1"}).status_code == 303
    assert page.overlay()["notifiers"][0]["secret"] == MARKER and page.runtime.cfg.missing_secrets == {}


def test_an_unchanged_smtp_row_saved_from_the_page_keeps_its_secret(tmp_path):
    """The page writes every value as text; port 587 and "587" are one destination."""
    smtp = {"id": "mail", "type": "smtp", "host": "smtp.example.com", "port": 587, "use_tls": True}
    smtp |= {"username": "radar", "from": "radar@example.com", "to": "me@example.com", "password": MARKER}
    save_settings(tmp_path / "settings.json", {"notifiers": [smtp]}, now=NOW, secrets={"mail": {"password": OLD}})
    page = Page(tmp_path, body=EMPTY_YAML)
    fields = {f"field:mail:{key}": str(smtp[key]) for key in ("host", "port", "use_tls", "username", "from", "to")}
    assert page.post("/config/notifiers", **{"enabled:mail": "1"}, **fields).status_code == 303
    assert page.runtime.cfg.missing_secrets == {}
    before = page.overlay_file.read_bytes()
    refused = page.post("/config/notifiers", **{"enabled:mail": "1"}, **{**fields, "field:mail:port": "465"})
    assert refused.status_code == 400 and "enter password again" in refused.text
    assert page.overlay_file.read_bytes() == before and page.runtime.cfg.missing_secrets == {}


def spellings(*values: str) -> set[str]:
    found = set()
    for value in values:
        found |= {value, urllib.parse.quote(value, safe="")}
        # Every alignment, so the value is found inside a longer encoded text such as "user:value" too.
        for shift in range(3):
            encoded = base64.b64encode(b"\0" * shift + value.encode()).decode()
            found.add(encoded[4 if shift else 0 : len(encoded) // 4 * 4 - 4])
    return found


def test_no_stored_value_reaches_a_page_the_state_a_log_or_the_overlay(tmp_path):
    """A sentinel scan over every logger and every place that shows or returns the configuration."""
    records: list[str] = []

    class Collect(logging.Handler):
        def emit(self, record):
            records.append(self.format(record))

    root, handler = logging.getLogger(), Collect(level=logging.DEBUG)
    previous = root.level, LOG.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    LOG.setLevel(logging.DEBUG)

    def explode(method, url, headers, body):
        raise RuntimeError(f"failed for {url} with {headers['Authorization'].split()[1]}")

    texts = {}
    try:
        page = stored_page(tmp_path, http=explode)
        texts["failed test"] = confirm(page, "phone").text
        overlay = page.overlay()
        stale = page.state()
        save_settings(page.overlay_file, overlay, now=NOW, secrets={"phone": {"token": NEW}})
        page.runtime.reload(blocking=True)
        LOG.error("a pass that started before the rotation failed with %s and %s", OLD, NEW)
        texts["failed test after"] = confirm(page, "phone").text
        texts["stale"] = page.client.post("/config/settings", data={**stale, "poll_interval": "1h"}).text
        texts["refused"] = page.post("/config/settings", poll_interval="banana").text
        # The builder cannot read this priority: a plugin build that fails with the stored values resolved.
        texts["failed build"] = page.post(
            "/config/notifiers", **{"enabled:phone": "1", "field:phone:topic": "ops", "field:phone:priority": "high"}
        ).text
        queue = page.runtime.cfg.store().load()
        queue["pending"].append(entry())
        core.deliver(queue, page.runtime.notifiers, explode, NOW)
        page.runtime.cfg.store().save(queue)
        for path in ("/", "/config", "/sources", "/runs", "/inbox", "/alerts", "/parked", "/thresholds", "/watchlist"):
            texts[path] = page.get(path).text
        for path in ("/inventory", "/metrics", "/healthz", "/readyz", "/api/state"):
            texts[path] = page.get(path).text
        texts["repr"] = repr(page.runtime.stored_secrets())
    finally:
        root.removeHandler(handler)
        root.setLevel(previous[0])
        LOG.setLevel(previous[1])
    for name in ("settings.json", "state.json"):
        texts[name] = (tmp_path / name).read_text()
    texts["log"] = "\n".join(records)
    assert "[redacted]" in texts["log"] and "[redacted]" in texts["failed test"]
    for name, text in texts.items():
        for spelling in spellings(OLD, NEW, "https://n.example.com/placeholder"):
            assert spelling not in text, name


def test_basic_auth_never_reaches_a_log(radar, caplog, monkeypatch):
    """The log filter does not know the base64 spelling, so nothing may log a request's headers."""
    caplog.set_level(logging.DEBUG)

    def refuse(request, timeout):
        assert request.get_header("Authorization").startswith("Basic ")
        raise OSError(f"refused {request.headers}")

    monkeypatch.setattr("advisory_radar.http._OPENER.open", refuse)
    from advisory_radar.http import urllib_http

    for kind in ("ntfy", "apprise"):
        fields, values = STORED[kind]
        radar.save([{"id": "n", "type": kind, **fields}], {"n": values})
        assert radar.runtime().notifiers[0].send(entry(), urllib_http) == 0
    assert "failed: network error" in caplog.text
    assert not any(spelling in caplog.text for spelling in spellings(OLD))
