"""Small failures that must end in a retry, a clear message or the right name (issue 286)."""

import logging
import re

import pytest
from fastapi.testclient import TestClient

from advisory_radar import core, enrichment, inventory, pipeline, settings
from advisory_radar.config import DEFAULT_THRESHOLDS, ConfigError, load_config
from advisory_radar.runtime import Runtime
from advisory_radar.sources import SourceError
from advisory_radar.storage import SqliteStore
from advisory_radar.web import create_app

NOW = 1_792_600_000
TOKEN = "test-token-0123456789abcdef"


def test_a_time_in_the_future_counts_as_due():
    later = NOW + 30 * 86400
    assert pipeline._fetch_due({"ok": True, "at": later}, NOW, 3600)

    failed = {"state": enrichment.FAILED, "at": later, "since": NOW, "tries": 1}
    state = {"watch": {"CVE-2099-1000": {"kev_only": True, "since": NOW, "enrich": failed}}}
    assert enrichment.select(state, NOW) == ["CVE-2099-1000"]


@pytest.mark.parametrize("kev_only", [False, True])
def test_a_watched_cve_evaluated_in_the_future_is_evaluated_again(kev_only):
    cve = "CVE-2099-1000"
    state = core.new_state()
    state["watch"][cve] = {
        "since": NOW,
        "last_eval": NOW + 30 * 86400,
        "kev_only": kev_only,
        "level": "warning",
        "title": "adv",
        "link": "https://vendor.example.com/a",
    }

    class Intel:
        def cves(self, cves, **options):
            return {cve: core.CveFacts(None, None, None, None, False) for cve in cves}

    core.reevaluate(state, Intel(), frozenset(), True, NOW, "", thresholds=DEFAULT_THRESHOLDS)
    assert state["watch"][cve]["last_eval"] == NOW


def test_a_stored_document_nested_too_deeply_is_unreadable(tmp_path):
    store = SqliteStore(tmp_path / "state.db", schema="advisory-radar/state/v1", owner="state")
    store.save({"schema": "advisory-radar/state/v1"})
    with store._connect() as connection:
        connection.execute("UPDATE state SET document = ?", ("[" * 100_000,))
    with pytest.raises(SourceError, match="is not JSON"):
        store.load()


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"sources: []\n# \xff\n", "the file is not UTF-8 text"),
        (b"sources: []\nstate_path:\n", "state_path must be a path, got NoneType"),
    ],
)
def test_a_bad_configuration_file_is_a_configuration_error(tmp_path, content, message):
    path = tmp_path / "config.yml"
    path.write_bytes(content)
    with pytest.raises(ConfigError, match=message):
        load_config(path, {})


@pytest.mark.parametrize(
    ("purl", "name"),
    [
        ("pkg:golang/example.com/mod@v5.1.0#v5", "example.com/mod/v5"),
        ("pkg:golang/example.com/mod@v12.0.0?type=module#/v12/", "example.com/mod/v12"),
        ("pkg:golang/example.com/mod/v5@v5.1.0#v5", "example.com/mod/v5"),
        ("pkg:golang/example.com/mod@v1.1.0#v1", "example.com/mod"),
        ("pkg:golang/example.com/mod@v1.1.0#pkg/v5", "example.com/mod"),
        ("pkg:golang/example.com/mod@v5.1.0#v5/pkg", "example.com/mod"),
        ("pkg:npm/example@5.0.0#v5", "example"),
    ],
)
def test_a_go_major_version_subpath_is_part_of_the_module_path(purl, name):
    assert inventory.parse_purl(purl)[1] == name


def signed_in_client(tmp_path, extra=""):
    path = tmp_path / "config.yml"
    path.write_text(f"sources: []\nnotifiers: []\nstate_path: {tmp_path}/state.json\n{extra}", encoding="utf-8")
    env = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}
    runtime = Runtime.build(path, env)
    runtime.cfg.store().save(core.new_state())
    client = TestClient(create_app(runtime, env, resolve=lambda host: ["93.184.216.34"]))
    login = client.post("/login", data={"token": TOKEN}, follow_redirects=False)
    client.cookies.set("advisory_radar_session", login.cookies.get("advisory_radar_session"))
    return client


def field(page, name):
    return re.search(rf"name=[\"']{name}[\"'] value=[\"']([^\"']*)[\"']", page).group(1)


def fail_the_save(monkeypatch):
    def refuse(path, document, **options):
        raise OSError(30, "Read-only file system", str(path))

    monkeypatch.setattr(settings, "save_json", refuse)


@pytest.mark.parametrize(
    ("url", "data"),
    [
        ("/config/settings", {"poll_interval": "30s", "hidden_source_hosts": ""}),
        ("/config/routes", {}),
    ],
)
def test_a_failed_settings_write_says_that_nothing_was_saved(tmp_path, monkeypatch, caplog, url, data):
    client = signed_in_client(tmp_path)
    page = client.get("/config").text
    form = {name: field(page, name) for name in ("csrf", "fingerprint", "revision")}
    fail_the_save(monkeypatch)

    with caplog.at_level(logging.ERROR, logger="advisory_radar"):
        response = client.post(url, data={**form, **data}, follow_redirects=False)

    assert response.status_code == 500
    assert "nothing was saved" in response.text
    assert "settings.json" not in response.text and "Read-only" not in response.text
    assert "Read-only file system" in caplog.text
    assert not (tmp_path / "settings.json").exists()


def test_a_failed_settings_write_in_the_product_picker_hides_the_path(tmp_path, monkeypatch):
    scope = tmp_path / "scope.json"
    client = signed_in_client(tmp_path, f"watchlist: {scope}\n")
    page = client.get("/watchlist/products").text
    form = {name: field(page, name) for name in ("csrf", "fingerprint", "revision", "scope")}
    fail_the_save(monkeypatch)

    response = client.post(
        "/watchlist/products", data={**form, "broad": "1", "product": field(page, "product")}, follow_redirects=False
    )

    assert response.status_code == 500
    assert "nothing was saved" in response.text
    assert "settings.json" not in response.text and "Read-only" not in response.text
    assert not scope.exists()
