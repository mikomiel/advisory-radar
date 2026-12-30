"""The shipped example config must stay loadable, and a fresh copy must start on the quickstart's one secret.

`examples/config.yml` is the first thing a new user copies; a key that drifts
from the parser breaks the documented quickstart silently. Env placeholders are
filled with dummy values so the file is validated without any real secret.

The quickstart's `.env` holds ``ADVISORY_RADAR_AUTH_TOKEN`` and nothing else. A notifier that needs another variable
and is enabled in the example crash-loops the container on its first start, so the example ships its one notifier
disabled: ``enabled: false`` drops the entry from the configuration, and its ``${NAME}`` is not resolved until an
operator turns it on.
"""

import re
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from advisory_radar.config import config_from_document, load_config, load_document
from advisory_radar.runtime import Runtime
from advisory_radar.watchlist import load_policy
from advisory_radar.web import create_app

EXAMPLES = Path(__file__).parent.parent / "examples"
EXAMPLE = EXAMPLES / "config.yml"
PRESETS = ("magento-agency", "devops-stack")
ENV_REF_RE = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)(?:_FILE|:-([^}]*))?\}")


def _dummy_env(path: Path = EXAMPLE) -> dict[str, str]:
    names = {match.group(1) for match in ENV_REF_RE.finditer(path.read_text(encoding="utf-8"))}
    return {name: "dummy-value" for name in names}


def _uncommented_routes(path: Path) -> dict:
    """Extract the commented routes/default block from a preset so it stays checked against the validator."""
    lines = []
    capture = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line == "# routes:":
            capture = True
        if capture:
            if not line.startswith("# "):
                break
            lines.append(line[2:])
    assert lines, f"{path} has no commented routes block"
    return yaml.safe_load("\n".join(lines))


def test_example_config_parses():
    cfg = load_config(EXAMPLE, _dummy_env())
    assert cfg.sources
    assert all(source["id"] and source["type"] for source in cfg.sources)
    # The shipped notifier is disabled, so the validated configuration omits it: read it from the document.
    notifiers = load_document(EXAMPLE)["notifiers"]
    assert notifiers
    assert all(notifier["id"] and notifier["type"] for notifier in notifiers)


def test_a_fresh_copy_starts_with_only_the_login_token(tmp_path):
    """The file a user copies, with only its state path moved off the container's /data onto a temporary directory."""
    text, moved = re.subn(
        r"(?m)^state_path:.*$", f"state_path: {tmp_path}/state.json", EXAMPLE.read_text(encoding="utf-8")
    )
    assert moved == 1, "the example no longer sets state_path on one line, so this test cannot keep off /data"
    copy = tmp_path / "config.yml"
    copy.write_text(text, encoding="utf-8")
    env = {"ADVISORY_RADAR_AUTH_TOKEN": "quickstart-token-0123456789abcdef"}
    runtime = Runtime.build(copy, env)
    assert not runtime.notifiers  # nothing is sent until the operator enables a channel
    assert TestClient(create_app(runtime, env)).get("/healthz").status_code == 200


def test_the_shipped_notifier_is_valid_once_it_is_enabled():
    document = load_document(EXAMPLE)
    for notifier in document["notifiers"]:
        notifier["enabled"] = True
    cfg = config_from_document(document, EXAMPLE, _dummy_env())
    assert [notifier["id"] for notifier in cfg.notifiers] == [notifier["id"] for notifier in document["notifiers"]]


@pytest.mark.parametrize("preset", PRESETS)
def test_preset_config_and_watchlist(preset, tmp_path):
    cfg_path = EXAMPLES / preset / "config.yml"
    wl_path = EXAMPLES / preset / "watchlist.json"

    cfg = load_config(cfg_path, _dummy_env(cfg_path))
    assert cfg.sources
    assert cfg.digest is True
    assert cfg.quiet_hours is not None
    if preset == "magento-agency":
        assert cfg.adobe_commerce is True
    raw_notifiers = load_document(cfg_path)["notifiers"]
    assert raw_notifiers and all(n.get("enabled") is False for n in raw_notifiers)

    policy = load_policy(wl_path)
    assert "*" not in policy.debian_source_packages
    assert policy.products

    text, moved = re.subn(
        r"(?m)^state_path:.*$", f"state_path: {tmp_path}/state.json", cfg_path.read_text(encoding="utf-8")
    )
    assert moved == 1
    copy = tmp_path / "config.yml"
    copy.write_text(text, encoding="utf-8")
    env = {"ADVISORY_RADAR_AUTH_TOKEN": "quickstart-token-0123456789abcdef"}
    runtime = Runtime.build(copy, env)
    assert not runtime.notifiers
    assert TestClient(create_app(runtime, env)).get("/healthz").status_code == 200

    document = load_document(cfg_path)
    for notifier in document["notifiers"]:
        notifier["enabled"] = True
    document.update(_uncommented_routes(cfg_path))
    enabled_cfg = config_from_document(document, cfg_path, _dummy_env(cfg_path))
    assert [n["id"] for n in enabled_cfg.notifiers] == [n["id"] for n in document["notifiers"]]
    assert enabled_cfg.routes


@pytest.mark.parametrize("preset", PRESETS)
@pytest.mark.parametrize("notifier_id", ["discord", "mail"])
def test_preset_single_notifier_without_routes(preset, notifier_id):
    cfg_path = EXAMPLES / preset / "config.yml"
    document = load_document(cfg_path)
    for notifier in document["notifiers"]:
        notifier["enabled"] = notifier["id"] == notifier_id
    enabled_cfg = config_from_document(document, cfg_path, _dummy_env(cfg_path))
    assert [n["id"] for n in enabled_cfg.notifiers] == [notifier_id]
    assert not enabled_cfg.routes
    assert not enabled_cfg.default_notifiers


@pytest.mark.parametrize(("preset", "expected_products"), [("magento-agency", 11), ("devops-stack", 13)])
def test_preset_watchlist_installed_before_first_pass_scopes_queue(preset, expected_products, tmp_path, capsys):
    from advisory_radar import cli, core, pipeline
    from advisory_radar import state as state_mod

    cfg_path = EXAMPLES / preset / "config.yml"
    wl_path = EXAMPLES / preset / "watchlist.json"
    text = re.sub(r"(?m)^state_path:.*$", f"state_path: {tmp_path}/state.json", cfg_path.read_text(encoding="utf-8"))
    copy = tmp_path / "config.yml"
    copy.write_text(f"{text}\nwarnings: immediately\n", encoding="utf-8")
    (tmp_path / "watchlist.json").write_text(wl_path.read_text(encoding="utf-8"), encoding="utf-8")

    code = cli.main(
        ["check", "--config", str(copy)],
        env={"ADVISORY_RADAR_AUTH_TOKEN": "quickstart-token-0123456789abcdef"},
    )
    assert code == 0
    assert f"watchlist: saved ({expected_products} product(s))" in capsys.readouterr().out

    policy = load_policy(tmp_path / "watchlist.json")
    watched_pkg = policy.debian_source_packages[0]
    cfg = load_config(tmp_path / "config.yml", {"NVD_API_KEY": ""})
    seeded = core.new_state()
    seeded["seeded"] = {"debian": True}
    state_mod.save_state(cfg.state_path, seeded)

    from advisory_radar.sources import RssSource

    rss_url = "https://www.debian.org/security/dsa.rdf"
    rss_body = (
        '<?xml version="1.0"?><rss version="2.0"><channel><title>Debian Security</title>'
        f"<link>{rss_url}</link>"
        "<item><title>DSA-9999-1 unrelatedpkg - security update</title>"
        "<link>https://www.debian.org/security/2026/dsa-9999</link><guid>dsa-out</guid>"
        "<description>Unrelated package CVE-2026-99991</description>"
        "<pubDate>Wed, 21 Oct 2026 10:00:00 +0000</pubDate></item>"
        f"<item><title>DSA-9999-2 {watched_pkg} - security update</title>"
        "<link>https://www.debian.org/security/2026/dsa-9998</link><guid>dsa-in</guid>"
        f"<description>{watched_pkg} CVE-2026-99992</description>"
        "<pubDate>Wed, 21 Oct 2026 10:00:00 +0000</pubDate></item>"
        "</channel></rss>"
    ).encode()

    def stub_http(method, url, headers=None, body=None):
        if url == rss_url:
            return 200, {}, rss_body
        return 404, {}, b""

    pipeline.run_pass(
        cfg,
        [RssSource("debian", rss_url)],
        [],
        http=stub_http,
        clock=lambda: 1_792_600_000.0,
        sleep=lambda s: None,
    )
    saved = cfg.store().load()
    queued_ids = [cve for entry in saved["pending"] for cve in entry.get("cves", ())]
    assert "CVE-2026-99991" not in queued_ids
    assert "CVE-2026-99992" in queued_ids
