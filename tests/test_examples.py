"""The shipped example config must stay loadable, and a fresh copy must start on the quickstart's one secret.

`examples/config.yml` is the first thing a new user copies; a key that drifts
from the parser breaks the documented quickstart silently. Env placeholders are
filled with dummy values so the file is validated without any real secret.

The quickstart's `.env` holds ``ADVISORY_RADAR_AUTH_TOKEN`` and nothing else. A notifier that needs another variable
and is enabled in the example crash-loops the container on its first start, so the example ships its one notifier
disabled: ``enabled: false`` drops the entry from the configuration, and its ``${NAME}`` is not resolved until an
operator turns it on.
"""

import dataclasses
import re
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import yaml
from fastapi.testclient import TestClient

from advisory_radar import core
from advisory_radar.config import config_from_document, load_config, load_document
from advisory_radar.feeds import parse_rss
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


def test_the_commented_decision_model_is_valid_once_it_is_uncommented():
    text = EXAMPLE.read_text(encoding="utf-8")
    [block] = re.findall(r"(?m)^# decision_model:\n(?:#   .*\n)+", text)
    uncommented = re.sub(r"(?m)^# (  # )?", lambda match: "  " if match[1] else "", block)
    document = {**load_document(EXAMPLE), **yaml.safe_load(uncommented)}
    model = config_from_document(document, EXAMPLE, _dummy_env()).decision_model
    assert model.protocol == "openai-compatible" and model.api_key == "dummy-value"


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


@pytest.mark.parametrize(("preset", "expected_products"), [("magento-agency", 12), ("devops-stack", 14)])
def test_preset_watchlist_installed_before_first_pass_scopes_queue(preset, expected_products, tmp_path, capsys):
    from advisory_radar import cli, pipeline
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
    readme = (EXAMPLES / preset / "README.md").read_text(encoding="utf-8")
    assert re.findall(r"saved \((\d+) product\(s\)\)", readme) == [str(expected_products)]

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


def _debian_products(policy, package: str) -> tuple[str, ...]:
    """The products of a Debian advisory about ``package``. Its title is all that Debian's feed says."""
    found = set()
    for dash in ("-", "--"):  # both are in use
        title = f"DSA-9999-1 {package} {dash} security update"
        item = core.Item("g", title, "https://lists.debian.org/x", "", None, ())
        assert core.filter_reason(item, policy) == ""
        found.add(core.matched_products(item, policy))
        for product in core.matched_products(item, policy):
            excluding = dataclasses.replace(policy, excluded_products=(product,))
            assert core.filter_reason(item, excluding) == "excluded-product"
    [products] = found
    return products


@pytest.mark.parametrize("preset", PRESETS)
def test_every_preset_product_has_a_source_or_package_rule_or_is_noted(preset):
    cfg_path = EXAMPLES / preset / "config.yml"
    cfg = load_config(cfg_path, _dummy_env(cfg_path))
    policy = load_policy(EXAMPLES / preset / "watchlist.json")
    readme = (EXAMPLES / preset / "README.md").read_text(encoding="utf-8")
    note = next(line for line in readme.splitlines() if line.startswith("- No dedicated source:"))
    noted = set(re.findall(r"`([a-z0-9-]+)`", note))
    hosts = [urlsplit(source["url"]).hostname for source in cfg.sources if source["type"] != "kev"]

    for product in policy.products:
        versioned = {"php8.*": "php8.4", "postgresql*": "postgresql-17"}
        packages = [versioned.get(pattern, pattern) for pattern in policy.debian_source_packages]
        packaged = any(product.id in _debian_products(policy, package) for package in packages)
        sourced = any(host == domain or host.endswith("." + domain) for host in hosts for domain in product.domains)
        built_in = cfg.adobe_commerce and product.id in ("magento", "adobe-commerce")
        assert packaged or sourced or built_in or product.id in noted, f"{preset}: nothing can match {product.id}"


@pytest.mark.parametrize("preset", PRESETS)
def test_a_debian_advisory_is_recorded_under_the_product_of_its_package(preset):
    """Routes match on the recorded product, so a package that passes the scope must also name its product."""
    policy = load_policy(EXAMPLES / preset / "watchlist.json")
    expected = {
        "devops-stack": {
            "apache2": "apache-httpd",
            "containerd": "docker-engine",
            "docker.io": "docker-engine",
            "linux": "linux-kernel",
            "postgresql-17": "postgresql",
            "valkey": "redis",
        },
        "magento-agency": {
            "apache2": "apache-httpd",
            "composer": "composer-tool",
            "linux": "linux-edge",
            "mysql-8.0": "mariadb",
            "php8.4": "php-core",
            "rabbitmq-server": "rabbitmq",
        },
    }[preset]
    missing = {package for package, product in expected.items() if product not in _debian_products(policy, package)}
    assert not missing


@pytest.mark.parametrize(
    ("preset", "source_id", "feed_title", "title", "link", "product"),
    [
        (
            "devops-stack",
            "gitlab-patch-releases",
            "GitLab Patch Releases",
            "GitLab Patch Release: 99.0.1",
            "https://docs.gitlab.com/releases/patches/patch-release-gitlab-99-0-1-released/",
            "gitlab",
        ),
        (
            "devops-stack",
            "kubernetes-cve",
            "Kubernetes Vulnerability Announcements - CVE Feed",
            "CVE-2099-0001: synthetic issue",
            "https://github.example.com/kubernetes/issues/1",
            "kubernetes",
        ),
    ],
)
def test_preset_feed_items_match_their_product(preset, source_id, feed_title, title, link, product):
    cfg_path = EXAMPLES / preset / "config.yml"
    cfg = load_config(cfg_path, _dummy_env(cfg_path))
    assert [source["type"] for source in cfg.sources if source["id"] == source_id] == ["rss"]
    body = (
        f'<rss version="2.0"><channel><title>{feed_title}</title><item><title>{title}</title>'
        f"<link>{link}</link><guid>g</guid></item></channel></rss>"
    ).encode()
    [item] = core._items(parse_rss(body))
    assert product in core.matched_products(item, load_policy(EXAMPLES / preset / "watchlist.json"))


@pytest.mark.parametrize(
    ("preset", "text", "expected"),
    [
        ("devops-stack", "Red Hat Enterprise Linux security update", ()),
        ("devops-stack", "Linux kernel privilege escalation", ("linux-kernel",)),
        ("devops-stack", "Flaw in a docker image of another tool", ()),
        ("devops-stack", "Flaw in the image docker.io/library/tool", ()),
        ("devops-stack", "Docker Desktop escape", ("docker-engine",)),
        ("devops-stack", "runc container breakout", ("docker-engine",)),
        ("magento-agency", "Flaw in a PHP library and the email composer of a CMS", ()),
        ("magento-agency", "curl plugin of another product", ()),
        ("magento-agency", "composer/composer command injection", ("composer-tool",)),
        ("magento-agency", "PHP 8.4 parser flaw", ("php-core",)),
        # The names that the CISA KEV catalogue gives these products.
        ("magento-agency", "PHP Group PHP: PHP Memory Corruption Vulnerability", ("php-core",)),
        ("magento-agency", "PHP PHP: PHP-CGI Query String Parameter Vulnerability", ("php-core",)),
        ("magento-agency", "PHP FastCGI Process Manager (FPM): Buffer Overflow Vulnerability", ("php-core",)),
        ("magento-agency", "PHP PHP-Nuke: PHP-Nuke SQL Injection Vulnerability", ()),
        ("magento-agency", "Apache HTTP Server: Improper Escaping of Output", ("apache-httpd",)),
        ("devops-stack", "Apache HTTP Server: Improper Escaping of Output", ("apache-httpd",)),
        ("devops-stack", "Red Hat Security Advisory: httpd:2.4 security update", ("apache-httpd",)),
        ("devops-stack", "Red Hat Security Advisory: kernel-rt security update", ("linux-kernel",)),
        ("devops-stack", "Apache Tomcat: Path Equivalence Vulnerability", ()),
    ],
)
def test_preset_aliases_are_narrow(preset, text, expected):
    policy = load_policy(EXAMPLES / preset / "watchlist.json")
    item = core.Item("g", text, "https://vendor.example.com/a", "", None, ())
    assert core.matched_products(item, policy) == expected
