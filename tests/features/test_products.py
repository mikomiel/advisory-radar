"""The product catalogue and the picker that copies it into the watchlist and the sources."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from advisory_radar import core, nvd, products, watchlist
from advisory_radar import web as web_module
from advisory_radar.runtime import Runtime
from advisory_radar.settings import save_settings
from advisory_radar.state import SourceError, serialize_json
from advisory_radar.web import create_app

TOKEN = "secret-token-0123456789abcdef"
DSA = "https://www.debian.org/security/dsa.rdf"
#: Words that match far more than the product: a watchlist id is an alias too, so none may be an id or an alias.
TOO_GENERAL = {"php", "composer", "curl", "docker", "vault", "ray", "cursor", "wordpress", "linux", "github.com"}
FIELD = r"<input type='hidden' name='{}' value='([^']*)'>"
CATALOGUE = products.load_catalogue()
RAW = json.loads(products.CATALOGUE.read_text(encoding="utf-8"))


def selection(audience: str | None) -> list[products.CatalogueProduct]:
    return [row for row in CATALOGUE.products if audience is None or audience in row.audiences]


# --- the data -------------------------------------------------------------------------------------------------


def test_ids_are_unique_and_every_feed_is_https():
    ids = [row.id for row in CATALOGUE.products]
    assert len(ids) == len(set(ids)) >= 40
    feeds = [CATALOGUE.broad_feed, *(feed for row in CATALOGUE.products for feed in row.feeds)]
    assert all(feed.url.startswith("https://") for feed in feeds)
    # A feed that several products share is one source, so every row must describe it the same way.
    assert len({feed.url for feed in feeds}) == len(set(feeds))


def test_no_id_alias_or_domain_is_too_general():
    for row in CATALOGUE.products:
        assert not {text.lower() for text in (row.id, *row.aliases, *row.domains)} & TOO_GENERAL, row.id


@pytest.mark.parametrize("audience", [*products.AUDIENCES, None])
def test_every_audience_selection_is_a_valid_watchlist_under_the_size_cap(audience):
    chosen = selection(audience)
    document = products.extend_scope(None, chosen)
    policy = watchlist.parse_policy(document)
    assert [row.id for row in policy.products] == [row.id for row in chosen] != []
    assert len(serialize_json(document).encode()) <= watchlist.MAX_WATCHLIST_BYTES


def test_a_debian_advisory_names_the_product_of_its_package():
    """Routes and exclusions use the recorded product, and a Debian title holds little more than the package name."""
    examples = {"php8.*": "php8.4", "mariadb*": "mariadb-10.11", "mysql-*": "mysql-8.0", "postgresql*": "postgresql-17"}
    policy = watchlist.parse_policy(products.extend_scope(None, CATALOGUE.products, narrow_packages=True))
    for row in CATALOGUE.products:
        for pattern in row.debian_packages:
            title = f"DSA-9999-1 {examples.get(pattern, pattern)} -- security update"
            item = core.Item("1", title, "https://lists.debian.org/x", "", None, ())
            assert core.filter_reason(item, policy) == "", title
            assert core.matched_products(item, policy) == (row.id,), title


def test_the_debian_feed_belongs_to_exactly_the_products_with_debian_packages():
    for row in CATALOGUE.products:
        assert bool(row.debian_packages) == (DSA in {feed.url for feed in row.feeds}), row.id


@pytest.mark.parametrize(
    "text",
    [
        "Paymenter vulnerable to stored XSS. Package ecosystem: composer",
        "Dgraph leaks a token. Reproduce with curl and docker run",
        "Example Slider plugin for WordPress has an SQL injection",
        "Apache MINA SSHD accepts a crafted packet",
        "Linux remote memory corruption in a driver",
        "A PHP library reads arbitrary files",
        "PHP PHPMailer: PHPMailer Command Injection Vulnerability",
        "PHP PHP-Nuke: PHP-Nuke SQL Injection Vulnerability",
        "WordPress WordPress Example Plugin: WordPress Example Plugin SQL Injection Vulnerability",
        "WordPress Foundation WordPress Example Plugin: SQL Injection Vulnerability",
        "Red Hat Security Advisory: php-pear security update",
        "WordPress File Manager Plugin: WordPress File Manager Plugin Remote Code Execution Vulnerability",
        "WebPros cPanel & WHM and WP2 (WordPress Squared): Missing Authentication Vulnerability",
        "Red Hat Security Advisory: OpenShift Container Platform 4.20 security update",
        "Jupyter server ecosystem: npm transformers helper",
    ],
)
def test_known_false_matches_are_out_of_scope(text):
    item = core.Item("1", text, "https://github.com/advisories/GHSA-0000", "", None, ())
    policy = watchlist.parse_policy(products.extend_scope(None, CATALOGUE.products))
    assert core.matched_products(item, policy) == ()


@pytest.mark.parametrize(
    ("product", "text"),
    [
        # Vendor, product and title of a row in the CISA KEV catalogue.
        ("php-core", "PHP Group PHP: PHP Memory Corruption Vulnerability"),
        ("php-core", "PHP PHP: PHP-CGI Query String Parameter Vulnerability"),
        (
            "php-core",
            "PHP FastCGI Process Manager (FPM): PHP FastCGI Process Manager (FPM) Buffer Overflow Vulnerability",
        ),
        ("apache-httpd", "Apache HTTP Server: Apache HTTP Server Path Traversal Vulnerability"),
        ("docker-engine", "Docker Desktop Community Edition: Docker Desktop Community Edition Privilege Escalation"),
        ("elasticsearch", "Elastic Kibana: Kibana Arbitrary Code Execution"),
        ("forgejo", "Gitea Gitea: Gitea Authentication Bypass Vulnerability"),
        ("gitlab", "GitLab Community and Enterprise Editions: GitLab Improper Access Control Vulnerability"),
        ("grafana", "Grafana Labs Grafana: Grafana Path Traversal Vulnerability"),
        ("jenkins", "Jenkins Jenkins Command Line Interface (CLI): Jenkins CLI Path Traversal Vulnerability"),
        ("langflow", "Langflow Langflow: Langflow Missing Authentication Vulnerability"),
        ("linux-kernel", "Linux Kernel: Linux Kernel Use-After-Free Vulnerability"),
        ("litellm", "BerriAI LiteLLM: BerriAI LiteLLM SQL Injection Vulnerability"),
        ("magento", "Adobe Commerce and Magento: Adobe Commerce and Magento Improper Input Validation Vulnerability"),
        ("n8n", "n8n n8n: n8n Improper Control of Dynamically-Managed Code Resources Vulnerability"),
        ("openssh", "OpenBSD OpenSSH: OpenSSH Race Condition Vulnerability"),
        ("redis", "Redis Debian-specific Redis Servers: Debian-specific Redis Server Lua Sandbox Escape Vulnerability"),
        ("synology", "Synology DiskStation Manager (DSM): Synology DSM Input Validation Vulnerability"),
        ("wordpress-core", "WordPress Core: WordPress Core SQL Injection Vulnerability"),
        # Red Hat names the package.
        ("apache-httpd", "Red Hat Security Advisory: httpd:2.4 security update"),
        ("linux-kernel", "Red Hat Security Advisory: kernel security, bug fix, and enhancement update"),
        ("linux-kernel", "Red Hat Security Advisory: kernel-rt security update"),
        ("mariadb", "Red Hat Security Advisory: mariadb:10.11 security update"),
        ("php-core", "Red Hat Security Advisory: php:8.2 security update"),
        ("php-core", "Red Hat Security Advisory: php security update"),
    ],
)
def test_a_product_is_found_under_the_names_that_the_catalogues_give_it(product, text):
    item = core.Item("1", text, "https://advisories.example.com/1", "", None, ())
    policy = watchlist.parse_policy(products.extend_scope(None, CATALOGUE.products))
    assert core.matched_products(item, policy) == (product,)


@pytest.mark.parametrize(
    ("vendor", "product", "expected"),
    [
        ("F5", "NGINX Open Source", ("nginx",)),
        ("PHP Group", "PHP", ("php-core",)),
        ("PHP", "PHP", ("php-core",)),
        ("PHP", "PHP-Nuke", ()),
        ("WordPress", "WordPress", ("wordpress-core",)),
        ("WordPress Foundation", "WordPress", ("wordpress-core",)),
        ("WordPress", "WordPress Example Plugin", ()),
        ("WordPress Foundation", "WordPress Example Plugin", ()),
        ("Example", "WordPress", ()),
    ],
)
def test_a_product_is_found_under_the_vendor_and_product_of_an_nvd_record(vendor, product, expected):
    [(_, names)], _ = nvd._affected([{"affectedData": [{"vendor": vendor, "product": product}]}])
    item = core.Item("1", "", "", "", None, (), names=names)
    policy = watchlist.parse_policy(products.extend_scope(None, CATALOGUE.products))
    assert core.matched_products(item, policy) == expected


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["products"].append(copy.deepcopy(d["products"][0])),
        lambda d: d["products"][0].update(id="Not An Id"),
        lambda d: d["products"][0].update(aliases=[]),
        lambda d: d["products"][0].update(audiences=["everyone"]),
        lambda d: d["products"][0].update(name=" "),
        lambda d: d["products"][0].update(extra=1),
        lambda d: d["products"][0].pop("feeds"),
        lambda d: d["broad_feed"].update(url="http://feeds.example.com/x"),
        lambda d: d["broad_feed"].update(url="https://feeds.example.com/${TOKEN}"),
        lambda d: d["broad_feed"].update(type="webhook"),
        lambda d: d["broad_feed"].update(security_only="yes"),
        lambda d: d["broad_feed"].update(max_age_days=0),
        lambda d: d["broad_feed"].update(max_age_days=True),
        lambda d: d.update(schema="other"),
    ],
)
def test_the_loader_refuses_a_malformed_catalogue(change):
    document = copy.deepcopy(RAW)
    products.parse_catalogue(document)
    change(document)
    with pytest.raises(SourceError):
        products.parse_catalogue(document)


# --- the picker -----------------------------------------------------------------------------------------------


@pytest.fixture
def panel(tmp_path):
    path = tmp_path / "config.yml"
    path.write_text(
        yaml.safe_dump(
            {
                "sources": [{"id": "vendor", "type": "rss", "url": "https://feeds.example.com/a.xml"}],
                "notifiers": [{"id": "chat", "type": "webhook", "url": "https://hooks.example.com/x"}],
                "state_path": str(tmp_path / "data" / "state.json"),
            }
        )
    )
    env = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}
    client = TestClient(create_app(Runtime.build(path, env), env, resolve=lambda host: ("93.184.216.34",)))
    login = client.post("/login", data={"token": TOKEN}, follow_redirects=False)
    client.cookies.set("advisory_radar_session", login.cookies.get("advisory_radar_session"))
    return client


def scope_path(tmp_path: Path) -> Path:
    return tmp_path / "data" / "watchlist.json"


def write_scope(tmp_path: Path, **overrides) -> dict:
    document = {
        "schema": watchlist.SCHEMA,
        "debian_source_packages": ["bash"],
        "excluded_products": [],
        "products": [{"id": "mine", "aliases": ["my own words"], "domains": []}],
        **overrides,
    }
    scope_path(tmp_path).parent.mkdir(exist_ok=True)
    scope_path(tmp_path).write_text(json.dumps(document))
    return document


def read_scope(tmp_path: Path) -> dict:
    return json.loads(scope_path(tmp_path).read_text())


def added_urls(tmp_path: Path) -> list[str]:
    path = tmp_path / "data" / "settings.json"
    if not path.exists():
        return []
    return [entry["url"] for entry in json.loads(path.read_text())["settings"].get("sources_added", [])]


def envelope(client: TestClient) -> dict:
    page = client.get("/watchlist/products").text
    fields = {name: re.search(FIELD.format(name), page).group(1) for name in ("scope", "revision", "fingerprint")}
    return {**fields, "csrf": re.search(r'name="csrf" value="([0-9a-f]{64})"', page).group(1)}


def pick(client: TestClient, state: dict | None = None, **fields):
    return client.post("/watchlist/products", data={**(state or envelope(client)), **fields}, follow_redirects=False)


def test_nothing_is_preselected_and_the_page_names_what_is_missing(panel):
    page = panel.get("/watchlist/products").text
    assert " checked" not in page
    assert page.count("name='product'") == len(CATALOGUE.products)
    assert "no feed of its own; found only through a broad source" in page
    assert "release news, noisy" in page
    assert "narrows the scope" in page
    assert "without a product filter" in page


def test_an_unknown_audience_is_not_repeated_on_the_page(panel):
    page = panel.get("/watchlist/products", params={"audience": "no-such-group"}).text
    assert "no-such-group" not in page and page.count("name='product'") == len(CATALOGUE.products)


def test_the_audience_filters_the_checklist(panel):
    page = panel.get("/watchlist/products?audience=ai").text
    assert page.count("name='product'") == len(selection("ai"))
    assert "value='langflow'" in page and "value='jenkins'" not in page


def test_a_pick_writes_ordinary_rows_and_only_security_feeds(panel, tmp_path):
    saved = pick(panel, product=["n8n", "openssl", "gitlab"])
    assert saved.status_code == 303
    document = read_scope(tmp_path)
    watchlist.parse_policy(document)
    assert [row["id"] for row in document["products"]] == ["n8n", "gitlab", "openssl"]
    assert document["debian_source_packages"] == ["openssl"]  # the default's "*" would keep every Debian advisory
    assert added_urls(tmp_path) == ["https://community.n8n.io/c/security-advisories/40.rss", DSA]
    page = panel.get(saved.headers["location"]).text
    assert "Products added: 3. Sources added: 2." in page
    assert "narrows the scope" not in page
    assert "name='product' value='n8n'" not in page


def test_without_a_debian_package_the_package_list_keeps_everything(panel, tmp_path):
    assert pick(panel, product="ollama").status_code == 303
    assert read_scope(tmp_path)["debian_source_packages"] == ["*"]


def test_the_first_debian_source_narrows_a_package_pattern_that_had_no_effect(panel, tmp_path):
    """The scope must not depend on the order of the saves: one audience at a time is what the docs suggest."""
    assert pick(panel, product="ollama").status_code == 303
    assert "it has no effect" in panel.get("/watchlist/products").text
    saved = pick(panel, product="openssl")
    assert read_scope(tmp_path)["debian_source_packages"] == ["openssl"]
    page = panel.get(saved.headers["location"]).text
    assert "Debian advisories are now kept only for" in page and "every Debian package" not in page
    policy = watchlist.parse_policy(read_scope(tmp_path))
    for package, kept in (("thunderbird", False), ("openssl", True)):
        item = core.Item("1", f"DSA-9999-1 {package} - security update", "https://lists.debian.org/x", "", None, ())
        assert core.passes_filter(item, policy) is kept


def test_a_listed_catalogue_product_keeps_its_debian_packages_when_the_pattern_is_narrowed(panel, tmp_path):
    rows = [{"id": "nginx", "aliases": ["nginx"], "domains": []}]
    write_scope(tmp_path, products=rows, debian_source_packages=["*", "bash"])
    assert pick(panel, product="openssl").status_code == 303
    assert read_scope(tmp_path)["debian_source_packages"] == ["bash", "nginx", "openssl"]


def test_the_packages_of_a_product_the_catalogue_does_not_know_are_not_dropped(panel, tmp_path):
    rows = [{"id": "my-daemon", "aliases": ["my-daemon"], "domains": []}]
    write_scope(tmp_path, products=rows, debian_source_packages=["*"])
    assert "a product that is not in this catalogue" in panel.get("/watchlist/products").text
    assert pick(panel, product="openssl").status_code == 303
    assert read_scope(tmp_path)["debian_source_packages"] == ["*"]


def test_a_listed_product_without_its_security_feed_is_named(panel, tmp_path):
    write_scope(tmp_path, products=[{"id": "openssl", "aliases": ["openssl"], "domains": []}])
    text = "a security feed of theirs is not among your sources"
    assert text in panel.get("/watchlist/products").text
    assert pick(panel, product="openssl").status_code == 303
    assert added_urls(tmp_path) == [DSA] and text not in panel.get("/watchlist/products").text


def test_a_package_pattern_that_a_debian_source_already_uses_stays(panel, tmp_path):
    assert pick(panel, product="openssl").status_code == 303
    write_scope(tmp_path, products=[{"id": "nginx", "aliases": ["nginx"], "domains": []}], debian_source_packages=["*"])
    page = panel.get("/watchlist/products").text
    assert "Tick the box above the button" in page and "name='narrow' value='1'>" in page, "offered, not ticked"
    assert pick(panel, product="openssl").status_code == 303
    assert read_scope(tmp_path)["debian_source_packages"] == ["*"]
    saved = pick(panel, narrow="1")
    assert (
        saved.status_code == 303
        and "Debian advisories are now kept only for" in panel.get(saved.headers["location"]).text
    )
    assert read_scope(tmp_path)["debian_source_packages"] == ["nginx", "openssl"]
    assert "name='narrow'" not in panel.get("/watchlist/products").text


def test_existing_rows_stay_and_nothing_is_duplicated(panel, tmp_path):
    mine = write_scope(tmp_path, products=[{"id": "openssl", "aliases": ["my own words"], "domains": []}])
    assert pick(panel, product=["openssl", "nginx"]).status_code == 303
    first = read_scope(tmp_path)
    assert first["products"][0] == mine["products"][0]
    assert [row["id"] for row in first["products"]] == ["openssl", "nginx"]
    assert first["debian_source_packages"][0] == "bash"
    urls = added_urls(tmp_path)
    assert pick(panel, product=["openssl", "nginx"], feed=f"openssl {DSA}").status_code == 400
    assert read_scope(tmp_path) == first and added_urls(tmp_path) == urls == list(dict.fromkeys(urls))


def test_a_feed_for_a_present_product_brings_its_debian_packages(panel, tmp_path):
    """Without the package pattern the new Debian source would drop exactly the advisories it was added for."""
    write_scope(tmp_path, products=[{"id": "openssl", "aliases": ["openssl"], "domains": []}])
    assert f"name='feed' value='openssl {DSA}'" in panel.get("/watchlist/products").text
    assert pick(panel, feed=f"openssl {DSA}").status_code == 303
    assert read_scope(tmp_path)["debian_source_packages"] == ["bash", "openssl"]
    assert added_urls(tmp_path) == [DSA]


@pytest.mark.parametrize("interrupted", [True, False])
def test_missing_debian_packages_can_be_added_when_the_feed_is_already_a_source(
    panel, tmp_path, monkeypatch, interrupted
):
    openssl = {"id": "openssl", "aliases": ["openssl"], "domains": []}
    write_scope(tmp_path, products=[openssl])
    assert "drops the Debian advisories" not in panel.get("/watchlist/products").text, "there is no Debian source"

    def fail(*args, **kwargs):
        raise OSError("disk full")

    if interrupted:
        with monkeypatch.context() as patch:
            patch.setattr(watchlist, "save_json", fail)
            assert pick(panel, feed=f"openssl {DSA}").status_code == 500
    else:
        assert pick(panel, product="nginx").status_code == 303, "another product brings the shared feed"
    assert DSA in added_urls(tmp_path) and "openssl" not in read_scope(tmp_path)["debian_source_packages"]
    page = panel.get("/watchlist/products").text
    assert "drops the Debian advisories about their packages: OpenSSL." in page
    assert page.count("add its Debian packages to your list") == 1
    before = added_urls(tmp_path)
    assert pick(panel, feed=f"openssl {DSA}").status_code == 303
    assert "openssl" in read_scope(tmp_path)["debian_source_packages"] and added_urls(tmp_path) == before
    assert "drops the Debian advisories" not in panel.get("/watchlist/products").text


def test_no_notice_asks_for_a_box_that_the_page_does_not_have(panel, tmp_path):
    openssl = {"id": "openssl", "aliases": ["openssl"], "domains": []}
    write_scope(tmp_path, products=[openssl, {"id": "nginx", "aliases": ["nginx"], "domains": []}])
    assert "Choose the audience All" in panel.get("/watchlist/products?audience=ai").text
    write_scope(tmp_path, products=[openssl], excluded_products=["OpenSSL"])
    assert "is not among your sources" not in panel.get("/watchlist/products").text
    assert pick(panel, product="nginx").status_code == 303
    page = panel.get("/watchlist/products").text
    assert DSA in added_urls(tmp_path) and "drops the Debian advisories" not in page
    assert pick(panel, feed=f"openssl {DSA}").status_code == 400


def test_narrowing_without_a_debian_package_is_refused(panel, tmp_path):
    assert pick(panel, product="openssl").status_code == 303
    scope_path(tmp_path).unlink()
    refused = pick(panel, product="ollama", narrow="1")
    assert refused.status_code == 400 and "Clear the box to keep every Debian advisory" in refused.text
    assert "value='ollama' checked" in refused.text and not scope_path(tmp_path).exists()
    assert pick(panel, product="ollama").status_code == 303
    assert read_scope(tmp_path)["debian_source_packages"] == ["*"]


def test_a_watchlist_path_that_is_not_live_yet_refuses_the_save(panel, tmp_path):
    before = write_scope(tmp_path)
    path = tmp_path / "config.yml"
    path.write_text(path.read_text() + f"watchlist: {tmp_path / 'data' / 'other.json'}\n")
    refused = pick(panel, product="n8n")
    assert refused.status_code == 400 and "not live yet" in refused.text
    assert read_scope(tmp_path) == before and not added_urls(tmp_path)


def test_noisy_and_broad_feeds_are_added_only_when_ticked(panel, tmp_path):
    noisy = "https://docs.gitlab.com/releases/patch-releases.xml"
    assert pick(panel, product="gitlab", feed=f"gitlab {noisy}", broad="1").status_code == 303
    assert added_urls(tmp_path) == [noisy, CATALOGUE.broad_feed.url]


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"broad": "1"},  # a source without a scope would judge everything
        {"product": "no-such-product"},
        {"feed": "gitlab https://feeds.example.com/other.xml"},
        {"feed": "gitlab https://docs.gitlab.com/releases/patch-releases.xml"},  # its product is not in the list
    ],
)
def test_an_unusable_selection_writes_nothing(panel, tmp_path, fields):
    refused = pick(panel, **fields)
    assert refused.status_code == 400 and "Nothing was saved" in refused.text
    assert not scope_path(tmp_path).exists() and not added_urls(tmp_path)


def test_a_configured_source_that_is_off_is_not_shown_as_working(panel, tmp_path):
    entry = {"id": "dsa", "type": "rss", "url": DSA, "enabled": False}
    save_settings(tmp_path / "data" / "settings.json", {"sources_added": [entry]}, now=1)
    assert "source is off" in panel.get("/watchlist/products").text
    assert pick(panel, product="openssl").status_code == 303
    assert added_urls(tmp_path) == [DSA]


def test_an_excluded_product_cannot_be_picked(panel, tmp_path):
    before = write_scope(tmp_path, excluded_products=["nginx"])
    assert "name='product' value='nginx'" not in panel.get("/watchlist/products").text
    assert "excludes nginx" in pick(panel, product="nginx").text
    assert read_scope(tmp_path) == before and not added_urls(tmp_path)


def test_a_list_over_the_size_cap_is_refused_and_keeps_the_ticks(panel, tmp_path):
    before = write_scope(
        tmp_path, products=[{"id": "mine", "aliases": ["a" * (watchlist.MAX_WATCHLIST_BYTES - 400)], "domains": []}]
    )
    refused = pick(panel, product=["nginx", "jenkins"])
    assert refused.status_code == 400
    assert "the watchlist was refused" in refused.text and str(watchlist.MAX_WATCHLIST_BYTES) in refused.text
    assert "value='nginx' checked" in refused.text
    assert read_scope(tmp_path) == before and not added_urls(tmp_path)


def test_a_page_older_than_an_identical_save_writes_nothing(panel, tmp_path):
    """A save of the same settings moves the revision only, and the watchlist is written before the overlay."""
    assert pick(panel, product="n8n", feed=[]).status_code == 303
    before = scope_path(tmp_path).read_bytes()
    state = envelope(panel)
    path = tmp_path / "data" / "settings.json"
    core_settings = json.loads(path.read_text())["settings"] if path.exists() else {}
    web_module.save_settings(path, core_settings, now=1)
    assert pick(panel, state, product="openssl").status_code == 409
    assert scope_path(tmp_path).read_bytes() == before


def test_a_first_list_keeps_every_package_of_a_debian_source_that_is_already_there(panel, tmp_path):
    assert pick(panel, product="openssl").status_code == 303
    scope_path(tmp_path).unlink()
    assert "name='narrow' value='1' checked" in panel.get("/watchlist/products").text, "and the box is cleared here"
    assert pick(panel, product="nginx").status_code == 303
    assert read_scope(tmp_path)["debian_source_packages"] == ["*"]


def test_the_picker_does_not_promise_more_than_the_scope_in_force(panel, tmp_path):
    write_scope(tmp_path, products=[], debian_source_packages=["openssl"])
    page = panel.get("/watchlist/products").text
    assert "every advisory is judged" not in page and "apply all the same" in page
    path = tmp_path / "config.yml"
    path.write_text(path.read_text() + f"watchlist: {tmp_path / 'data' / 'custom.json'}\n")
    env = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}
    other = TestClient(create_app(Runtime.build(path, env), env, resolve=lambda host: ("93.184.216.34",)))
    login = other.post("/login", data={"token": TOKEN}, follow_redirects=False)
    other.cookies.set("advisory_radar_session", login.cookies.get("advisory_radar_session"))
    assert "every pass fails" in other.get("/watchlist/products").text
    assert pick(other, product="openssl").status_code == 303
    assert "every pass fails" not in other.get("/watchlist/products").text


def test_a_stale_page_writes_nothing(panel, tmp_path):
    state = envelope(panel)
    before = write_scope(tmp_path)
    assert pick(panel, state, product="n8n").status_code == 409
    state = envelope(panel)
    save_settings(tmp_path / "data" / "settings.json", {"poll_interval": "30m"}, now=1)
    assert pick(panel, state, product="n8n").status_code == 409
    assert read_scope(tmp_path) == before and not added_urls(tmp_path)


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (OSError("disk full"), 500),
        (web_module.StaleSettings("moved"), 409),
        (web_module.ConfigError("too <b>large</b>"), 400),
    ],
)
@pytest.mark.parametrize("listed", [True, False])
def test_sources_that_cannot_be_saved_change_nothing(panel, tmp_path, monkeypatch, error, status, listed):
    def fail(*args, **kwargs):
        raise error

    before = write_scope(tmp_path) if listed else None
    with monkeypatch.context() as patch:
        patch.setattr(web_module, "save_settings", fail)
        failed = pick(panel, product="n8n")
    assert failed.status_code == status
    assert "Nothing was changed" in failed.text and "too <b>" not in failed.text
    assert (read_scope(tmp_path) if scope_path(tmp_path).exists() else None) == before
    assert not added_urls(tmp_path)
    assert pick(panel, product="n8n").status_code == 303
    assert added_urls(tmp_path) == ["https://community.n8n.io/c/security-advisories/40.rss"]


@pytest.mark.parametrize("listed", [True, False])
def test_a_save_that_stops_between_the_writes_never_shows_a_product_as_covered(panel, tmp_path, monkeypatch, listed):
    before = write_scope(tmp_path) if listed else None
    url = "https://community.n8n.io/c/security-advisories/40.rss"

    def fail(*args, **kwargs):
        assert added_urls(tmp_path) == [url], "the sources are on the disk before the products"
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(watchlist, "save_json", fail)
        failed = pick(panel, product="n8n")
    assert failed.status_code == 500 and "the products were not" in failed.text
    assert (read_scope(tmp_path) if scope_path(tmp_path).exists() else None) == before
    assert "name='product' value='n8n'" in panel.get("/watchlist/products").text
    assert pick(panel, product="n8n").status_code == 303
    assert "n8n" in [row["id"] for row in read_scope(tmp_path)["products"]] and added_urls(tmp_path) == [url]


@pytest.mark.parametrize("listed", [True, False])
def test_the_debian_packages_of_an_interrupted_save_can_be_finished(panel, tmp_path, monkeypatch, listed):
    if listed:
        write_scope(
            tmp_path, products=[{"id": "nginx", "aliases": ["nginx"], "domains": []}], debian_source_packages=["*"]
        )

    def fail(*args, **kwargs):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(watchlist, "save_json", fail)
        assert pick(panel, product="openssl").status_code == 500
    assert added_urls(tmp_path) == [DSA]
    ticked = "name='narrow' value='1' checked" in panel.get("/watchlist/products").text
    assert ticked is not listed, "a saved pattern may be meant"
    assert pick(panel, product="openssl", narrow="1").status_code == 303
    assert "*" not in read_scope(tmp_path)["debian_source_packages"]


def test_a_pick_of_sources_alone_is_refused_when_the_list_changes_meanwhile(panel, tmp_path, monkeypatch):
    assert pick(panel, product="n8n").status_code == 303
    before = added_urls(tmp_path)
    original = watchlist.save_watchlist

    def raced(path, build, **options):
        write_scope(tmp_path, products=[])  # another tab removes the last product after the page's own check
        return original(path, build, **options)

    with monkeypatch.context() as patch:
        patch.setattr(watchlist, "save_watchlist", raced)
        refused = pick(panel, broad="1")
    assert refused.status_code == 409 and added_urls(tmp_path) == before
    assert read_scope(tmp_path)["products"] == []


def test_the_new_sources_go_live_after_the_products_are_written(panel, tmp_path, monkeypatch):
    listed = []
    reload = Runtime.reload

    def watched(self, **kwargs):
        listed.append([row["id"] for row in read_scope(tmp_path)["products"]])
        return reload(self, **kwargs)

    monkeypatch.setattr(Runtime, "reload", watched)
    assert pick(panel, product="n8n").status_code == 303
    assert listed == [["n8n"]]


def test_a_missing_or_wrong_form_token_is_refused(panel, tmp_path):
    state = envelope(panel)
    assert pick(panel, {**state, "csrf": "0" * 64}, product="n8n").status_code == 403
    assert pick(panel, {k: v for k, v in state.items() if k != "csrf"}, product="n8n").status_code == 403
    assert not scope_path(tmp_path).exists()


def test_the_picker_needs_a_login(panel):
    state = envelope(panel)
    panel.cookies.clear()
    assert panel.get("/watchlist/products", follow_redirects=False).headers["location"] == "/login"
    assert pick(panel, state, product="n8n").headers["location"] == "/login"


def test_submitted_and_catalogue_text_is_escaped(panel, monkeypatch):
    bad = "<script>alert(1)</script>"
    document = copy.deepcopy(RAW)
    document["products"][0]["name"] = bad
    monkeypatch.setattr(products, "load_catalogue", lambda: products.parse_catalogue(document))
    assert bad not in panel.get("/watchlist/products", params={"audience": f"'>{bad}"}).text
    assert bad not in pick(panel, product=bad, audience=f"'>{bad}").text


def test_an_unreadable_watchlist_is_not_replaced(panel, tmp_path):
    state = envelope(panel)
    write_scope(tmp_path)
    scope_path(tmp_path).write_text("{")
    assert "cannot be added" in panel.get("/watchlist/products").text
    assert pick(panel, state, product="n8n").status_code == 400
    assert scope_path(tmp_path).read_text() == "{"
