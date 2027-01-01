"""The time of each product's last match, and the notices that say when silence is not safety."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from advisory_radar import core, inventory, pipeline, watchlist
from advisory_radar import web as web_module
from advisory_radar.adobe import Bulletin
from advisory_radar.runtime import Runtime
from advisory_radar.sources import RssSource, WebhookSource
from advisory_radar.state import SourceError, load_state_document, save_state
from advisory_radar.web import create_app
from test_pipeline import queued_message

TOKEN = "secret-token-0123456789abcdef"
FEED_URL = "https://feeds.example.com/security.xml"
NOW = 1_800_000_000  # Fri, 15 Jan 2027 08:00:00 UTC
DAY = 86400
SILENT = "Nothing has arrived yet about"
UNSCOPED = "Every advisory of every source is judged"


def entry(title: str, day: int | None = 15, link: str = "https://news.example.com/a") -> str:
    date = f"<pubDate>{day:02} Jan 2027 07:00:00 +0000</pubDate>" if day else ""
    return f"<item><title>{title}</title><link>{link}</link><guid>{title}</guid>{date}</item>"


def at(day: int) -> int:
    return NOW - 3600 + (day - 15) * DAY


class Site:
    """One installation with one feed, which answers 304 while its content is unchanged."""

    def __init__(self, tmp_path: Path) -> None:
        self.path = tmp_path
        config = tmp_path / "config.yml"
        config.write_text(
            f"sources:\n  - id: vendor\n    type: rss\n    url: {FEED_URL}\n"
            "notifiers:\n  - id: chat\n    type: webhook\n    url: https://hooks.example.com/x\n"
            f"state_path: {tmp_path}/data/state.json\n"
        )
        env = {"ADVISORY_RADAR_AUTH_TOKEN": TOKEN}
        self.runtime = Runtime.build(config, env)
        self.client = TestClient(create_app(self.runtime, env, clock=lambda: float(NOW)))
        login = self.client.post("/login", data={"token": TOKEN}, follow_redirects=False)
        self.client.cookies.set("advisory_radar_session", login.cookies.get("advisory_radar_session"))

    def scope(self, *products: str, **overrides) -> None:
        document = {
            "schema": watchlist.SCHEMA,
            "debian_source_packages": ["*"],
            "excluded_products": [],
            "products": [{"id": product, "aliases": [product], "domains": []} for product in products],
            **overrides,
        }
        target = self.path / "data" / "watchlist.json"
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps(document))

    @property
    def state(self) -> dict:
        return load_state_document(self.runtime.cfg.state_path, core.STATE_SCHEMA, "state") or core.new_state()

    def write(self, **values) -> None:
        save_state(self.runtime.cfg.state_path, {**self.state, **values})

    def run(self, *entries: str, now: int = NOW, source=None) -> dict:
        body = f"<rss version='2.0'><channel><title>News</title>{''.join(entries)}</channel></rss>".encode()
        tag = f'"{len(body)}"'

        def http(method, url, headers, data):
            if url == FEED_URL:
                return (304, {}, b"") if headers.get("If-None-Match") == tag else (200, {"etag": tag}, body)
            if url == core.KEV_URL:
                return 200, {}, json.dumps({"catalogVersion": "1", "vulnerabilities": []}).encode()
            return (200, {}, b"") if method == "POST" else (404, {}, b"{}")

        sources = [source or RssSource("vendor", FEED_URL)]
        pipeline.run_pass(
            self.runtime.cfg, sources, [], http=http, clock=lambda: float(now), sleep=lambda seconds: None
        )
        return self.state

    def page(self, path: str) -> str:
        response = self.client.get(path)
        assert response.status_code == 200
        return response.text

    def last_match(self, product: str) -> str:
        row = re.search(rf"<tr><td><b>{product}</b>.*?</tr>", self.page("/watchlist")).group()
        return re.search(r"<td class='muted small'>([^<]*)</td>", row).group(1)


@pytest.fixture
def site(tmp_path) -> Site:
    return Site(tmp_path)


# --- the record -----------------------------------------------------------------------------------------------


def test_a_pass_records_the_newest_match_of_each_listed_product(site):
    site.scope("alpha", "beta", "gamma")
    state = site.run(entry("alpha 1", 12), entry("alpha 2", 14), entry("alpha 3", 13), entry("other", 15))
    assert state["product_matches"] == {"alpha": at(14)}, "an item of no listed product writes nothing"
    assert state["product_since"] == dict.fromkeys(("alpha", "beta", "gamma"), NOW)


def test_an_item_that_sends_nothing_counts(site):
    site.scope("nginx", "beta", excluded_products=["beta"])
    # Old history, a post that is no advisory, and an excluded product.
    nginx = entry("nginx 1.31 released", 14, "https://nginx.org/en/news")
    state = site.run(nginx, entry("beta", 13))
    assert state["pending"] == []
    assert state["product_matches"] == {"nginx": at(14), "beta": at(13)}


def test_an_item_already_known_does_not_move_an_undated_match(site):
    site.scope("alpha")
    site.run(entry("alpha 1", None))
    later = site.run(entry("alpha 1", None), entry("other"), now=NOW + DAY)
    assert later["product_matches"] == {"alpha": NOW}
    newer = site.run(entry("alpha 1", None), entry("alpha 2", None), now=NOW + 2 * DAY)
    assert newer["product_matches"] == {"alpha": NOW + 2 * DAY}


def test_an_undated_entry_that_names_a_known_cve_counts(site):
    site.scope("alpha")
    first, second = entry("alpha CVE-2099-0001", None), entry("alpha again CVE-2099-0001", None)
    site.run(first)
    assert site.run(first, second, now=NOW + DAY)["product_matches"] == {"alpha": NOW + DAY}


def pushed(title: str) -> dict:
    return {"vendor": [{"guid": title, "title": title, "link": "https://news.example.com/a", "summary": ""}]}


def full_queue() -> list[dict]:
    return [queued_message(f"CVE-2099-{number}", "critical") for number in range(3000, 3000 + core.DELIVERY_CAP)]


def test_a_webhook_entry_counts_when_it_is_pushed_and_not_while_it_waits(site):
    site.scope("alpha")
    hook = WebhookSource("vendor")
    site.write(webhook_inbox=pushed("alpha CVE-2099-0001"), pending=full_queue())
    site.run(source=hook)
    waiting = site.run(source=hook, now=NOW + DAY)
    assert waiting["webhook_inbox"]["vendor"], "the queue is full, so the entry stays in the inbox"
    assert waiting["product_matches"] == {"alpha": NOW}

    site.write(pending=[])
    assert not site.run(source=hook, now=NOW + 2 * DAY).get("webhook_inbox", {}).get("vendor")
    site.write(webhook_inbox=pushed("alpha again CVE-2099-0001"))
    assert site.run(source=hook, now=NOW + 3 * DAY)["product_matches"] == {"alpha": NOW + 3 * DAY}


def test_a_carried_item_counts_for_a_product_that_joined_the_list_later(site):
    class Down:
        id, kind = "vendor", "rss"

        def fetch(self, http, state):
            raise SourceError("down")

    site.scope("beta")
    site.write(pending=full_queue(), seeded={"vendor": True})
    assert site.run(entry("alpha and beta CVE-2099-0001", 14))["carry"]["vendor"]
    site.scope("alpha", "beta")
    assert site.run(source=Down(), now=NOW + 60)["product_matches"] == {"alpha": at(14), "beta": at(14)}


def test_a_date_in_the_future_counts_as_now(site):
    site.scope("alpha")
    assert site.run(entry("alpha", 30))["product_matches"] == {"alpha": NOW}


def test_a_product_that_left_the_list_is_pruned(site):
    site.scope("alpha", "beta")
    site.run(entry("alpha"), entry("beta"))
    site.scope("beta")
    state = site.run(entry("alpha"), entry("beta"), now=NOW + 60)
    assert (set(state["product_matches"]), set(state["product_since"])) == ({"beta"}, {"beta"})
    site.scope()
    assert not {"product_matches", "product_since"} & site.run(now=NOW + 120).keys()


@pytest.mark.parametrize("damage", ["text", ["alpha"], {"alpha": "soon", "beta": True}, {"alpha": NOW * 2}])
def test_a_malformed_record_is_replaced_by_the_next_pass(site, damage):
    site.scope("alpha", "beta")
    site.run(entry("alpha"))
    site.write(product_matches=damage, product_since=damage)
    state = site.run(entry("alpha"), now=NOW + 60)
    assert state["runs"][-1]["at"] == NOW + 60
    assert state["product_matches"] == {"alpha": at(15)}
    assert state["product_since"] == dict.fromkeys(("alpha", "beta"), NOW + 60)


def test_an_upgrade_reads_an_unchanged_feed_once_more(site):
    """The feed would answer 304 for weeks, and its product would look like one that no source names."""
    site.scope("alpha")
    state = site.run(entry("alpha"))
    del state["product_matches"], state["product_since"]
    save_state(site.runtime.cfg.state_path, state)
    assert site.run(entry("alpha"), now=NOW + 60)["product_matches"] == {"alpha": at(15)}


def test_the_built_in_adobe_reader_counts_for_its_products(site, monkeypatch):
    site.scope("magento", "alpha")
    object.__setattr__(site.runtime.cfg, "adobe_commerce", True)
    bulletins = [Bulletin("APSB99-01", 1, (), "https://helpx.example.com/1")]
    monkeypatch.setattr(core, "_adobe_list", lambda http, stored: tuple(bulletins))
    assert site.run()["product_matches"] == {"magento": NOW}
    assert site.run(now=NOW + 60)["product_matches"] == {"magento": NOW}
    bulletins.append(Bulletin("APSB99-02", 1, (), "https://helpx.example.com/2"))
    assert site.run(now=NOW + 120)["product_matches"] == {"magento": NOW + 120}


# --- the watchlist page ---------------------------------------------------------------------------------------


def test_the_page_shows_the_last_match_and_names_the_silent_products(site):
    site.scope("alpha", "beta", "gamma", excluded_products=["gamma"])
    site.run(entry("alpha"))
    assert (site.last_match("alpha"), site.last_match("beta")) == ("2027-01-15", "never")
    site.run(entry("alpha"), now=NOW + 7 * DAY - 1)
    assert SILENT not in site.page("/watchlist"), "too early to say"

    site.run(entry("alpha"), now=NOW + 7 * DAY)
    page = site.page("/watchlist")
    notice = re.search(rf"<p class='notice notice-warning'><strong>{SILENT}.*?</p>", page).group()
    assert re.findall("<code>(.*?)</code>", notice) == ["beta"], "an excluded product is silent on purpose"
    assert "href='/sources'" in notice and "href='/watchlist/products'" in notice
    assert page.index(notice) < page.index("<table>")

    site.run(entry("alpha"), entry("beta"), now=NOW + 7 * DAY + 60)
    assert SILENT not in site.page("/watchlist")


def test_a_product_added_later_has_its_own_seven_days(site):
    site.scope("alpha")
    site.run()
    site.scope("alpha", "beta")
    site.run(now=NOW + 7 * DAY)
    assert "</strong> <code>alpha</code>. In" in site.page("/watchlist")


def test_the_notice_names_at_most_ten_products(site):
    names = [f"product-{number}" for number in range(12)]
    site.scope(*names)
    site.write(product_since=dict.fromkeys(names, NOW - 7 * DAY), runs=[{"at": NOW}])
    page = site.page("/watchlist")
    assert "<code>product-9</code> and 2 more." in page
    assert "<code>product-10</code>" not in page


def test_a_hostile_product_name_is_escaped():
    """A list with such an id is refused before it gets here; the page must not depend on that."""
    name = "<script>alert(1)</script>"
    state = {"product_since": {name: NOW - 7 * DAY}, "runs": [{"at": NOW}]}
    rows = [{"id": name, "aliases": [], "domains": []}]
    for rendered in (web_module._silence_notice(state, rows, ()), web_module._product_rows(rows, state)):
        assert "&lt;script&gt;" in rendered and "<script" not in rendered


@pytest.mark.parametrize("damage", ["text", [1], {"alpha": "<b>"}, {"alpha": None}, {"alpha": 10**30}])
def test_a_malformed_record_does_not_break_the_page(site, damage):
    site.scope("alpha")
    site.write(product_matches=damage, product_since=damage, runs=[{"at": NOW}])
    assert site.last_match("alpha") == "unknown"
    site.write(product_since={"alpha": NOW - 7 * DAY})
    assert SILENT not in site.page("/watchlist"), "a damaged record is not a missing one"
    site.write(product_matches={}, runs=["text"])
    assert SILENT not in site.page("/watchlist")


def test_an_unreadable_state_leaves_the_list_editable(site):
    site.scope("alpha")
    site.runtime.cfg.state_path.write_text("{")
    with pytest.raises(SourceError):
        _ = site.state
    assert site.last_match("alpha") == "unknown"


# --- the dashboard --------------------------------------------------------------------------------------------


def test_the_dashboard_says_when_nothing_narrows_the_advisories(site):
    page = site.page("/")
    assert page.count(UNSCOPED) == 1 and "href='/watchlist/products'" in page
    site.scope()
    assert UNSCOPED in site.page("/"), "a saved list without products narrows nothing"
    site.scope("alpha")
    assert UNSCOPED not in site.page("/")


def test_an_inventory_ends_the_dashboard_notice(site):
    part = {"name": "left", "version": "1", "purl": "pkg:npm/left@1"}
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [part]}
    document = inventory.parse(json.dumps(sbom).encode(), name="sbom.json", now=NOW, origin="upload")
    inventory.save(inventory.inventory_path(site.runtime.cfg.state_path), document)
    assert UNSCOPED not in site.page("/")


def test_a_list_that_fails_every_pass_gets_no_dashboard_notice(site, tmp_path):
    object.__setattr__(site.runtime.cfg, "watchlist_path", tmp_path / "missing.json")
    assert UNSCOPED not in site.page("/")
    (tmp_path / "missing.json").write_text("{")
    assert UNSCOPED not in site.page("/")
