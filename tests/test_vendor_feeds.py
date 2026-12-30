"""Vendor feed shapes: php.net's release feed, nodejs.org's vulnerability posts, redirects and the Adobe link label."""

from __future__ import annotations

import datetime

import pytest

from advisory_radar import core, feeds, messages
from advisory_radar.config import DEFAULT_THRESHOLDS
from advisory_radar.pipeline import redact
from advisory_radar.sources import RssSource

NOW = int(datetime.datetime(2099, 12, 18, tzinfo=datetime.UTC).timestamp())
VERSIONS = ("9.6.1", "9.5.1", "9.4.1")


def php_feed() -> bytes:
    """php.net's release feed shape: only ``rel="enclosure"`` links, and the page in ``content src``."""
    entries = "".join(
        f"<entry><title>PHP {version} released!</title>"
        f"<id>http://php.net/releases/{version.replace('.', '_')}.php</id>"
        "<published>2099-12-17T00:00:00+00:00</published>"
        "<summary type='html'>There is a new PHP release in town!</summary>"
        f"<link rel='enclosure' href='/distributions/php-{version}.tar.gz'/>"
        f"<content src='http://php.net/releases/{version.replace('.', '_')}.php' type='application/xhtml+xml'/>"
        "</entry>"
        for version in VERSIONS
    )
    return f"<feed xmlns='http://www.w3.org/2005/Atom'><title>PHP.net releases</title>{entries}</feed>".encode()


def classify(items, http) -> dict:
    state = core.new_state()
    intel = core.Intel(http, {}, lambda: float(NOW), lambda s: None)
    core.classify_new(
        state,
        items,
        intel,
        frozenset(),
        True,
        NOW,
        "feeds.example.com",
        core.Policy((), (), ()),
        thresholds=DEFAULT_THRESHOLDS,
    )
    return state


def test_same_day_php_releases_give_one_alert_with_the_changelog_cves():
    source = RssSource("php-releases", "https://www.php.net/releases/feed.php")
    items = source.fetch(lambda *a: (200, {}, php_feed()), core.new_state()).items
    assert items[0].link == "https://php.net/releases/9_6_1.php"
    changelog = "".join(
        f'<section class="version" id="{version}"><time class="releasedate" datetime="2099-12-17">x</time>'
        "<li>Fixed (CVE-2099-1111)</li></section>"
        for version in VERSIONS
    ).encode()

    def http(method, url, headers, body):
        return (200, {}, changelog) if url == "https://www.php.net/ChangeLog-9.php" else (404, {}, b"")

    [entry] = classify(items, http)["pending"]
    assert entry["cves"] == ["CVE-2099-1111"]
    assert "<https://php.net/releases/9_6_1.php>" in entry["body"]
    assert all(version in entry["body"] for version in VERSIONS)


def test_an_alternate_link_still_wins_over_content_src():
    body = (
        b"<feed xmlns='http://www.w3.org/2005/Atom'><entry><title>t</title><id>i</id>"
        b"<link href='https://vendor.example.com/a'/><content src='https://vendor.example.com/b'/></entry></feed>"
    )
    assert feeds.parse_rss(body).items[0].link == "https://vendor.example.com/a"


def test_a_nodejs_post_is_enriched_whatever_its_title_says():
    link = "https://nodejs.org/en/blog/vulnerability/openssl-assessment-2099"
    item = core.Item("g", "OpenSSL update assessment", link, "", NOW - 3600, ())

    def http(method, url, headers, body):
        return (200, {}, b"<p>Affected by CVE-2099-2222.</p>") if url == link else (404, {}, b"")

    [entry] = classify([item], http)["pending"]
    assert entry["cves"] == ["CVE-2099-2222"]


def test_a_nodejs_post_without_a_cve_list_waits():
    link = "https://nodejs.org/en/blog/vulnerability/notice-2099"
    item = core.Item("g", "A notice", link, "", NOW - 3600, ())
    state = classify([item], lambda *a: (200, {}, b"<p>Details follow.</p>"))
    assert state["pending"] == []
    assert state["enrich_pending"] == {"g": NOW}


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_a_redirect_names_its_location_without_secrets_and_is_not_followed(status):
    requests = []

    def http(method, url, headers, body):
        requests.append(url)
        location = "https://user:hunter2@moved.example.com/feed.xml?token=hunter2#hunter2"
        return status, {"location": location}, b""

    for fetch in (feeds.fetch_rss, feeds.fetch_any):
        with pytest.raises(feeds.RssError) as error:
            fetch(http, "https://old.example.com/feed.xml")
        assert str(error.value) == (
            f"feed answered HTTP {status}, redirect not followed, "
            "Location: https://moved.example.com/feed.xml (query not shown)"
        )
    assert requests == ["https://old.example.com/feed.xml"] * 2


@pytest.mark.parametrize(
    ("location", "shown"),
    [
        ("/new/feed.xml", "/new/feed.xml"),
        ("//u:hunter2@moved.example.com/f", "//moved.example.com/f"),
        ("user:hunter2@moved.example.com", "<invalid URL>"),
        ("https://[broken", "<invalid URL>"),
        ("https://moved.example.com/a\nb\u00e9", "https://moved.example.com/ab\\xe9"),
        ("https://moved.example.com/" + "a" * 500, "https://moved.example.com/..."),
        ("/" + "a" * 500, "<too long to show>"),
    ],
)
def test_the_shown_location_is_one_safe_line(location, shown):
    assert feeds._shown_location(location) == shown


def test_a_configured_secret_in_a_location_path_is_still_redacted():
    message = feeds._answered("feed", 302, {"Location": "https://moved.example.com/s3cr3t-value/feed"})
    assert "s3cr3t-value" not in redact(message, ["s3cr3t-value"])


def test_a_redirect_without_a_location_keeps_the_plain_error():
    assert feeds._answered("feed", 302, {}) == "feed answered HTTP 302"


def test_the_english_adobe_link_label():
    assert messages.text("en", "label.adobe_link") == "Bulletin"


@pytest.mark.parametrize("location", ["///user:hunter2@h.example.com/x", "https://user:p/hunter2@h.example.com/x"])
def test_a_malformed_location_shows_no_userinfo(location):
    with pytest.raises(feeds.RssError) as error:
        feeds.fetch_rss(lambda *a: (301, {"Location": location}, b""), "https://old.example.com/feed.xml")
    assert str(error.value).endswith("Location: <invalid URL>")


def test_a_redirected_freshrss_names_its_location():
    with pytest.raises(feeds.FeedError, match="FreshRSS answered HTTP 301.*https://rss.example.com/api/"):
        feeds.fetch_feed(lambda *a: (301, {"Location": "https://rss.example.com/api/?t=x"}, b""), "http://rss", "t")
