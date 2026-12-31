"""Vendor feed shapes: php.net's release feed, nodejs.org's vulnerability posts, redirects and the Adobe link label."""

from __future__ import annotations

import dataclasses
import datetime

import pytest

from advisory_radar import core, feeds, messages, pipeline
from advisory_radar.config import DEFAULT_THRESHOLDS, load_config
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


@pytest.mark.parametrize(
    "source",
    (
        "https://feeds.example.com/atom?token=SYNTHETIC",
        "https://php.net/releases/9_6_1.php?token=SYNTHETIC",
        "https://php.net/feed/SYNTHETIC",
        "https://php.net.example.com/releases/9_6_1.php",
    ),
)
def test_a_content_address_that_is_not_a_php_release_page_is_no_link(source):
    body = (
        "<feed xmlns='http://www.w3.org/2005/Atom'><entry><title>t</title><id>i</id>"
        f"<content src='{source}'/></entry></feed>"
    )
    assert feeds.parse_rss(body.encode()).items[0].link == ""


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
            f"feed answered HTTP {status}, redirect not followed, Location: https://moved.example.com (path not shown)"
        )
    assert requests == ["https://old.example.com/feed.xml"] * 2


@pytest.mark.parametrize(
    ("location", "shown"),
    [
        ("/new/feed.xml", "<a path on the same host>"),
        ("//u:hunter2@moved.example.com/f", "moved.example.com (path not shown)"),
        ("user:hunter2@moved.example.com", "<invalid URL>"),
        ("https://[broken", "<invalid URL>"),
        ("https://moved.example.com/a\u00e9", "https://moved.example.com (path not shown)"),
        ("https://moved.example.com/a\nb", "<invalid URL>"),
        ("https://moved.example.com\thunter2/f", "<invalid URL>"),
        ("https://moved.example.com hunter2", "<invalid URL>"),
        ("https://moved.example.com/", "https://moved.example.com"),
        ("https://" + "a" * 500 + ".example.com/", "<an address that cannot be shown>"),
        ("ftp://moved.example.com/f", "<an address that cannot be shown>"),
    ],
)
def test_the_shown_location_is_one_safe_line(location, shown):
    assert feeds._shown_location(location) == shown


@pytest.mark.parametrize("path", ["hunter2/feed", "hunter2%2fvalue/feed", "%68unter2/feed", "f?key=hunter2"])
def test_no_part_of_a_location_path_is_shown(path):
    message = feeds._answered("feed", 302, {"Location": f"https://moved.example.com/{path}"})
    assert message.endswith("Location: https://moved.example.com (path not shown)")


def test_a_redirect_without_a_location_keeps_the_plain_error():
    assert feeds._answered("feed", 302, {}) == "feed answered HTTP 302"


def test_the_english_adobe_link_label():
    assert messages.text("en", "label.adobe_link") == "Bulletin"


@pytest.mark.parametrize("location", ["///user:hunter2@h.example.com/x", "https://user:p/hunter2@h.example.com/x"])
def test_a_malformed_location_shows_no_userinfo(location):
    with pytest.raises(feeds.RssError) as error:
        feeds.fetch_rss(lambda *a: (301, {"Location": location}, b""), "https://old.example.com/feed.xml")
    assert "hunter2" not in str(error.value)


def test_a_redirected_freshrss_names_its_location():
    with pytest.raises(feeds.FeedError, match="FreshRSS answered HTTP 301.*https://rss.example.com "):
        feeds.fetch_feed(lambda *a: (301, {"Location": "https://rss.example.com/api/?t=x"}, b""), "http://rss", "t")


# Built from parts so that the file holds no credential-like literal.
ENCODED_AUTHORITY = "%3A".join(("user", "hunter2")) + "%40moved.example.com"
UNSHOWN = "redirect not followed, Location: <an address that cannot be shown>"


@pytest.mark.parametrize(
    "location",
    [
        f"https://{ENCODED_AUTHORITY}/f",
        f"//{ENCODED_AUTHORITY}/f",
        f"https://u@{ENCODED_AUTHORITY}/f",
        f"///{ENCODED_AUTHORITY}/f",
        ENCODED_AUTHORITY,
    ],
)
def test_an_encoded_authority_is_not_shown_by_any_reader(monkeypatch, location):
    monkeypatch.setattr(feeds, "private_destination", lambda url: False)  # keeps the test off real DNS
    redirect = (301, {"Location": location}, b"")
    page = b'<html><head><link rel="alternate" type="application/rss+xml" href="/f.xml"></head></html>'
    first = b'{"version": "https://jsonfeed.org/version/1.1", "next_url": "/2", "items": []}'
    url = "https://old.example.com/feed"
    calls = {
        "freshrss": lambda: feeds.fetch_feed(lambda *a: redirect, url, "t"),
        "rss": lambda: feeds.fetch_rss(lambda *a: redirect, url),
        "any": lambda: feeds.fetch_any(lambda *a: redirect, url),
        "discovery": lambda: feeds.fetch_any(lambda m, u, *a: (200, {}, page) if u == url else redirect, url),
        "pagination": lambda: feeds.fetch_any_pages(
            lambda m, u, *a: (200, {}, first) if u == url else redirect, url, follow_next=True
        ),
    }
    for name, call in calls.items():
        with pytest.raises((feeds.FeedError, feeds.RssError)) as error:
            call()
        assert "hunter2" not in str(error.value), name
        assert str(error.value).endswith((UNSHOWN, "Location: <invalid URL>", "Location: <a path on the same host>")), (
            name
        )


def test_a_pass_does_not_store_or_log_an_encoded_authority(tmp_path, caplog):
    config = tmp_path / "config.yml"
    config.write_text(
        f"state_path: {tmp_path}/state.json\n"
        "sources:\n  - {id: moved, type: rss, url: 'https://old.example.com/feed'}\n",
        encoding="utf-8",
    )
    cfg = load_config(config, {})

    def http(method, url, headers=None, body=None):
        return 301, {"Location": f"https://{ENCODED_AUTHORITY}/f"}, b""

    pipeline.run_pass(
        cfg,
        [RssSource("moved", "https://old.example.com/feed")],
        [],
        http=http,
        clock=lambda: float(NOW),
        sleep=lambda s: None,
    )
    saved = str(cfg.store().load())
    assert "cannot be shown" in saved
    assert "hunter2" not in saved
    assert "hunter2" not in caplog.text


@pytest.mark.parametrize(
    ("location", "shown"),
    [
        ("https://moved.example.com:8443/", "https://moved.example.com:8443"),
        ("https://[2001:db8::1]:8443/", "https://[2001:db8::1]:8443"),
        ("https://moved_example/f", "<an address that cannot be shown>"),
        ("https://moved.example.com:x1/f", "<an address that cannot be shown>"),
    ],
)
def test_only_a_plain_host_is_shown(location, shown):
    assert feeds._shown_location(location) == shown


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("These versions resolve a number of regressions and bugs.", "gitlab-no-security-fix"),
        ("This patch release does not include any security fixes.", "gitlab-no-security-fix"),
        ("Security fixes. CVE-2099-0001 - synthetic issue impacts GitLab CE/EE", ""),
        (
            "Update: CVE-2099-0001 was fixed before. This patch release does not include any security fixes.",
            "gitlab-no-security-fix",
        ),
        ("Security fixes. We have requested a CVE ID and will update this post.", ""),
    ],
)
def test_a_gitlab_patch_release_without_a_security_fix_is_not_an_advisory(body, reason):
    link = "https://docs.gitlab.com/releases/patches/patch-release-gitlab-99-0-1-released/"
    feed = (
        "<rss version='2.0'><channel><title>GitLab Patch Releases</title><item><title>GitLab Patch Release: 99.0.1"
        f"</title><link>{link}</link><guid>g</guid><description>{body}</description></item></channel></rss>"
    )
    [item] = core._items(feeds.parse_rss(feed.encode()))
    policy = core.Policy((), (), (core.Product("gitlab", (), ("gitlab.com",), False),))
    assert core.filter_reason(item, policy) == reason


@pytest.mark.parametrize("host", ["docs.gitlab.com", "nginx.org"])
def test_an_identifier_outside_the_text_makes_a_vendor_post_an_advisory(host):
    policy = core.Policy((), (), (core.Product("vendor", (), (host,), False),))
    item = core.Item("g", "New release", f"https://{host}/x", "Regressions and bugs.", None, ("GHSA-2222-3333-4444",))
    assert core.filter_reason(item, policy) == ""
    assert core.filter_reason(dataclasses.replace(item, explicit=()), policy) != ""
