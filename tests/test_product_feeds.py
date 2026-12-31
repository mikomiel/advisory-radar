"""The weekly feed check, against a fake transport: its verdicts, its report and the one issue it writes."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest
import yaml

from advisory_radar.products import Feed, load_catalogue

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check_product_feeds", ROOT / "scripts" / "check_product_feeds.py")
check = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = check  # a dataclass resolves its annotations through its module
spec.loader.exec_module(check)

NOW = 4_070_908_800  # 2099-01-01
FEED = Feed("https://feeds.example.com/a.xml", "rss", True, 30)


def rss(*dates: str) -> bytes:
    items = "".join(
        f"<item><title>CVE-2099-{n:04}</title><guid>{n}</guid>{f'<pubDate>{date}</pubDate>' if date else ''}</item>"
        for n, date in enumerate(dates, start=1)
    )
    return f"<rss version='2.0'><channel><title>Vendor</title>{items}</channel></rss>".encode()


FRESH = rss("Sat, 20 Dec 2098 00:00:00 +0000")


def run(*answers, feed: Feed = FEED):
    queue, slept = list(answers), []
    result = check.check_feed(feed, lambda *request: queue.pop(0), now=NOW, sleep=slept.append)
    assert not queue, "the check made fewer requests than expected"
    return result, slept


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        ((301, {"Location": "https://feeds.example.com/new.xml"}, b""), "https://feeds.example.com (path"),
        ((404, {}, b""), "HTTP 404"),
        ((200, {}, b"<rss"), ""),
        ((200, {}, b"<?xml version='1.0' encoding='no-such-encoding'?><rss/>"), "unknown encoding"),
        ((200, {}, b"<?xml version='1.0' encoding='euc-jp'?><rss/>"), "not supported"),
        ((200, {}, b"<html><link rel='alternate' type='application/rss+xml' href='https://[::1'></html>"), ""),
        ((200, {}, rss()), "no entries"),
        ((200, {}, rss("Wed, 01 Oct 2098 00:00:00 +0000")), "92 days old"),
        ((200, {}, rss("")), "no entry has a usable date"),
        ((200, {}, rss("Thu, 01 Jan 2105 00:00:00 +0000")), "no entry has a usable date"),
        ((200, {}, rss("Thu, 01 Jan 2099 12:00:00 +0000")), "no entry has a usable date"),
        ((200, {}, rss("Thu, 01 Jan 2099 12:00:00 +0000", "Wed, 01 Oct 2098 00:00:00 +0000")), "92 days old"),
    ],
)
def test_a_broken_feed_is_reported_at_once(answer, text):
    result, slept = run(answer)
    assert result.state == "broken" and text in result.detail and not slept


def test_a_fresh_feed_is_ok():
    assert run((200, {}, FRESH))[0].state == "ok"


def test_a_feed_without_dates_can_opt_out_of_the_age_check():
    feed = Feed(FEED.url, "rss", True, None)
    assert run((200, {}, rss("")), feed=feed)[0].state == "ok"
    assert run((200, {}, rss()), feed=feed)[0].state == "broken"


@pytest.mark.parametrize("status", [0, 429, 503])
def test_a_busy_host_is_retried_once_and_then_unknown(status):
    result, slept = run((status, {}, b""), (status, {}, b""))
    assert result.state == "unknown" and slept == [check.RETRY_SECONDS]
    assert run((status, {}, b""), (200, {}, FRESH))[0].state == "ok"
    assert run((status, {}, b""), (404, {}, b""))[0].state == "broken"


def test_every_catalogue_feed_is_checked_once():
    catalogue = load_catalogue()
    urls = [feed.url for feed in check.catalogue_feeds(catalogue)]
    assert len(urls) == len(set(urls))
    assert set(urls) == {catalogue.broad_feed.url, *(f.url for p in catalogue.products for f in p.feeds)}


def test_publisher_text_is_inert_in_the_report():
    hostile = "x` @someone <img src=1>\n## heading\n::set-output name=a::b"
    body = check.report([(FEED, ["demo"], check.Result("broken", hostile))], NOW)
    line = next(line for line in body.splitlines() if "@someone" in line)
    assert line.startswith("- `https://feeds.example.com/a.xml` (demo): `x%60 @someone") and line.endswith("`")
    assert line.count("`") == 4
    assert "\n## heading" not in body and "\n::" not in body


class GitHub:
    """The three issue calls the check makes, over a list of issues."""

    def __init__(self, *issues: dict) -> None:
        self.issues, self.writes = list(issues), []

    def __call__(self, method, url, headers, body):
        assert headers["Authorization"] == "Bearer synthetic"
        if method == "GET":
            page = int(url.rpartition("=")[2])
            return 200, {}, json.dumps(self.issues[(page - 1) * 100 : page * 100]).encode()
        self.writes.append((method, url, json.loads(body)))
        return (201 if method == "POST" else 200), {}, b'{"number": 7}'


def issue(number: int, login: str = check.AUTHOR, body: str | None = check.MARKER, **extra) -> dict:
    return {"number": number, "user": {"login": login}, "body": body, **extra}


def update(github, broken: bool = True) -> int:
    body = f"{check.MARKER}\nreport"
    return check.update_issue(body, broken=broken, repository="example/demo", token="synthetic", http=github)


def test_the_issue_is_created_when_no_own_issue_has_the_marker():
    others = [issue(1, login="someone"), issue(2, body=None), issue(3, pull_request={})]
    github = GitHub(*others)
    assert update(github) == 7
    method, url, payload = github.writes[0]
    assert (method, url) == ("POST", "https://api.github.com/repos/example/demo/issues")
    assert payload["body"].startswith(check.MARKER) and len(github.writes) == 1


def test_the_existing_issue_is_updated_also_from_a_later_page():
    github = GitHub(*(issue(n, body="other") for n in range(1, 101)), issue(500), issue(501))
    assert update(github) == 500
    assert [(method, url.rpartition("/")[2]) for method, url, _ in github.writes] == [("PATCH", "500")]
    assert github.writes[0][2]["state"] == "open"


def test_a_closed_issue_stays_closed_while_no_feed_is_broken():
    github = GitHub(issue(5))
    update(github, broken=False)
    assert "state" not in github.writes[0][2]


def test_a_refused_issue_write_fails_the_run():
    with pytest.raises(RuntimeError, match="HTTP 403"):
        update(lambda *request: (403, {}, b"{}"))


def test_the_workflow_is_scheduled_and_can_only_write_issues():
    document = yaml.safe_load((ROOT / ".github" / "workflows" / "product-feeds.yml").read_text())
    assert set(document[True]) == {"schedule", "workflow_dispatch"}  # YAML reads the key "on" as true
    assert document["permissions"] == {}
    assert [job["permissions"] for job in document["jobs"].values()] == [{"contents": "read", "issues": "write"}]
