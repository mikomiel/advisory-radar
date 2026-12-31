#!/usr/bin/env python3
"""Check every feed of the product catalogue with the reader the product uses, and report in one GitHub issue.

    uv run --frozen --no-dev python scripts/check_product_feeds.py  # print the report

``--update-issue`` also writes it to the issue (``GITHUB_TOKEN``, ``GITHUB_REPOSITORY``).

``.github/workflows/product-feeds.yml`` runs it every week. It is not a pull-request gate: a publisher can break a
feed at any time, and that must not block an unrelated change. A broken feed is therefore a line in the issue and
not a failed run; the run fails only when the issue cannot be written.

What a publisher answers is untrusted. It reaches the issue only as an inert code span, and no shell.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from advisory_radar.feeds import FeedError, RssError, fetch_any
from advisory_radar.http import Http, urllib_http
from advisory_radar.products import Catalogue, Feed, load_catalogue

MARKER = "<!-- advisory-radar:product-feed-check -->"
TITLE = "Product catalogue: weekly feed check"
#: The account the workflow token writes as. The marker alone proves nothing: anyone can open an issue holding it.
AUTHOR = "github-actions[bot]"
RETRY_SECONDS = 30
#: Feeds read at the same time. A dead host costs two transport deadlines and a pause, about 270 seconds: one after
#: another, a bad day would end the job at its time limit before the report is written.
WORKERS = 8
DAY = 86400


@dataclass(frozen=True)
class Result:
    state: str  # "ok", "broken" or "unknown"
    detail: str


def check_feed(feed: Feed, http: Http, *, now: float, sleep: Callable[[float], None] = time.sleep) -> Result:
    """One feed's verdict. A busy or unreachable host is tried twice and is then unknown, never healthy or dead."""
    statuses: list[int] = []

    def recording(method, url, headers, body):
        answer = http(method, url, headers, body)
        statuses.append(answer[0])
        return answer

    for attempt in range(2):
        try:
            export, _ = fetch_any(recording, feed.url)
            break
        except (FeedError, RssError) as exc:
            status = statuses[-1]
            if status not in (0, 429) and status < 500:
                return Result("broken", str(exc))
            if attempt:
                return Result("unknown", f"{exc} (tried twice)")
            sleep(RETRY_SECONDS)
    if not export.items:
        return Result("broken", "the feed has no entries")
    if feed.max_age_days is None:
        return Result("ok", f"{len(export.items)} entries, age not checked")
    # An entry dated in the future says nothing about when the publisher last wrote.
    dates = [entry.published for entry in export.items if entry.published and entry.published <= now + DAY]
    if not dates:
        return Result("broken", "no entry has a usable date")
    age = int((now - max(dates)) // DAY)
    if age > feed.max_age_days:
        return Result("broken", f"the newest entry is {age} days old; the limit is {feed.max_age_days}")
    return Result("ok", f"{len(export.items)} entries, newest {max(age, 0)} days old")


def code(text: str, limit: int = 400) -> str:
    """``text`` as one Markdown code span: no mention, link, HTML or line break in it can take effect."""
    line = " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())
    return f"`{line.replace('`', '%60')[:limit] or '-'}`"


def catalogue_feeds(catalogue: Catalogue) -> dict[Feed, list[str]]:
    """Each distinct feed once, with the products that use it."""
    found: dict[Feed, list[str]] = {catalogue.broad_feed: ["broad source"]}
    for product in catalogue.products:
        for feed in product.feeds:
            found.setdefault(feed, []).append(product.id)
    return found


def report(results: list[tuple[Feed, list[str], Result]], now: float) -> str:
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    lines = [MARKER, f"Last check: {day}. This issue is updated in place by `scripts/check_product_feeds.py`."]
    for state, heading in (("broken", "Broken"), ("unknown", "Unknown (busy or unreachable)"), ("ok", "Working")):
        rows = [row for row in results if row[2].state == state]
        lines += ["", f"## {heading}: {len(rows)}", ""]
        lines += [f"- {code(feed.url)} ({', '.join(users)}): {code(result.detail)}" for feed, users, result in rows]
    return "\n".join(lines) + "\n"


def update_issue(body: str, *, broken: bool, repository: str, token: str, http: Http) -> int:
    """Write the report to the one issue this check owns, and return its number."""
    base = f"https://api.github.com/repos/{repository}/issues"
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    def call(method: str, url: str, payload: dict | None = None) -> object:
        data = None if payload is None else json.dumps(payload).encode()
        status, _, answer = http(method, url, headers, data)
        if status not in (200, 201):
            raise RuntimeError(f"GitHub answered HTTP {status} to {method} {url}")
        return json.loads(answer)

    page, number = 1, None
    while number is None:
        issues = call("GET", f"{base}?state=all&creator=github-actions%5Bbot%5D&direction=asc&per_page=100&page={page}")
        for issue in issues:
            ours = issue["user"]["login"] == AUTHOR and "pull_request" not in issue
            if ours and (issue["body"] or "").startswith(MARKER):
                number = issue["number"]
                break
        if len(issues) < 100:
            break
        page += 1
    if number is None:
        return call("POST", base, {"title": TITLE, "body": body})["number"]
    # A person may close the issue; it opens again only when a feed is broken.
    call("PATCH", f"{base}/{number}", {"body": body, **({"state": "open"} if broken else {})})
    return number


def main(argv: list[str] | None = None, *, http: Http = urllib_http) -> int:
    parser = argparse.ArgumentParser(description="Check the feeds of the product catalogue.")
    parser.add_argument("--update-issue", action="store_true", help="write the report to the GitHub issue")
    args = parser.parse_args(argv)
    now = time.time()
    used = catalogue_feeds(load_catalogue())
    with ThreadPoolExecutor(WORKERS) as pool:
        checked = pool.map(lambda feed: check_feed(feed, http, now=now), used)
        results = [(feed, users, result) for (feed, users), result in zip(used.items(), checked, strict=True)]
    body = report(results, now)
    print(body)
    if args.update_issue:
        number = update_issue(
            body,
            broken=any(result.state == "broken" for _, _, result in results),
            repository=os.environ["GITHUB_REPOSITORY"],
            token=os.environ["GITHUB_TOKEN"],
            http=http,
        )
        print(f"updated issue {number}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
