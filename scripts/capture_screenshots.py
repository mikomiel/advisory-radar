#!/usr/bin/env python3
"""Write the README screenshots from demo data (opt-in; not part of the app or CI).

The script builds a throwaway configuration and state in a temporary directory, serves the real app on
``127.0.0.1`` with a random port and a throwaway session token, signs in through the real ``/login`` form,
and writes one PNG per page. Every page is captured at 1024 px wide and cropped to its rendered height, or to
``MAX_HEIGHTS`` for a long one. Nothing outside ``--output-dir`` is written. The state is what real passes write
over made-up feeds and lookups, so the demo data names no real notifier or CVE and uses no network.

Playwright is deliberately *not* a project dependency: it is installed for one run, not shipped with the
app. Run the script with it added to the environment, and install the browser once:

    uv run --with playwright python scripts/capture_screenshots.py
    uv run --with playwright playwright install chromium

The output defaults to ``docs/screenshots``. The images are committed by a separate, later change; this
script only writes them.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import tempfile
import threading
import time
import urllib.parse
from email.utils import formatdate
from pathlib import Path

from advisory_radar import core, pipeline, products, watchlist
from advisory_radar.runtime import Runtime
from advisory_radar.state import save_state
from advisory_radar.web import _advisory_token, create_app

#: The advisory whose page shows the evidence: a CVE that is listed as exploited.
DEMO_STAR = "CVE-2099-21001"
#: The pages the gallery shows, as ``(file stem, path)``, in capture order.
PAGES = (
    ("dashboard", "/"),
    ("advisory", f"/advisories/{_advisory_token(DEMO_STAR)}"),
    ("products", "/watchlist/products?audience=selfhosting"),
    ("alerts", "/alerts?outcome=delivered"),
    ("inbox", "/inbox"),
    ("config", "/config"),
)
#: A long page is cut here, so that its text stays readable in a README.
MAX_HEIGHTS = {"advisory": 1500, "products": 950, "config": 870}
#: The product picker is captured with these ticked, as a reader would do before saving.
DEMO_TICKS = ("jellyfin", "immich")
#: Every image is captured at this width; the pages are fluid, so one width keeps the set consistent.
WIDTH = 1024
#: The viewport height only decides the initial layout; each image is resized to the rendered document.
HEIGHT = 720
#: The blank space kept below the last element, so the crop does not touch the content.
BOTTOM_PAD = 16
#: The demo configuration. The sources are feeds of the product catalogue, the channels are example hosts and
#: everything secret is a reference.
DEMO_CONFIG = """\
sources:
  - id: github-advisories
    type: rss
    url: https://github.com/security-advisories.atom
  - id: debian-dsa
    type: rss
    url: https://www.debian.org/security/dsa.rdf
  - id: grafana
    type: rss
    url: https://grafana.com/security/security-advisories/index.xml
  - id: nginx
    type: rss
    url: https://nginx.org/index.rss
  - id: php-releases
    type: rss
    url: https://www.php.net/releases/feed.php
notifiers:
  - id: discord-security
    type: discord_webhook
    url: ${DEMO_DISCORD_WEBHOOK}
  - id: ntfy-phone
    type: ntfy
    url: ${DEMO_NTFY_URL}
    topic: advisories
    priority: 4
routes:
  - match: {tag: critical}
    notifiers: [ntfy-phone, discord-security]
default: [discord-security]
poll_interval: 15m
level_rule: takeover
warnings: daily
warnings_at: "08:00"
state_path: {state_path}
"""
#: The products the demo watches; their rows come from the product catalogue.
DEMO_PRODUCTS = ("nextcloud", "grafana", "nginx", "php-core", "redis", "gitlab")

_REMOTE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_LOGIN = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
_CLICK = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
_DENIAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
#: The made-up advisories, oldest first: (hours ago, source id, CVE, feed title, CVSS, vector, EPSS, CWE, product,
#: first affected version, fixed version). None belongs to a real flaw.
DEMO_ADVISORIES = (
    (
        122,
        "nginx",
        "CVE-2099-21008",
        "nginx security advisory: memory disclosure in the mp4 module",
        5.9,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        0.01,
        "CWE-125",
        "nginx",
        "1.25.0",
        "1.28.2",
    ),
    (
        98,
        "debian-dsa",
        "CVE-2099-21007",
        "DSA-9901-1 redis - security update",
        9.8,
        _REMOTE,
        0.22,
        "CWE-787",
        "redis",
        "7.0.0",
        "7.4.9",
    ),
    (
        73,
        "github-advisories",
        "CVE-2099-21006",
        "GitLab: project import runs commands for any member",
        9.9,
        _LOGIN,
        0.03,
        "CWE-78",
        "GitLab",
        "18.0.0",
        "18.7.2",
    ),
    (
        52,
        "grafana",
        "CVE-2099-21005",
        "Grafana security release: viewer can read data source secrets",
        6.5,
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        0.02,
        "CWE-200",
        "Grafana",
        "12.0.0",
        "12.3.1",
    ),
    (
        31,
        "php-releases",
        "CVE-2099-21004",
        "PHP 8.4.17 Released! Security fix for the SOAP extension",
        7.4,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        0.02,
        "CWE-843",
        "PHP",
        "8.4.0",
        "8.4.17",
    ),
    (
        22,
        "nginx",
        "CVE-2099-21003",
        "nginx security advisory: worker crash in HTTP/3",
        7.5,
        _DENIAL,
        0.01,
        "CWE-476",
        "nginx",
        "1.25.0",
        "1.28.3",
    ),
    (
        9,
        "github-advisories",
        "CVE-2099-21002",
        "Nextcloud: stored cross-site scripting in shared notes",
        6.1,
        _CLICK,
        0.01,
        "CWE-79",
        "Nextcloud Server",
        "31.0.0",
        "31.0.9",
    ),
    (
        3,
        "github-advisories",
        DEMO_STAR,
        "Nextcloud: code injection in the file preview handler",
        9.8,
        _REMOTE,
        0.94,
        "CWE-94",
        "Nextcloud Server",
        "31.0.0",
        "31.0.10",
    ),
)
#: The GHSA alias of the star advisory: OSV is its second provider.
DEMO_GHSA = "GHSA-2099-demo-9x6v"
MISSING_PLAYWRIGHT = (
    "Playwright is not installed in this interpreter, so the screenshots cannot be captured.\n"
    "Run the script with Playwright added to the environment:\n"
    "  uv run --with playwright python scripts/capture_screenshots.py\n"
    "and install the browser once:\n"
    "  uv run --with playwright playwright install chromium"
)


def demo_environment(token: str) -> dict[str, str]:
    """The process environment the demo app is built with: a throwaway token and fake channel URLs."""
    return {
        "ADVISORY_RADAR_AUTH_TOKEN": token,
        # This instance is served over plain HTTP on loopback, so the Secure cookie would never come back.
        "ADVISORY_RADAR_INSECURE_COOKIES": "1",
        "DEMO_DISCORD_WEBHOOK": "https://discord.example.net/api/webhooks/demo",
        "DEMO_NTFY_URL": "https://ntfy.example.net/advisories",
    }


def demo_config(state_path: Path) -> str:
    """The demo YAML: catalogue feeds, example channels, and every credential as a ``${NAME}`` reference."""
    return DEMO_CONFIG.replace("{state_path}", str(state_path))


def demo_watchlist(state_path: Path) -> Path:
    """Write the demo scope where the app reads it with no ``watchlist:`` key: beside the state file."""
    rows = [product for product in products.load_catalogue().products if product.id in DEMO_PRODUCTS]
    document = {
        "schema": watchlist.SCHEMA,
        "debian_source_packages": sorted({package for product in rows for package in product.debian_packages}),
        "excluded_products": [],
        "products": [product.row() for product in rows],
    }
    path = state_path.with_name("watchlist.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def _feed(source_url: str, sources: dict[str, str], now: int, at: int) -> bytes:
    """The RSS document of one source as it stood at ``at``: the advisories published until then."""
    items = ""
    for hours, source_id, cve, title, *_ in DEMO_ADVISORIES:
        published = now - hours * 3600
        if sources[source_id] != source_url or published > at:
            continue
        alias = f" Also tracked as {DEMO_GHSA}." if cve == DEMO_STAR else ""
        items += (
            f"<item><title>{title}</title><link>https://vendor.example.com/advisories/{cve}</link>"
            f"<guid>{cve}</guid><description>Fixes {cve}.{alias}</description>"
            f"<pubDate>{formatdate(published, usegmt=True)}</pubDate></item>"
        )
    return f"<rss version='2.0'><channel><title>Demo</title>{items}</channel></rss>".encode()


def _upstream(url: str, now: int) -> dict | None:
    """What the CVE record, EPSS, OSV and the KEV catalogue answer for the demo advisories; None for the rest."""
    rows = {row[2]: row for row in DEMO_ADVISORIES}
    parts = urllib.parse.urlsplit(url)
    name = parts.path.rsplit("/", 1)[-1]
    added = time.strftime("%Y-%m-%d", time.gmtime(now - 3 * 3600))
    if url == core.KEV_URL:
        entry = {"cveID": DEMO_STAR, "dateAdded": added, "vulnerabilityName": "Code Injection Vulnerability"}
        return {"vulnerabilities": [entry]}
    if url.startswith(core.EPSS_URL):
        asked = urllib.parse.parse_qs(parts.query)["cve"][0].split(",")
        return {
            "data": [
                {"cve": cve, "epss": str(rows[cve][6]), "percentile": str(min(0.99, 0.5 + rows[cve][6])), "date": added}
                for cve in asked
                if cve in rows
            ]
        }
    if url.startswith(core.OSV_URL) and name.upper() == DEMO_GHSA.upper():
        return {
            "id": DEMO_GHSA,
            "aliases": [DEMO_STAR],
            "severity": [{"type": "CVSS_V3", "score": _REMOTE}],
            "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-94"]},
        }
    if url.startswith(core.CVE_ORG_URL) and name in rows:
        *_, score, vector, _epss, cwe, product, first, fixed = rows[name]
        cna = {
            "metrics": [{"cvssV3_1": {"baseScore": score, "vectorString": vector}}],
            "problemTypes": [{"descriptions": [{"cweId": cwe}]}],
            "affected": [
                {"product": product, "versions": [{"version": first, "lessThan": fixed, "status": "affected"}]}
            ],
        }
        containers = {"cna": cna}
        if name == DEMO_STAR:
            options = [{"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]
            ssvc = {"other": {"type": "ssvc", "content": {"options": options}}}
            containers["adp"] = [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [ssvc]}]
        return {"cveMetadata": {"cveId": name, "state": "PUBLISHED"}, "containers": containers}
    return None


def demo_state(now: int | None = None) -> dict:
    """The demo state, written by real passes over made-up feeds and lookups: no network, no invented wording.

    ``now`` is rounded down to the hour so repeated runs inside one hour render the same pages.
    """
    now = int(time.time()) if now is None else now
    now -= now % 3600
    environment = demo_environment("")
    with tempfile.TemporaryDirectory(prefix="advisory-radar-demo-") as directory:
        state_path = Path(directory) / "state.json"
        config_path = Path(directory) / "config.yml"
        config_path.write_text(demo_config(state_path), encoding="utf-8")
        demo_watchlist(state_path)
        runtime = Runtime.build(config_path, environment)
        try:
            cfg = runtime.cfg
            sources, notifiers = pipeline.build_plugins(cfg, environment)
            feeds = {entry["id"]: entry["url"] for entry in cfg.sources}
            # The first pass seeds an empty state. Then one an hour, so that each daily summary leaves at its time.
            for age in range(144, -1, -1):
                at = now - age * 3600

                def http(method, url, headers, body, at=at):
                    if url in feeds.values():
                        return 200, {}, _feed(url, feeds, now, at)
                    if method == "POST":  # the two channels; every lookup is a GET
                        return 200, {}, b"{}"
                    document = _upstream(url, now)
                    return (404, {}, b"") if document is None else (200, {}, json.dumps(document).encode())

                pipeline.run_pass(
                    cfg, sources, notifiers, http=http, clock=lambda at=at: float(at), sleep=lambda seconds: None
                )
        finally:
            runtime.detach_redaction()
        return json.loads(state_path.read_text(encoding="utf-8"))


def load_playwright():
    """The Playwright entry point, imported only when screenshots are actually captured."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # not a project dependency: one run, then it is gone
        raise SystemExit(MISSING_PLAYWRIGHT) from exc
    return sync_playwright


def start_server(app) -> tuple[object, threading.Thread, int]:
    """Serve ``app`` on a free loopback port; returns the uvicorn server, its thread and the port."""
    import uvicorn  # imported here so the demo-data helpers above need no server dependency

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        if not thread.is_alive() or time.monotonic() > deadline:
            raise RuntimeError("the demo server did not start")
        time.sleep(0.05)
    return server, thread, port


def rendered_height(page) -> int:
    """Where the rendered content ends, so an image is cropped to the page rather than to the viewport.

    A viewport-sized screenshot of a short page is mostly blank, and the README images are as tall as their
    content. ``getBoundingClientRect`` on the body's children is the bottom of the last element; body margins
    are excluded, so a small pad is added instead of guessing from a scroll height that never goes below the
    viewport.
    """
    bottom = page.evaluate(
        "() => { const kids = Array.from(document.body.children);"
        " const bottom = kids.length ? Math.max(...kids.map((e) => e.getBoundingClientRect().bottom))"
        " : document.body.getBoundingClientRect().bottom;"
        " return Math.ceil(bottom); }"
    )
    return max(200, int(bottom) + BOTTOM_PAD)


def capture(sync_playwright, base_url: str, token: str, output_dir: Path) -> list[Path]:
    """Sign in through ``/login`` and write one PNG per entry in ``PAGES``."""
    written = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": WIDTH, "height": HEIGHT}, device_scale_factor=1)
            page.goto(f"{base_url}/login")
            page.fill("input[name=token]", token)
            page.click("form button")  # the sign-in button; the login page carries no other form
            # A wrong token renders the login page again, so this is also the check that sign-in worked.
            page.wait_for_url(f"{base_url}/")
            page.wait_for_load_state("load")
            for name, path in PAGES:
                page.goto(f"{base_url}{path}")
                page.wait_for_load_state("load")
                # The pages are fluid in width only, so setting the height to the content height and taking
                # the viewport crops the image without reflowing it.
                if name == "config":  # the level rule and what a warning does, below the sticky header
                    page.evaluate("document.getElementById('thresholds').scrollIntoView()")
                if name == "products":
                    for product in DEMO_TICKS:
                        page.check(f"input[name=product][value={product}]")
                height = min(rendered_height(page), MAX_HEIGHTS.get(name, 10_000))
                page.set_viewport_size({"width": WIDTH, "height": height})
                destination = output_dir / f"{name}.png"
                page.screenshot(path=str(destination))
                written.append(destination)
        finally:
            browser.close()
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the README screenshots from demo data.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("docs/screenshots"),
        help="where the PNGs are written (default: docs/screenshots)",
    )
    arguments = parser.parse_args(argv)
    sync_playwright = load_playwright()
    output_dir: Path = arguments.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    token = secrets.token_hex(16)  # throwaway: this process serves one local browser and exits
    environment = demo_environment(token)
    # The login handler reads the cookie switch from the process environment, not from the app's mapping.
    os.environ.update(environment)
    # The demo runs from its temporary directory with a relative state path, so the configuration page (and
    # therefore the screenshot) shows "data/state.json" rather than a path that changes on every run.
    previous_directory = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="advisory-radar-screenshots-") as directory:
        root = Path(directory)
        os.chdir(root)
        try:
            state_path = Path("data/state.json")
            config_path = root / "config.yml"
            config_path.write_text(demo_config(state_path), encoding="utf-8")
            save_state(state_path, demo_state())
            demo_watchlist(state_path)
            runtime = Runtime.build(config_path, environment)
            try:
                server, thread, port = start_server(create_app(runtime, environment))
                try:
                    written = capture(sync_playwright, f"http://127.0.0.1:{port}", token, output_dir)
                finally:
                    server.should_exit = True
                    thread.join(timeout=10)
            finally:
                runtime.detach_redaction()
        finally:
            os.chdir(previous_directory)
    for path in written:
        print(f"wrote {path}")
    print(f"{len(written)} screenshots in {output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
