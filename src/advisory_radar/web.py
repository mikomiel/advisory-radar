"""Web UI and health/metrics endpoints (FastAPI, server-rendered HTML).

One process serves the UI, the REST-ish actions and the in-process scheduler
(see cli.py ``run``). Auth is a single bearer token from the environment
(``ADVISORY_RADAR_AUTH_TOKEN``); /healthz and /metrics stay unauthenticated for
container probes and scrapers. Pages are plain HTMLResponse renders -- no
frontend build step.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import heapq
import hmac
import html
import ipaddress
import json
import logging
import math
import re
import threading
import time
import traceback
import urllib.parse
import weakref
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from email.message import Message
from email.parser import HeaderParser
from pathlib import Path
from secrets import token_bytes
from typing import NamedTuple

import yaml
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from itsdangerous import BadSignature, URLSafeSerializer

from . import (
    __version__,
    applicability,
    core,
    decide,
    delivery,
    enrichment,
    feeds,
    inventory,
    pipeline,
    products,
    secrets_store,
    watchlist,
)
from .catalogue import NOTIFIER_SPECS, SOURCE_SPECS, NotifierSpec, SourceSpec
from .config import (
    _ENV_RE,
    DEFAULT_THRESHOLDS,
    LEVEL_RULES,
    MIN_SECRET_LENGTH,
    NOTIFIER_SECRET_KEYS,
    STORED_SECRET_MARKER,
    THRESHOLD_KEYS,
    WARNINGS,
    Config,
    ConfigError,
    Thresholds,
    _bool_option,
    config_from_document,
    enabled_flag,
    env_secret,
    expand_entry,
    expand_notifier,
    load_document,
    root_path,
    secret_values,
    stored_secret_keys,
)
from .http import Http, RedactFilter, json_text, log_safe, private_destination, resolve_host, urllib_http
from .notifiers import UnavailableNotifier, delivery_test_entry
from .plugins import Notifier
from .runtime import Runtime
from .secrets_store import StoredSecrets
from .settings import (
    SECRET_KEYS,
    SETTINGS_LOCK,
    StaleSettings,
    added_source_reference_error,
    is_reference,
    load_settings_document,
    save_settings,
)
from .settings import (
    fingerprint as settings_fingerprint,
)
from .sources import build_source
from .state import LockBusy, SourceError
from .storage import StoreUnavailable

LOG = logging.getLogger("advisory_radar")

#: The page's one inline stylesheet. A plain string, not an f-string: its braces stay single because
#: ``page`` interpolates the value instead of formatting it. Every colour pair was measured against WCAG
#: AA (text 4.5:1, control borders 3:1) in both schemes; ``--line`` is a decorative hairline only.
_STYLE = """<style>
:root{--bg:#FBFAF8;--surface:#FFFFFF;--ink:#171512;--muted:#6B6660;--line:#E2DDD2;--control:#767065;
--hover:#F1EEE7;--critical:#A3150F;--on-critical:#FFFFFF;--warning:#7A5200;--ok:#1B6B3D;
--sans:ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;
--mono:ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,'Liberation Mono',monospace;
color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#12110F;--surface:#1A1916;--ink:#F3F0E8;--muted:#A9A39A;
--line:#2E2C27;--control:#6B665B;--hover:#1E1D19;--critical:#F87171;--on-critical:#12110F;--warning:#E0A63A;
--ok:#6FD08C}}
*,*::before,*::after{box-sizing:border-box}
body{margin:0 auto;max-width:72rem;padding:0 2rem;background:var(--bg);color:var(--ink);
font-family:var(--sans);font-size:15px;line-height:1.6;font-variant-numeric:tabular-nums}
a{color:inherit;text-underline-offset:2px;text-decoration-thickness:1px}
a:hover{text-decoration-thickness:2px}
:focus-visible{outline:2px solid var(--ink);outline-offset:2px;border-radius:1px}
::selection{background:var(--ink);color:var(--bg)}
p{margin:.6rem 0}
code,pre{font-family:var(--mono);font-size:.9em}
pre{margin:.3rem 0;padding:.6rem .7rem;background:var(--surface);border:1px solid var(--line);overflow-x:auto}
ul{margin:.6rem 0 1rem;padding-left:1.15rem}
.skip{position:absolute;left:-9999px}
.skip:focus{left:1rem;top:.6rem;z-index:20;padding:.4rem .7rem;background:var(--ink);
color:var(--bg);text-decoration:none}
header.top{display:flex;align-items:center;gap:1.25rem;flex-wrap:wrap;padding:1rem 0;
border-bottom:1px solid var(--ink);position:sticky;top:0;z-index:10;background:var(--bg)}
.brand{display:inline-flex;align-items:center;gap:.55rem;margin-right:auto;font-weight:600;
letter-spacing:-.01em;text-decoration:none}
.mark{position:relative;width:11px;height:11px;border:1.5px solid currentColor;border-radius:50%}
.mark::after{content:'';position:absolute;inset:2.5px;border-radius:50%;background:currentColor}
nav.links{display:flex;gap:1.1rem;font-size:13px}
nav.links a{color:var(--muted);text-decoration:none;padding:.15rem 0;border-bottom:2px solid transparent}
nav.links a:hover{color:var(--ink)}
nav.links a[aria-current='page']{color:var(--ink);border-bottom-color:var(--ink)}
.session{font-size:13px}
.session form{display:inline;margin:0}
main{width:100%;padding-bottom:2rem}
.page-head{padding:1.9rem 0 .75rem}
h1{margin:0;font-size:clamp(1.6rem,1.2rem + 1.4vw,2rem);line-height:1.12;font-weight:600;
letter-spacing:-.02em;overflow-wrap:anywhere}
[id]{scroll-margin-top:5rem}
h2{margin:2.4rem 0 .5rem;padding-top:1.2rem;border-top:1px solid var(--line);font-size:1.05rem;
font-weight:600;letter-spacing:-.01em}
h3{margin:1.8rem 0 .4rem;color:var(--muted);font-size:12px;font-weight:600;letter-spacing:.08em;
text-transform:uppercase}
.muted{color:var(--muted)}
.small{font-size:13px}
.sec-num{margin-right:.55rem;color:var(--muted);font-family:var(--mono);font-size:12px;letter-spacing:0}
table{width:100%;border-collapse:collapse;margin:.5rem 0 1rem;font-size:14px}
table.levels{max-width:34rem}
th{padding:.5rem .55rem;border-bottom:1px solid var(--ink);color:var(--muted);font-size:11px;
font-weight:600;letter-spacing:.09em;text-transform:uppercase;text-align:left;white-space:nowrap}
td{padding:.55rem;border-bottom:1px solid var(--line);vertical-align:top}
td.nowrap,th.nowrap{white-space:nowrap}
th.narrow{width:5rem}
th.tag-col{width:15rem}
tr:hover td{background:var(--hover)}
td.num,th.num{text-align:right}
.scroll{overflow-x:auto}
.scroll table{min-width:40rem}
table.compact{width:auto;min-width:32rem}
.scroll table.compact{min-width:32rem}
.badge{display:inline-block;padding:0 .38rem;border:1px solid currentColor;border-radius:2px;
font-family:var(--mono);font-size:11px;font-weight:600;line-height:1.7;letter-spacing:.05em;
text-transform:uppercase;white-space:nowrap}
.badge-critical{color:var(--critical)}
.badge-warning{color:var(--warning)}
.badge-ok{color:var(--ok)}
.badge-neutral{color:var(--muted)}
.dot{display:inline-block;width:8px;height:8px;margin-right:.45rem;border-radius:50%;
background:var(--muted);vertical-align:baseline}
.dot-ok{background:var(--ok)}
.dot-bad{background:var(--critical)}
.notice{margin:.8rem 0;padding:.6rem .8rem;border:1px solid var(--line);border-left:3px solid var(--muted);
background:var(--surface);font-size:13.5px}
.notice-ok{border-left-color:var(--ok)}
.notice-warning{border-left-color:var(--warning)}
.notice-critical{border-left-color:var(--critical)}
button,.btn{display:inline-flex;align-items:center;gap:.4rem;margin:0;padding:.5rem .75rem;
border:1px solid var(--control);border-radius:2px;background:transparent;color:var(--ink);
font-family:inherit;font-size:13px;font-weight:500;line-height:1.1;cursor:pointer;text-decoration:none}
button:hover,.btn:hover{background:var(--hover)}
.btn-primary,.btn-primary:hover{border-color:var(--ink);background:var(--ink);color:var(--bg)}
.btn-danger{color:var(--critical);border-color:var(--critical)}
.btn-danger:hover{background:var(--critical);color:var(--on-critical)}
.btn-quiet{border-color:transparent;color:var(--muted)}
.btn-quiet:hover{color:var(--ink)}
label{display:grid;gap:.3rem;color:var(--muted);font-size:12px}
label>input:not([type='checkbox']),label>select,label>textarea{width:100%}
label.inline{display:flex;align-items:center;gap:.45rem;margin:.15rem 0}
label.inline>input{flex:1;min-width:6rem}
input,select,textarea{max-width:100%;padding:.35rem .5rem;border:1px solid var(--control);border-radius:2px;
background:var(--surface);color:var(--ink);font-family:inherit;font-size:14px}
input[type='checkbox']{width:1rem;height:1rem;padding:0;accent-color:var(--ink)}
textarea{width:100%;min-height:5rem}
input:focus-visible,select:focus-visible,textarea:focus-visible{outline:2px solid var(--ink);outline-offset:1px}
form.toolbar{display:flex;flex-wrap:wrap;align-items:flex-end;gap:.85rem 1rem;padding:1rem 0 1.1rem;
border-bottom:1px solid var(--line)}
form.toolbar input,form.toolbar select{min-width:7.5rem}
form.toolbar input[type='date']{min-width:9rem}
.toolbar-actions{display:flex;gap:.5rem;margin-left:auto}
.fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(16rem,1fr));gap:1rem;margin:.8rem 0 1.1rem}
label.poll{max-width:18rem}
fieldset{min-width:0;margin:.8rem 0;padding:.4rem .8rem .6rem;border:1px solid var(--line)}
label.choice{display:flex;align-items:flex-start;gap:.5rem;margin:.4rem 0}
label.choice>input:not([type='checkbox']){width:auto;margin:.15rem 0 0}
.field-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));gap:.5rem .9rem}
.notifier{padding:1.1rem 0;border-bottom:1px solid var(--line)}
.notifier-head{display:flex;flex-wrap:wrap;align-items:center;gap:.6rem;margin-bottom:.7rem}
.notifier-head b{font-size:15px}
label.check{display:inline-flex;align-items:center;gap:.4rem;margin-left:auto;color:var(--muted);font-size:12px}
label.check>b{color:var(--ink);font-size:14px}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin:.5rem 0 .75rem;
border-top:1px solid var(--ink);border-bottom:1px solid var(--line)}
.stat{padding:.9rem 1rem;border-right:1px solid var(--line)}
.stat:first-child{padding-left:0}
.stat:last-child{border-right:0}
.stat-label{display:block;color:var(--muted);font-size:11px;letter-spacing:.09em;text-transform:uppercase}
.stat-value{display:block;font-family:var(--mono);font-size:1.9rem;line-height:1.25;letter-spacing:-.02em}
.stat a{display:block;color:inherit;text-decoration:none}
.stat a:hover .stat-value{text-decoration:underline}
.pass{display:flex;flex-wrap:wrap;align-items:center;gap:.6rem 1.25rem;padding:1rem 0 1.1rem;
border-bottom:1px solid var(--line)}
.pass .grow{margin-right:auto}
.pass p{margin:0}
.bulk{display:flex;flex-wrap:wrap;gap:.5rem;padding:1rem 0;border-bottom:1px solid var(--line)}
.row-actions{display:flex;flex-wrap:wrap;gap:.4rem}
.row-actions form{display:inline}
nav.pager{display:flex;justify-content:space-between;gap:.6rem;margin:1rem 0 0}
.empty{margin:1.25rem 0;padding:1.25rem;border:1px dashed var(--control);color:var(--muted)}
.empty p:first-child{margin-top:0}
.empty p:last-child{margin-bottom:0}
dl.facts{display:grid;grid-template-columns:minmax(9rem,13rem) 1fr;gap:.15rem 1.25rem;margin:1.1rem 0 0}
dl.facts div{display:contents}
dt{padding:.25rem 0;color:var(--muted);font-size:11px;letter-spacing:.07em;text-transform:uppercase}
dd{margin:0;padding:.25rem 0;overflow-wrap:anywhere}
.strip{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem 1.5rem;
padding:.9rem 0;border-bottom:1px solid var(--line)}
.strip p{margin:0}
.login{max-width:24rem;margin:1.25rem 0 0;padding:1.5rem;background:var(--surface);border:1px solid var(--line)}
.login form{display:grid;gap:.6rem;margin-top:1rem}
.login button{justify-content:center}
.back{margin:1.75rem 0 0;font-size:13px}
footer.bottom{display:flex;flex-wrap:wrap;justify-content:space-between;gap:.4rem 1.5rem;
padding:1.1rem 0;border-top:1px solid var(--line);color:var(--muted);font-size:12px}
footer.bottom a{color:var(--muted);text-decoration:none}
footer.bottom a:hover{color:var(--ink);text-decoration:underline}
.probes{display:flex;gap:1rem}
@media (max-width:48rem){
body{padding:0 1.1rem}
header.top{position:static;gap:.6rem;padding:.85rem 0}
.brand{order:1}
.session{order:2;margin-left:auto}
nav.links{order:3;width:100%;flex-wrap:nowrap;overflow-x:auto;gap:.9rem;padding-bottom:.15rem}
.stats{grid-template-columns:repeat(2,minmax(0,1fr))}
.stat{padding:.8rem 0;border-right:0;border-bottom:1px solid var(--line)}
.stat:nth-child(2n){padding-left:1rem;border-left:1px solid var(--line)}
dl.facts{grid-template-columns:1fr;gap:0}
dt{margin-top:.55rem}
}
@media print{
header.top,footer.bottom,.session,form.toolbar,nav.pager,.bulk,.row-actions{display:none}
body{max-width:none;background:#fff;color:#000}
}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
</style>"""

#: The authenticated navigation, in reading order: (path, label).
_NAV = (
    ("/", "Dashboard"),
    ("/inbox", "Inbox"),
    ("/alerts", "Alerts"),
    ("/parked", "Parked"),
    ("/config", "Config"),
    ("/sources", "Sources"),
    ("/watchlist", "Watchlist"),
    ("/inventory", "Inventory"),
    ("/runs", "Runs"),
)

#: What ``POST /run`` may report through the signed ``/?result=<token>`` redirect it lands on. Only these
#: codes are rendered; a token that fails its signature, age or session binding renders nothing. The notice is
#: about the request just made, not about the stored last pass, so a failed or skipped request cannot read as
#: an old success. A fault before the pass starts (an unreadable store, an unreadable watchlist) returns 1
#: without writing a run record, hence the conditional: the newest entry is this pass only when it got far
#: enough to record one.
_RUN_NOTICES = {
    0: ("ok", "Pass finished. <a href='/runs'>Open Run history</a>."),
    1: (
        "critical",
        "The pass failed. Its result is the newest entry in Run history when the pass recorded one. "
        "<a href='/runs'>Open Run history</a>.",
    ),
    2: ("warning", "A pass is already running. Nothing was sent and nothing was changed."),
    -1: ("warning", "Running a pass is not available in this process."),
}


#: The rule settings ``/config`` offers as choices: (overlay key, legend, ((value, what the reader gets), ...)).
_RULE_CHOICES = (
    (
        "level_rule",
        "Level rule",
        (
            (
                "takeover",
                "Critical is a remote takeover risk, known exploitation, or a CVSS and EPSS at or above the numbers "
                "above; what can only stop a service, or has a low impact, is otherwise recorded and not sent.",
            ),
            (
                "cvss",
                "Critical is known exploitation, or a CVSS at or above the first number together with an EPSS at or "
                "above the second or a remote vector that needs no login and no user action; only a score below the "
                "third number is suppressed.",
            ),
        ),
    ),
    (
        "include_login_required",
        "Attacks that need a login (read by the takeover rule only)",
        (
            ("true", f"A takeover that needs a login is critical too, from a score of {core.LOGIN_CVSS}."),
            ("false", "A takeover that needs a login is not critical for that reason alone."),
        ),
    ),
    (
        "warnings",
        "Warnings",
        (
            (
                "panel",
                "Critical advisories send a message, and most warnings are only recorded in the panel: some flaws are "
                "only in the panel until their exploitation is confirmed. An Adobe Commerce bulletin, and a warning "
                "that nothing can measure again, is still sent. A CVE that nobody ever scores sends no message.",
            ),
            (
                "daily",
                "As panel, and one message a day lists the new warnings of the panel. A day without one sends nothing.",
            ),
            ("immediately", "Every warning sends a message; what the level rule suppresses is still not sent."),
        ),
    ),
)


def _rule_notice(cfg: Config, state: Mapping) -> str:
    """Says once after an upgrade what changed: the level rule, and that a warning stays in the panel.

    Each half is shown while the configuration does not state its key and a watch entry shows that this installation
    worked the old way, so it is empty on a new installation and leaves with the last of those entries. The signs are
    an entry that the old rule judged, now or before its re-evaluation (``rule_changed``), and any entry from before the
    panel took over (``panel_since``).
    """
    watch = state.get("watch")
    entries = [entry for entry in watch.values() if isinstance(entry, dict)] if isinstance(watch, dict) else []
    old_rule = "level_rule" not in cfg.raw and any(
        entry.get("rule_changed") is True or Thresholds.from_snapshot(entry.get("thresholds")).level_rule == "cvss"
        for entry in entries
    )
    # A message counts from the time it was queued: one that waited during the upgrade is from before it.
    since, seen = _number(state.get("panel_since")), state.get("seen") or {}
    from_before = any(
        not since or core.seen_claim_time(seen.get(cve), state.get("deliveries")) < since
        for cve in (watch if isinstance(watch, dict) else ())
    )
    parts = []
    if old_rule:
        parts.append(
            "<strong>The rule that decides the level of an advisory changed.</strong> Critical now means a remote "
            "takeover risk or known exploitation, and an advisory that can only stop a service, or has a low impact, "
            "is recorded and not sent. What you were already told stays as it is. <code>level_rule: cvss</code> in "
            "config.yml or on the <a href='/config#thresholds'>configuration page</a> restores the old rule, and "
            "<code>level_rule: takeover</code> keeps the new one."
        )
    if "warnings" not in cfg.raw and from_before:
        parts.append(
            "<strong>A warning no longer sends a message.</strong> It is <a href='/inbox?state=panel'>recorded in the "
            "panel</a> and is sent when it becomes critical. <code>warnings: immediately</code> in config.yml or on "
            "the <a href='/config#thresholds'>configuration page</a> restores the messages, and "
            "<code>warnings: panel</code> keeps them off."
        )
    if not parts:
        return ""
    return _notice(
        " ".join(parts) + " State a key in config.yml, or set it on the configuration page, to hide its part of this "
        "notice."
    )


#: How long a listed product may go without a match before the watchlist page says so.
_SILENCE_SECONDS = 7 * 86400
#: How many products that notice names.
_SILENT_NAMED = 10


def _silence_notice(state: Mapping, rows: Sequence[Mapping[str, object]], excluded: Sequence[str]) -> str:
    """Names the listed products that no item ever matched, once the passes cover ``_SILENCE_SECONDS``.

    The time runs from the first pass that had the product in the list to the last pass, not to now: an instance that
    was switched off did not look. An excluded product is silent on purpose, and a damaged record says nothing.
    """
    matches, since = state.get("product_matches", {}), state.get("product_since")
    if not isinstance(matches, dict) or not isinstance(since, dict):
        return ""
    runs = state.get("runs")
    last = _epoch(runs[-1].get("at")) if isinstance(runs, list) and runs and isinstance(runs[-1], dict) else None
    silent = []
    for row in rows:
        product = str(row.get("id", ""))
        start = _epoch(since.get(product))
        if product in excluded or product in matches or start is None or last is None:
            continue
        if last - start >= _SILENCE_SECONDS:
            silent.append(product)
    if not silent:
        return ""
    names = ", ".join(f"<code>{esc(product)}</code>" for product in silent[:_SILENT_NAMED])
    if len(silent) > _SILENT_NAMED:
        names += f" and {len(silent) - _SILENT_NAMED} more"
    return _notice(
        f"<strong>Nothing has arrived yet about:</strong> {names}. In at least {_SILENCE_SECONDS // 86400} days no "
        "source has carried anything about them, and that can mean that no source covers them. Check your "
        "<a href='/sources'>sources</a>, or add a feed with <a href='/watchlist/products'>the product picker</a>.",
        "warning",
    )


def _run_notice(code: int | None) -> str:
    """The result of the Run a pass now request this page was redirected from, or nothing when there is none."""
    notice = _RUN_NOTICES.get(code) if code is not None else None
    return _notice(f"<strong>This request:</strong> {notice[1]}", notice[0]) if notice else ""


def _response_text(value: str) -> str:
    """``value`` made UTF-8 encodable: one legacy surrogate in state must not fail the whole page."""
    return value.encode("utf-8", "replace").decode("utf-8")


def esc(value: object) -> str:
    return html.escape(_response_text(str(value)))


def _nav(active: str) -> str:
    """The section links, with the current page marked for assistive technology and for the stylesheet."""
    links = []
    for path, label in _NAV:
        current = " aria-current='page'" if path == active else ""
        links.append(f"<a href='{path}'{current}>{label}</a>")
    return f"<nav class='links' aria-label='Main'>{''.join(links)}</nav>"


_PREFIX_ATTR_RE = re.compile(r"(\s(?:href|action|formaction)=(['\"]))(/(?!/))")


def _prefix_html(document: str, prefix: str) -> str:
    """Prefix root-relative HTML navigation and form URLs when served beneath a subpath."""
    if not prefix:
        return document
    return _PREFIX_ATTR_RE.sub(lambda match: f"{match.group(1)}{prefix}{match.group(3)}", document)


def _route_path(request: Request) -> str:
    """The request path with any ASGI ``root_path`` prefix stripped once."""
    path = request.scope.get("path", request.url.path)
    root = request.scope.get("root_path", "").rstrip("/")
    if root and (path == root or path.startswith(f"{root}/")):
        return path[len(root) :] or "/"
    return path


def page(
    title: str,
    body: str,
    *,
    active: str = "",
    actions: str = "",
    minimal: bool = False,
    status_code: int = 200,
    headers: Mapping[str, str] | None = None,
    prefix: str = "",
) -> HTMLResponse:
    """One page: the shared shell (head, navigation, title, footer) around a page's body.

    ``actions`` is the sign-out form, and is what makes the navigation authenticated; ``minimal`` keeps the
    brand alone, for the pages a signed-out visitor sees. ``active`` is the path the navigation marks as the
    current section, so an advisory page keeps "Alerts" marked.
    """
    brand = "<a class='brand' href='/'><span class='mark' aria-hidden='true'></span>advisory-radar</a>"
    header = brand if minimal else f"{brand}{_nav(active)}<div class='session'>{actions}</div>"
    document = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<meta name='color-scheme' content='light dark'>"
        f"<title>{esc(title)} · advisory-radar</title>{_STYLE}</head><body>"
        "<a class='skip' href='#main'>Skip to content</a>"
        f"<header class='top'>{header}</header>"
        f"<main id='main'><div class='page-head'><h1>{esc(title)}</h1></div>{body}</main>"
        f"<footer class='bottom'><span>advisory-radar {esc(__version__)}</span>"
        "<span class='probes'><a href='/healthz'>healthz</a><a href='/readyz'>readyz</a>"
        "<a href='/metrics'>metrics</a></span></footer></body></html>"
    )
    document = _prefix_html(document, prefix)
    return HTMLResponse(document, status_code=status_code, headers=headers)


def _page_for(prefix: str) -> Callable[..., HTMLResponse]:
    if not prefix:
        return page
    return lambda *args, **kwargs: page(*args, prefix=prefix, **kwargs)


def _redirect_for(prefix: str) -> Callable[..., RedirectResponse]:
    if not prefix:
        return RedirectResponse

    def _redirect(url: str, status_code: int = 303, **kwargs) -> RedirectResponse:
        target = f"{prefix}{url}" if url.startswith("/") and not url.startswith("//") else url
        return RedirectResponse(target, status_code=status_code, **kwargs)

    return _redirect


class Auth:
    #: How long a run-result token stays valid: enough for the 303 redirect and a reload, no longer.
    RUN_RESULT_TTL = 120

    def __init__(self, token: str) -> None:
        self._serializer = URLSafeSerializer(token, salt="advisory-radar-session")
        self._run_serializer = URLSafeSerializer(token, salt="advisory-radar-run-result")

    def login_cookie(self) -> str:
        return self._serializer.dumps({"t": time.time()})

    def valid(self, request: Request) -> bool:
        cookie = request.cookies.get("advisory_radar_session")
        if not cookie:
            return False
        try:
            data = self._serializer.loads(cookie)
        except BadSignature:
            return False
        return time.time() - float(data.get("t", 0)) < 7 * 86400

    def run_result(self, code: int, cookie: str) -> str:
        """A short-lived token saying what this session's Run a pass now returned.

        The session binding keeps the token from being replayed by another signed-in session: the redirect is
        followed by the same browser that submitted the form, and its cookie is what the token names.
        """
        return self._run_serializer.dumps({"ran": code, "t": time.time(), "s": _session_binding(cookie)})

    def read_run_result(self, value: str | None, cookie: str | None) -> int | None:
        """The code in a run-result token, or None when it is absent, forged, stale or another session's."""
        if not value or not cookie:
            return None
        try:
            data = self._run_serializer.loads(value)
        except BadSignature:
            return None
        if not isinstance(data, dict) or data.get("s") != _session_binding(cookie):
            return None
        ran, issued = data.get("ran"), data.get("t")
        if isinstance(ran, bool) or not isinstance(ran, int) or ran not in (0, 1, 2, -1):
            return None
        if isinstance(issued, bool) or not isinstance(issued, (int, float)):
            return None
        age = time.time() - issued
        return ran if 0 <= age <= self.RUN_RESULT_TTL else None


def _session_binding(cookie: str) -> str:
    """The short digest a run-result token carries instead of the session cookie itself."""
    return hashlib.sha256(cookie.encode()).hexdigest()[:16]


def _public_url(url: str) -> str:
    """The origin only: a source URL can carry a token in its userinfo, query *or path*."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    if not parts.scheme or not parts.hostname:
        return ""
    return f"{parts.scheme}://{parts.hostname}"


#: Why a source added from the settings overlay may not point into a private network. One wording, so the probe
#: and the save form cannot drift.
PRIVATE_SOURCE_REFUSAL = (
    "this address is on a private network, and a source added on this page may not point there; "
    "add it in config.yml, or set allow_private_sources: true"
)


def _url_scheme(url: str) -> str:
    """The scheme of a URL a person typed, or "" when it cannot be parsed as one."""
    try:
        return urllib.parse.urlsplit(url).scheme
    except ValueError:
        return ""


def _number(value: object, default: int = 0) -> int:
    """A state value as an integer: a hand-edited or older state must not break a probe or a scrape.

    ``NaN`` and ``inf`` are floats that ``int()`` refuses (and that Python's JSON reader accepts), so the
    conversion is guarded too -- that is the whole point of this helper.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    try:
        return int(value)
    except (ValueError, OverflowError):
        return default


def _length(value: object) -> int:
    """A collection's size, or 0: a malformed document must not raise from a probe or a scrape."""
    return len(value) if isinstance(value, (list, dict, tuple, set)) else 0


def _epoch(value: object) -> int | None:
    """A stored epoch second this process can render, or None when the state holds nothing usable.

    ``_when`` and the dashboard's 24-hour count share this one check, so a value the page cannot print is never
    counted as a time either.
    """
    stamp = _number(value, -1)
    if stamp < 0:
        return None
    try:
        datetime.fromtimestamp(stamp, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None
    return stamp


def _when(value: object) -> str:
    """A stored epoch second as a UTC date and time, or empty when the state holds nothing usable.

    Every page prints state as it was written, and a hand-edited or older state can hold a string, a ``NaN`` or a
    timestamp outside the representable range. A page that raised would take the whole UI down for one bad field.
    """
    stamp = _epoch(value)
    if stamp is None:
        return ""
    return datetime.fromtimestamp(stamp, tz=UTC).strftime("%Y-%m-%d %H:%M")


def _day_text(value: object) -> str:
    """A stored epoch second as the UTC ``YYYY-MM-DD`` a day filter takes, or empty when unusable."""
    stamp = _epoch(value)
    if stamp is None:
        return ""
    return datetime.fromtimestamp(stamp, tz=UTC).strftime("%Y-%m-%d")


#: One page of /alerts: a screenful of rows, and small enough to stay fast on a phone.
ALERT_PAGE_SIZE = 50
#: The filters /alerts keeps in the URL. One tuple, so the form and the pagination links cannot disagree.
ALERT_FILTERS = ("tag", "source", "outcome", "q", "since", "until", "inventory")
#: The outcomes a seen record can carry. A filter value outside this list matches nothing.
SEEN_OUTCOMES = ("delivered", "dropped", "filtered", "panel", "suppressed", "backlog", "alias", "not-security")
#: The outcomes of an advisory that was judged and not sent; ``core.unsent_note`` holds its title, link and reason.
UNSENT_OUTCOMES = ("panel", "suppressed", "backlog")
#: The states one inbox row can carry, most current first. ``open`` is a filter over the queue states, never a
#: state a row holds: one link names everything the queue still owes, without inventing a fourth state.
INBOX_STATES = (
    "pending",
    "held",
    "carried",
    "parked",
    "delivered",
    "dropped",
    "filtered",
    "panel",
    "suppressed",
    "backlog",
    "alias",
    "not-security",
    "notified",
)
#: The states that still owe work; ``/inbox?state=open`` names exactly these.
INBOX_OPEN_STATES = ("pending", "held", "carried", "parked")
#: The filters /inbox keeps in the URL, so the form, the links and the pagination cannot disagree.
INBOX_FILTERS = ("state", "tag", "source", "q", "since", "until")


def _advisory_token(identifier: str) -> str:
    """A slash-free path segment that resolves this exact record, which may itself be (or contain) a URL.

    The token is an address, not display text: it must be lossless and injective. Replacing a character that
    UTF-8 cannot encode makes two identities share one token, so following one advisory's row opens another's
    record. ``surrogatepass`` encodes the exact code points instead; the value is a stored identity, and the
    matching decoder reads it back the same way.
    """
    return base64.urlsafe_b64encode(identifier.encode("utf-8", "surrogatepass")).decode("ascii").rstrip("=")


def _advisory_identifier(token: str) -> str:
    """The identifier an advisory link names; a 400 page when the segment was not produced by the list.

    Decoded with the same ``surrogatepass`` the token encoder uses, so an identity that is not a Unicode
    scalar value names its own record rather than becoming a 400 page.
    """
    try:
        identifier = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True).decode(
            "utf-8", "surrogatepass"
        )
    except (binascii.Error, ValueError):
        raise HTTPException(status_code=400, detail="malformed advisory link; open /alerts and follow a row") from None
    if not identifier:
        raise HTTPException(status_code=400, detail="malformed advisory link; open /alerts and follow a row")
    return identifier


#: The severity tags a message can carry; the alert filter and the route form offer these.
TAGS = ("critical", "warning")
#: Fixed route rows on /config. More rules already configured are rendered too, so a save cannot drop them.
ROUTE_FORM_ROWS = 3


def _day_start(value: str, where: str) -> int:
    """A ``YYYY-MM-DD`` filter as the UTC epoch of that day's midnight; a 400 page when it is not a date."""
    try:
        return int(datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=UTC).timestamp())
    except (ValueError, OverflowError):
        raise HTTPException(status_code=400, detail=f"{where} must be a date like 2026-10-21") from None


def _cursor_encode(at: int, identifier: str) -> str:
    """A page position as URL-safe base64 of ``[at, identifier]``, without padding.

    JSON with ``ensure_ascii`` escapes a legacy identifier that is not a Unicode scalar value instead of
    replacing it, because the cursor must name the exact record it stopped after: a substituted character
    would sort before the original and the next page would repeat the same rows forever.
    """
    payload = json.dumps([at, identifier], ensure_ascii=True).encode("ascii")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _cursor_decode(value: str) -> tuple[int, str]:
    """The position a ``cursor``/``before`` parameter names; a 400 page when it is not one.

    The value is the JSON pair :func:`_cursor_encode` produced, decoded losslessly: an identifier may contain
    a colon (``src:<guid>``) or a character that is not a Unicode scalar value. Nothing about it is trusted:
    it comes from the URL, and anything that is not that pair is refused.
    """
    malformed = HTTPException(status_code=400, detail="malformed page cursor; open /alerts again")
    try:
        # ``validate`` is the point: the default decoder silently drops characters outside the alphabet, so
        # ``...!`` would decode instead of being refused. URL-safe characters only, no padding requirement.
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        raise malformed from None
    try:
        at, identifier = json.loads(raw)
        return int(at), str(identifier)
    except (ValueError, TypeError, OverflowError, RecursionError):
        # ``1e999`` parses to an infinity ``int()`` cannot take, and a deeply nested list exhausts the
        # parser's stack; neither is a ``ValueError``, and neither is a position this page ever rendered.
        raise malformed from None


def _position(identifier: str, record: Mapping) -> tuple[int, str]:
    """A seen record's sort position: its recorded time, then the identifier ascending.

    A record without a usable time sorts as epoch zero rather than raising: one hand-edited field must
    not take the alert history down, and the page already renders such a time as blank.
    """
    return _number(record.get("at"), 0), identifier


def _matches_seen(
    identifier: str,
    record: Mapping,
    filters: Mapping[str, str],
    since: int | None,
    until: int | None,
) -> bool:
    """Whether one seen record passes every filter.

    The source filter compares the configured ``source_id`` exactly. It never falls back to ``source``, which
    is display text -- a feed item's advisory heading -- and matching it would answer a question the record
    does not hold an answer to. A record that predates the delivery snapshot carries only
    ``at``/``outcome``, so a tag, source id or title filter excludes it: matching on an empty value would be a
    lie. The date range and the text filter still apply, so it stays findable by its identifier.
    """
    if filters.get("tag") and record.get("tag") != filters["tag"]:
        return False
    if filters.get("source") and record.get("source_id") != filters["source"]:
        return False
    if filters.get("outcome") and record.get("outcome") != filters["outcome"]:
        return False
    text = filters.get("q")
    if text:
        needle = text.casefold()
        title = record.get("title")
        if needle not in identifier.casefold() and not (isinstance(title, str) and needle in title.casefold()):
            return False
    at = _number(record.get("at"), 0)
    if since is not None and at < since:
        return False
    return until is None or at < until


def _alert_page(
    rows: Sequence[tuple[tuple[int, str], Mapping]],
    cursor: tuple[int, str] | None,
    before: tuple[int, str] | None,
) -> tuple[list[tuple[tuple[int, str], Mapping]], tuple[int, str] | None, tuple[int, str] | None]:
    """One page of ordered rows, and the positions its previous/next links point at.

    ``/alerts`` and ``/inbox`` share it: both order by ``(at desc, identifier asc)`` and page the same way.

    Keyset, not an offset: both directions slice the same ordered list, so a record arriving between two
    requests cannot shift a page and make a row repeat or go missing. ``cursor`` continues towards older
    records (the next link); ``before`` towards newer ones (the previous link). Newest first by
    ``(at desc, identifier asc)``.
    """
    ordered = sorted(rows, key=lambda item: (-item[0][0], item[0][1]))
    keys = [(-position[0], position[1]) for position, _ in ordered]
    if cursor is not None:
        start = (-cursor[0], cursor[1])
        window = [item for item, key in zip(ordered, keys, strict=True) if key > start][:ALERT_PAGE_SIZE]
    elif before is not None:
        limit = (-before[0], before[1])
        newer = [item for item, key in zip(ordered, keys, strict=True) if key < limit]
        window = newer[-ALERT_PAGE_SIZE:]
    else:
        window = ordered[:ALERT_PAGE_SIZE]
    if not window:
        return [], None, None
    first, last = window[0][0], window[-1][0]
    first_key, last_key = (-first[0], first[1]), (-last[0], last[1])
    # One row past either edge is enough to know that direction has a page, without counting pages.
    previous = first if keys and keys[0] < first_key else None
    following = last if keys and keys[-1] > last_key else None
    return list(window), previous, following


def _stored_strings(value: object) -> tuple[str, ...]:
    """The string members of a stored list; a bare string is one value, never one per character."""
    if isinstance(value, str):
        return (value,) if value else ()
    if isinstance(value, (list, tuple)):
        return tuple(item for item in value if isinstance(item, str))
    return ()


def _related(identifiers: Iterable[object], *, limit: int = 4) -> tuple[tuple[str, ...], int]:
    """The related identifiers a row may show, and how many others the message named.

    Returns the first ``limit + 1`` unique identifiers (a row drops its own and still has ``limit``) and the
    number of other identifiers. The full list is shared, never copied per row: a message may name thousands
    of advisories, and one tuple per identifier would be quadratic memory for a page that renders a handful.
    """
    unique = tuple(dict.fromkeys(item for item in identifiers if isinstance(item, str)))
    return unique[: limit + 1], max(0, len(unique) - 1)


def _queue_time(entry: Mapping) -> int:
    """When a queued message entered the queue, from the best clock the state recorded.

    ``queued_at`` is written by this version; an entry queued before it has only its first delivery attempt,
    and one never attempted has no clock at all. 0 says unknown -- it is never read as epoch.
    """
    for key in ("queued_at", "first_attempt_at"):
        value = entry.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
    return 0


def _pending_oldest_age(pending: object, now: int, quiet_hours: delivery.QuietHours | None) -> int:
    """Seconds the oldest sendable pending message has waited; 0 when none waits or none has a queue time."""
    if not isinstance(pending, list):
        return 0
    oldest = 0
    for entry in pending:
        if not isinstance(entry, dict) or delivery.is_held(now, entry, quiet_hours):
            continue
        queued = _queue_time(entry)
        if queued:
            oldest = max(oldest, now - queued)
    return oldest


def _age_text(seconds: int) -> str:
    """A duration as the largest whole unit the age needs; a negative age reads as zero."""
    seconds = max(0, seconds)
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"


def _source_health_state(record: object, interval: object, now: int) -> str:
    """One source's health as /sources and the dashboard both read it: ok, failing, stale, off or never.

    ``stale`` is a recorded success older than two fetch intervals: the interval decides when the next fetch
    is due, so two missed windows mean nothing is polling, not that the feed is down. A source with no
    interval is fetched every pass, so only its recorded outcome is judged. ``off`` is a source that the rest of
    the configuration leaves nothing to do (``SourceWindow.off``): not a fault, and not an answer.
    """
    if not isinstance(record, dict) or not record:
        return "never"
    if record.get("off") is True:
        return "off"
    if record.get("ok") is not True:
        return "failing"
    at = record.get("at")
    if (
        isinstance(interval, int)
        and not isinstance(interval, bool)
        and interval > 0
        and isinstance(at, int)
        and not isinstance(at, bool)
        and now - at >= interval * 2
    ):
        return "stale"
    return "ok"


#: A fact's rank: parked work needs a decision, then the queue, then carried work, then history. Within one
#: rank the newest fact is shown; every fact stays on the row for the filters and the "also" line, so a
#: co-named message can never replace an identifier's own state.
_INBOX_FACT_RANK = {"parked": 0, "pending": 1, "held": 1, "carried": 2}
#: The event outcomes that are a transport result in their own right; anything else is an event notice only.
_EVENT_STATES = ("delivered", "dropped")
#: The message kinds that are about every identifier they name, owned by ``core``: an escalation is one CVE
#: and a bulletin is its own id. A ``new`` message names everything its text mentioned, so its claim decides
#: ownership. The same rule applies to delivery events, where a ``new`` event is the message rather than its
#: judgement.
_WHOLE_KINDS = core.WHOLE_MESSAGE_KINDS
#: No claim time sorts last: an entry with no recorded time is not assumed to be the oldest.
_UNKNOWN_CLAIM = 1 << 62
#: Claim kinds break a same-time tie: parked work needs a decision, then the queue, then history. A
#: suppression recorded in the same pass as a queued message must not take that message's identifier.
_CLAIM_PARKED, _CLAIM_PENDING, _CLAIM_SEEN = 0, 1, 2


def _seen_claim_time(record: Mapping, deliveries: Mapping) -> int:
    """The queue time of the message that recorded this identifier, shared with settlement and the detail page."""
    return core.seen_claim_time(record, deliveries)


def _fact_rank(state: str) -> int:
    """The display rank of one fact; a delivered or dropped event ranks as history, not as a notification."""
    if state in _INBOX_FACT_RANK:
        return _INBOX_FACT_RANK[state]
    return 3 if state in _EVENT_STATES else 4


def _identifier_tag(source: Mapping, identifier: str) -> str:
    """The severity recorded for this identifier, falling back to the message's aggregate tag.

    One message can judge a critical CVE and a warning CVE: each row must carry its own level, or the
    critical filter and the dashboard would select a message-level set instead of the identifier-level one.
    A non-CVE identifier usually has no level of its own and falls back to the message's tag.
    """
    levels = source.get("levels")
    if isinstance(levels, dict):
        level = levels.get(identifier)
        if isinstance(level, str) and level:
            return level
    tag = source.get("tag")
    return tag if isinstance(tag, str) else ""


def inbox_rows(state: Mapping, *, now: int, quiet_hours: delivery.QuietHours | None = None) -> list[dict]:
    """One row per identifier, aggregating every fact the state holds about it.

    A row is never a merge of two advisories. Ownership is the first claim: the state record, parked message
    or queued message that first named an identifier owns it, and every later message that merely mentions it
    adds context instead of replacing its state or severity. That is what keeps a new feed item from hiding a
    parked critical, and a delivered GHSA from being queued again as work. The same distinction decides what
    a delivery event delivered (only the identifiers its seen records point at; an escalation or bulletin is
    about all it names) and whether carried work introduces an identifier (an item naming only
    already-classified identifiers adds context). Grouping a multi-CVE bulletin into one row would merge
    unrelated advisories and lose each one's own level, so the grouping stops at the identifier; resolving
    true aliases is S04's job.

    Facts rank parked, then pending/held, then carried, then history (delivered and the other seen outcomes),
    then an event-only notification. The primary fact is displayed; every fact stays available to the
    filters and to the "also" line. ``at`` is when the primary fact began, and ``detail`` says whether the
    advisory page can resolve the row.
    """
    rows: dict[str, dict] = {}
    mentions: list[tuple[str, dict]] = []
    carried_facts: list[tuple[str, dict]] = []

    seen = state.get("seen")
    seen = seen if isinstance(seen, dict) else {}
    deliveries = state.get("deliveries")
    deliveries = deliveries if isinstance(deliveries, dict) else {}
    pending = state.get("pending")
    pending = [entry for entry in pending if isinstance(entry, dict)] if isinstance(pending, list) else []
    parked = state.get("parked")
    parked = [entry for entry in parked if isinstance(entry, dict)] if isinstance(parked, list) else []

    # What the live messages own. A message written by this version records ``fresh``: exactly the
    # identifiers it introduced, so ownership does not change when it is delivered, parked or released. Its
    # other ids are mentions. Entries and records from before that key keep the older claim-time heuristic
    # (earliest recorded time, then parked, then queue, then history; unknown time sorts last).
    fresh_claimed: set[str] = set()
    legacy_claims: dict[str, tuple[int, int, int]] = {}

    def claim(identifiers: Iterable[str], *, kind: int, at: object, index: int) -> None:
        stamp = _number(at, 0)
        key = (stamp if stamp > 0 else _UNKNOWN_CLAIM, kind, index)
        for identifier in identifiers:
            current = legacy_claims.get(identifier)
            if current is None or key < current:
                legacy_claims[identifier] = key

    for identifier, record in seen.items():
        if isinstance(identifier, str) and isinstance(record, dict):
            claim((identifier,), kind=_CLAIM_SEEN, at=_seen_claim_time(record, deliveries), index=0)
    for index, entry in enumerate(parked):
        if "fresh" in entry:
            if entry.get("kind") not in _WHOLE_KINDS:
                fresh_claimed.update(_stored_strings(entry.get("fresh")))
        elif entry.get("kind") not in _WHOLE_KINDS:
            # The claim time is when the message was queued, not when it parked: parking is a later transport
            # state and must not hand the identifier to a message that arrived in between. A whole-message
            # entry is additional work, so it never competes for an exclusive claim.
            claim(_stored_strings(entry.get("ids")), kind=_CLAIM_PARKED, at=_queue_time(entry), index=index)
    for index, entry in enumerate(pending):
        if "fresh" in entry:
            if entry.get("kind") not in _WHOLE_KINDS:
                fresh_claimed.update(_stored_strings(entry.get("fresh")))
        elif entry.get("kind") not in _WHOLE_KINDS:
            claim(_stored_strings(entry.get("ids")), kind=_CLAIM_PENDING, at=_queue_time(entry), index=index)

    def make(
        identifier_id: str,
        *,
        state: str,
        at: object,
        origin: str,
        detail: bool = True,
        tag: object = "",
        title: object = "",
        link: object = "",
        source: object = "",
        related: tuple[tuple[str, ...], int] = ((), 0),
        mention: bool = False,
    ) -> dict:
        head, others = related
        return {
            "state": state,
            "at": _number(at, 0),
            "rank": _fact_rank(state),
            "origin": origin,
            "tag": tag if isinstance(tag, str) else "",
            "title": title if isinstance(title, str) else "",
            "link": link if isinstance(link, str) else "",
            "source": source if isinstance(source, str) else "",
            "aliases": tuple(alias for alias in head if alias != identifier_id)[:4],
            "alias_count": others,
            "detail": detail,
            "mention": mention,
        }

    def own(identifier: str, fact: dict) -> None:
        """Record a fact the identifier owns; it may become the row's primary fact."""
        row = rows.get(identifier)
        if row is None:
            row = rows[identifier] = {
                "identifier": identifier,
                "facts": [],
                "origins": set(),
                "source_set": set(),
                "sources": (),
                "detail": False,
                "aliases": (),
                "primary_origin": "",
                "primary_rank": None,
                "primary_at": 0,
            }
        if fact["detail"]:
            row["detail"] = True
        if fact["origin"] in row["origins"]:
            return
        row["origins"].add(fact["origin"])
        if fact["source"]:
            row["source_set"].add(fact["source"])
        row["facts"].append(fact)
        # The primary is maintained incrementally: rank first, then the newest fact within it.
        if (
            row["primary_rank"] is None
            or fact["rank"] < row["primary_rank"]
            or (fact["rank"] == row["primary_rank"] and fact["at"] > row["primary_at"])
        ):
            row["primary_rank"] = fact["rank"]
            row["primary_at"] = fact["at"]
            for key in ("state", "at", "tag", "title", "link", "alias_count"):
                row[key] = fact[key]
            row["aliases"] = fact["aliases"]
            row["primary_origin"] = fact["origin"]

    def mention(identifier: str, fact: dict) -> None:
        """Record context for a row that exists; a mention never creates a row and never becomes primary."""
        row = rows.get(identifier)
        if row is None or fact["origin"] in row["origins"]:
            return
        row["origins"].add(fact["origin"])
        if fact["source"]:
            row["source_set"].add(fact["source"])
        row["facts"].append({**fact, "mention": True})

    def legacy_owned(identifier: str, *, kind: int, index: int, at: int) -> bool:
        """Whether the legacy claim order gives this message the identifier.

        Recorded ownership is reserved: a message that wrote ``fresh`` keeps its identifiers even if an older
        entry's text names them, so the legacy branch never duplicates it.
        """
        if identifier in fresh_claimed:
            return False
        stamp = at if at > 0 else _UNKNOWN_CLAIM
        return legacy_claims.get(identifier) == (stamp, kind, index)

    def seen_owned(identifier: str, record: Mapping) -> bool:
        """Whether the seen record owns the identifier, rather than being context for a live message."""
        if identifier in fresh_claimed:
            return False
        stamp = _seen_claim_time(record, deliveries)
        return legacy_claims.get(identifier) == (stamp if stamp > 0 else _UNKNOWN_CLAIM, _CLAIM_SEEN, 0)

    for index, entry in enumerate(pending):
        identifiers = list(dict.fromkeys(_stored_strings(entry.get("ids"))))
        related = _related(identifiers)
        fresh = entry.get("fresh")
        fresh_set = set(_stored_strings(fresh)) if isinstance(fresh, (list, tuple)) else None
        held = delivery.is_held(now, entry, quiet_hours)
        at = _queue_time(entry)
        whole = entry.get("kind") in _WHOLE_KINDS
        source_id = entry.get("source_id") if isinstance(entry.get("source_id"), str) else ""
        for identifier in identifiers:
            fact = make(
                identifier,
                state="held" if held else "pending",
                at=at,
                origin=f"pending:{index}",
                tag=_identifier_tag(entry, identifier),
                title=entry.get("title"),
                link=entry.get("link"),
                source=source_id,
                related=related,
            )
            if whole or (
                identifier in fresh_set
                if fresh_set is not None
                else legacy_owned(identifier, kind=_CLAIM_PENDING, index=index, at=at)
            ):
                own(identifier, fact)
            else:
                mentions.append((identifier, fact))

    for index, entry in enumerate(parked):
        identifiers = list(dict.fromkeys(_stored_strings(entry.get("ids"))))
        related = _related(identifiers)
        fresh = entry.get("fresh")
        fresh_set = set(_stored_strings(fresh)) if isinstance(fresh, (list, tuple)) else None
        claim_at = _queue_time(entry)
        at = _number(entry.get("parked_at"), 0) or claim_at
        whole = entry.get("kind") in _WHOLE_KINDS
        source_id = entry.get("source_id") if isinstance(entry.get("source_id"), str) else ""
        for identifier in identifiers:
            fact = make(
                identifier,
                state="parked",
                at=at,
                origin=f"parked:{index}",
                tag=_identifier_tag(entry, identifier),
                title=entry.get("title"),
                link=entry.get("link"),
                source=source_id,
                related=related,
            )
            if whole or (
                identifier in fresh_set
                if fresh_set is not None
                else legacy_owned(identifier, kind=_CLAIM_PARKED, index=index, at=claim_at)
            ):
                own(identifier, fact)
            else:
                mentions.append((identifier, fact))

    # What was kept about an advisory that sent no message, so its row has a title as a delivered one has.
    notes = state.get("unsent")
    kept = {
        identifier: note
        for note in (notes if isinstance(notes, list) else ())
        if isinstance(note, dict)
        for identifier in _stored_strings(note.get("ids"))
    }
    # The CVEs of the messages that a channel accepted: such a warning of the panel was sent after all.
    told: set[str] = set()
    waiting = [entry for key in ("pending", "parked") for entry in (state.get(key) or ()) if isinstance(entry, dict)]
    for event in (*waiting, *deliveries.values()):
        if isinstance(event, dict) and event.get("kind") in _WHOLE_KINDS and core.channel_accepted(event):
            told.update(_stored_strings(event.get("cves")))
    snapshot_related: dict[str, tuple[tuple[str, ...], int]] = {}
    for identifier, record in seen.items():
        if not isinstance(identifier, str) or not isinstance(record, dict):
            continue
        reference = record.get("delivery")
        snapshot = deliveries.get(reference) if isinstance(reference, str) else None
        # A record written before the delivery table holds the snapshot inline; the advisory page reads it the
        # same way, so the inbox must not lose a tag and title the state does hold.
        if not isinstance(snapshot, dict):
            snapshot = record
        # One projection per message: a delivery snapshot is shared by every identifier it named, so
        # rebuilding it here would be quadratic for a message naming thousands of advisories.
        snapshot_key = reference if isinstance(reference, str) else f"inline:{identifier}"
        if record.get("outcome") in UNSENT_OUTCOMES and identifier in kept:
            snapshot = kept[identifier]
            snapshot_key = f"unsent:{id(snapshot)}"
        if snapshot_key not in snapshot_related:
            snapshot_related[snapshot_key] = _related(_stored_strings(snapshot.get("ids")))
        outcome = record.get("outcome")
        at = _number(record.get("at"), 0)
        fact = make(
            identifier,
            state=outcome if isinstance(outcome, str) and outcome else "recorded",
            at=at,
            origin=f"seen:{identifier}",
            tag=_identifier_tag(snapshot, identifier),
            title=snapshot.get("title"),
            link=snapshot.get("link"),
            source=snapshot.get("source_id") if isinstance(snapshot.get("source_id"), str) else "",
            related=snapshot_related[snapshot_key],
        )
        # A suppression can record an identifier another message already owns (state written before the
        # writer stopped doing that); then it is history about that identifier, not its current state, and
        # belongs under "Also" rather than in a filtered view.
        rose = outcome == "panel" and identifier in told
        if seen_owned(identifier, record) and not rose:
            own(identifier, fact)
        else:
            mentions.append((identifier, fact))

    for event_id, event in deliveries.items():
        if not isinstance(event_id, str) or not isinstance(event, dict):
            continue
        identifiers = tuple(dict.fromkeys((*_stored_strings(event.get("ids")), *_stored_strings(event.get("cves")))))
        if not identifiers:
            continue
        related = _related(identifiers)
        pointed = {
            identifier
            for identifier in identifiers
            if isinstance(seen.get(identifier), dict) and seen[identifier].get("delivery") == event_id
        }
        kind = event.get("kind")
        # A bulletin and an escalation are about everything they name. A ``new`` event is the message, not its
        # judgement: only the seen records that point at it say which identifiers it actually delivered.
        whole = kind in _WHOLE_KINDS or not pointed
        outcome = event.get("outcome")
        state_name = outcome if isinstance(outcome, str) and outcome in _EVENT_STATES else "notified"
        source_id = event.get("source_id") if isinstance(event.get("source_id"), str) else ""
        for identifier in identifiers:
            fact = make(
                identifier,
                state=state_name,
                at=event.get("at"),
                origin=f"event:{event_id}",
                tag=_identifier_tag(event, identifier) if whole else "",
                title=event.get("title"),
                link=event.get("link"),
                source=source_id,
                related=related,
            )
            if identifier in pointed:
                continue  # its own seen record already carries this event's outcome
            if whole:
                own(identifier, fact)
            else:
                mentions.append((identifier, {**fact, "state": "notified"}))

    for source_id, items in state.get("carry").items() if isinstance(state.get("carry"), dict) else ():
        if not isinstance(items, list):
            continue
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            explicit = _stored_strings(item.get("explicit"))
            guid = item.get("guid")
            identifiers = explicit or (f"src:{guid}" if isinstance(guid, str) and guid else "",)
            related = _related(identifiers)
            for identifier in identifiers:
                carried_facts.append(
                    (
                        identifier,
                        make(
                            identifier,
                            state="carried",
                            at=item.get("published"),
                            origin=f"carry:{source_id}:{index}",
                            detail=False,
                            title=item.get("title"),
                            link=item.get("link"),
                            source=source_id if isinstance(source_id, str) else "",
                            related=related,
                        ),
                    )
                )

    # Carried work is unclassified, so an identifier it names may already be classified elsewhere. It adds
    # context there instead of promoting a delivered or parked advisory back into the queue.
    for identifier, fact in carried_facts:
        if identifier in rows:
            mention(identifier, fact)
        else:
            own(identifier, fact)

    for identifier, fact in mentions:
        mention(identifier, fact)

    for row in rows.values():
        row["sources"] = tuple(sorted(row["source_set"]))
        # The accumulators are internal; the rows are display data a caller may serialise.
        del row["source_set"], row["origins"], row["primary_rank"], row["primary_at"]
    return sorted(rows.values(), key=lambda row: (-row["at"], row["identifier"]))


def _inbox_also(row: Mapping) -> str:
    """The row's other facts, so a co-named message cannot hide its own state or an earlier delivery."""
    primary = row.get("primary_origin")
    others = [fact for fact in row.get("facts") or () if fact.get("origin") != primary]
    if not others:
        return ""
    # Only three are shown: a bounded selection keeps an identifier with a long history linear to render.
    shown = heapq.nsmallest(3, others, key=lambda item: (item["rank"], -item["at"]))
    labels = []
    for fact in shown:
        label = fact["state"] + (f" {fact['tag']}" if fact["tag"] else "")
        labels.append(f"{esc(label)} {esc(_when(fact['at']) or 'unknown')}")
    more = f" +{len(others) - len(shown)}" if len(others) > len(shown) else ""
    return f"<br><span class='muted small'>Also: {', '.join(labels)}{more}</span>"


def _matches_inbox(row: Mapping, filters: Mapping[str, str], since: int | None, until: int | None) -> bool:
    """Whether one inbox row matches every filter.

    The state and tag filters select one fact, and they must select the same one: a row is a match when some
    recorded fact is, so a parked critical stays findable even when a later message co-names the identifier.
    A mention never satisfies a filter (it is context, not transport). ``pending`` matches every unsent fact,
    including the ones the quiet window holds; ``held`` narrows to those. The source filter matches a
    configured source id the row's messages named, never the advisory heading. A date range selects facts a
    process can render: an unrepresentable stored time is not recent and never raises.
    """
    wanted = filters.get("state")
    allowed = {"open": INBOX_OPEN_STATES, "pending": ("pending", "held")}.get(wanted, (wanted,))
    tag = filters.get("tag")
    fact_filter = bool(wanted or tag or since is not None or until is not None)
    if fact_filter:
        matched = False
        for fact in row.get("facts") or ():
            if fact.get("mention"):
                continue
            if wanted and fact.get("state") not in allowed:
                continue
            if tag and fact.get("tag") != tag:
                continue
            at = _epoch(fact.get("at")) if isinstance(fact.get("at"), int) else None
            if since is not None and (at is None or at < since):
                continue
            if until is not None and (at is None or at >= until):
                continue
            matched = True
            break
        if not matched:
            return False
    if filters.get("source") and filters["source"] not in (row.get("sources") or ()):
        return False
    text = filters.get("q")
    if text:
        needle = text.casefold()
        if (
            needle not in str(row.get("identifier") or "").casefold()
            and needle not in str(row.get("title") or "").casefold()
        ):
            return False
    return True


def _transport_text(row: Mapping) -> str:
    """One row's transport state as a phrase, kept apart from remediation on purpose."""
    phrases = {
        "pending": "queued, not yet sent",
        "held": "held by the quiet window",
        "carried": "awaiting classification",
        "parked": "awaiting a decision",
        "delivered": "accepted by a channel",
        "dropped": "dropped before delivery",
        "filtered": "out of scope",
        "panel": "a warning in the panel, not sent",
        "suppressed": "recorded, not sent",
        "backlog": "older than the backlog window",
        "alias": "an alias already recorded",
        "not-security": "not a security advisory",
        "notified": "notified from an event",
        "recorded": "recorded without a state",
    }
    state = row.get("state")
    return phrases.get(state, "unknown") if isinstance(state, str) else "unknown"


def _inbox_tone(state: str) -> str:
    """The badge tone a transport state earns: only an accepted delivery is good, and only a drop is bad."""
    return {
        "delivered": "ok",
        "dropped": "critical",
        "pending": "warning",
        "held": "warning",
        "parked": "warning",
    }.get(state, "neutral")


def _short(value: object, limit: int = 70) -> str:
    """A stored string cut to ``limit`` characters for a table cell, and escaped after the cut.

    Cutting the escaped text would split an entity such as ``&amp;`` and render the fragment literally.
    """
    text = "" if value is None else str(value)
    return esc(text if len(text) <= limit else f"{text[:limit]}…")


def _external_link(url: object, text: object = None) -> str:
    """A stored URL as an anchor when it is a public https URL, and as escaped text otherwise.

    The link comes from state, which is a file a person can edit: rendering it as an ``href`` without a
    check would make every page offer whatever scheme it named.
    """
    label = esc(_field(text) or _field(url))
    if not isinstance(url, str) or not url.startswith("https://"):
        return label
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        # A stored link can be malformed (``https://[broken``); it renders as text, never raises.
        return label
    if not parts.hostname or "@" in parts.netloc:
        return label
    return f"<a href='{esc(url)}' rel='noreferrer'>{label}</a>"


def _levels_table(levels: object, scores: object) -> str:
    """One row per recorded CVE, with the level and CVSS the message was classified with."""
    if not isinstance(levels, Mapping) or not levels:
        return "<p class='muted'>No per-CVE level was recorded for this message.</p>"
    recorded = scores if isinstance(scores, Mapping) else {}
    rows = []
    for cve in sorted(levels, key=str):
        score = recorded.get(cve)
        if cve not in recorded:
            shown = "<span class='muted'>not recorded</span>"
        elif isinstance(score, (int, float)) and not isinstance(score, bool):
            shown = esc(f"{score:g}")
        elif score is None:
            shown = "<span class='muted'>unscored</span>"
        elif isinstance(score, str):
            shown = esc(score)
        else:
            shown = "<span class='muted'>not recorded</span>"
        level = _field(levels[cve])
        rows.append(
            f"<tr><td class='mono'>{esc(cve)}</td>"
            f"<td>{_badge(level, level) if level else "<span class='muted'>not recorded</span>"}</td>"
            f"<td>{shown}</td></tr>"
        )
    return (
        "<div class='scroll'><table class='levels'><tr><th scope='col'>CVE</th><th scope='col'>Level</th>"
        "<th scope='col'>CVSS</th></tr>" + "".join(rows) + "</table></div>"
    )


def _linked_ids(values: object) -> str:
    """A stored identifier list as links to the advisory pages; a non-string is skipped, never displayed."""
    if not isinstance(values, (list, tuple)) or not values:
        return "<span class='muted'>(none recorded)</span>"
    links = [
        f"<a href='/advisories/{esc(_advisory_token(value))}'>{esc(value)}</a>"
        for value in values
        if isinstance(value, str)
    ]
    return ", ".join(links) or "<span class='muted'>(none recorded)</span>"


def _events_table(events: Sequence[tuple[str, Mapping]]) -> str:
    """One row per delivery event, in the order given: when, kind, outcome, tag, identifiers and destinations.

    The outcome is rendered per event rather than inferred from the destinations: a dropped message can carry
    an earlier partial acknowledgement, and a record written before outcomes were stored must say so rather
    than look delivered.
    """
    rows = []
    for _, event in events:
        kind = _field(event.get("kind"))
        tag = _field(event.get("tag"))
        outcome = _field(event.get("outcome"))
        accepted = event.get("delivered_to")
        delivered = (
            ", ".join(esc(value) for value in accepted if isinstance(value, str)) if isinstance(accepted, list) else ""
        )
        source_id = _field(event.get("source_id"))
        shown_outcome = (
            _badge(outcome, _outcome_tone(outcome)) if outcome else ("<span class='muted'>not recorded</span>")
        )
        rows.append(
            f"<tr><td class='muted nowrap'>{esc(_when(event.get('at')))}</td>"
            f"<td>{esc(kind) or '—'}</td>"
            f"<td>{shown_outcome}</td>"
            f"<td>{_badge(tag, tag) if tag else '—'}</td>"
            f"<td>{_linked_ids(event.get('ids'))}</td>"
            f"<td>{delivered or '—'}</td>"
            f"<td class='mono'>{esc(source_id) if source_id else '—'}</td></tr>"
        )
    return (
        "<div class='scroll'><table class='levels'><tr><th scope='col'>When (UTC)</th>"
        "<th scope='col'>Kind</th><th scope='col'>Outcome</th><th scope='col'>Tag</th>"
        "<th scope='col'>Identifiers</th><th scope='col'>Accepted by</th>"
        "<th scope='col'>Source id</th></tr>" + "".join(rows) + "</table></div>"
    )


def _notification_history(events: Sequence[tuple[str, Mapping]], *, exclude: str | None = None) -> str:
    """The later delivery events for one advisory, newest first; empty when there is nothing new to show.

    The event the seen record already points at is excluded: it is the page's first block, not a later
    notification. A record written before events were timestamped may not name one, and then nothing is hidden.
    """
    shown = [(event_id, event) for event_id, event in events if event_id != exclude]
    if not shown:
        return ""
    return (
        "<h2>Notifications</h2>"
        "<p class='muted small'>Every recorded delivery for this advisory, newest first: the first message keeps "
        "its record and later escalations or bulletins are added beside it.</p>" + _events_table(shown)
    )


def _event_advisory(identifier: str, events: Sequence[tuple[str, Mapping]]) -> str:
    """The detail page for an identifier known only from delivery events (an Adobe bulletin has no seen record)."""
    newest = events[0][1]
    tag = _field(newest.get("tag"))
    title = _field(newest.get("title"))
    accepted = newest.get("delivered_to")
    delivered = (
        ", ".join(esc(value) for value in accepted if isinstance(value, str))
        if isinstance(accepted, list) and accepted
        else "<span class='muted'>not recorded</span>"
    )
    outcome = _field(newest.get("outcome"))
    facts = [
        ("Identifier", esc(identifier)),
        ("Tag", _badge(tag, tag) if tag else "<span class='muted'>—</span>"),
        ("Outcome", _badge(outcome, _outcome_tone(outcome)) if outcome else "<span class='muted'>not recorded</span>"),
        ("Message kind", esc(_field(newest.get("kind"))) or "<span class='muted'>not recorded</span>"),
        ("Recorded (UTC)", esc(_when(newest.get("at"))) or "<span class='muted'>not recorded</span>"),
        ("Source id", esc(_field(newest.get("source_id"))) or "<span class='muted'>not a feed source</span>"),
        ("Identifiers", _linked_ids(newest.get("ids"))),
        ("Accepted by", delivered),
        ("Advisory", _external_link(newest.get("link")) or "<span class='muted'>not recorded</span>"),
    ]
    return (
        (f"<p class='lead'><b>{esc(title)}</b></p>" if title else "")
        + _facts(facts)
        + _notification_history(events)
        + "<p class='back'><a href='/alerts'>← Back to alerts</a></p>"
    )


def _facts(facts: Sequence[tuple[str, str]]) -> str:
    """A two-column definition list of already-escaped/rendered values."""
    rows = "".join(f"<div><dt>{esc(name)}</dt><dd>{value}</dd></div>" for name, value in facts)
    return f"<dl class='facts'>{rows}</dl>"


def _identifier_list(values: object) -> str:
    """A stored list of identifiers; a nested container is skipped, never rendered as a Python repr."""
    if not isinstance(values, (list, tuple)) or not values:
        return "<span class='muted'>(none recorded)</span>"
    shown = [value for value in values if not isinstance(value, (dict, list, tuple, set))]
    if not shown:
        return "<span class='muted'>(none recorded)</span>"
    return ", ".join(esc(value) for value in shown)


def _field(value: object) -> str:
    """A stored scalar as text; a malformed value is shown as the absence it is, never as a Python repr."""
    return value if isinstance(value, str) else ""


def _section(path: str) -> str:
    """The navigation section a path belongs to, so an error page keeps the reader's place.

    Action routes belong to the page that issued them: ``/run`` and ``/reload`` are reached from the
    dashboard and the configuration page. A global action such as ``/logout`` belongs to no section, which
    is the empty answer.
    """
    if path == "/":
        return "/"
    if path.startswith("/advisories/"):
        return "/alerts"
    if path == "/run":
        return "/"
    if path == "/reload":
        return "/config"
    if path.startswith("/thresholds"):
        # The preview is reached from the configuration page and changes nothing, so it belongs to that section.
        return "/config"
    for known, _ in _NAV:
        if known != "/" and (path == known or path.startswith(f"{known}/")):
            return known
    return ""


def _badge(text: object, kind: str = "neutral") -> str:
    """A small uppercase chip; ``kind`` is one of neutral, ok, warning or critical."""
    return f"<span class='badge badge-{esc(kind)}'>{esc(text)}</span>"


def _notice(rendered: str, kind: str = "neutral") -> str:
    """A tone-marked block around already-rendered HTML (never an unescaped value from the caller)."""
    return f"<p class='notice notice-{esc(kind)}'>{rendered}</p>"


def _empty(message: str, hint: str = "") -> str:
    """The answer when a list has no rows: one sentence instead of an empty table."""
    tail = f"<p>{hint}</p>" if hint else ""
    return f"<div class='empty'><p>{message}</p>{tail}</div>"


def _stats(pairs: Sequence[tuple[object, ...]]) -> str:
    """The dashboard's headline numbers: one label above one value per tile.

    A third item, when present, is the view the count describes; the whole tile becomes the link, so every
    number on the dashboard leads to exactly the filtered rows it counted.
    """
    tiles = []
    for label, value, *rest in pairs:
        content = f"<span class='stat-label'>{esc(label)}</span><span class='stat-value'>{esc(value)}</span>"
        href = rest[0] if rest else ""
        tiles.append(
            f"<div class='stat'><a href='{esc(href)}'>{content}</a></div>"
            if href
            else f"<div class='stat'>{content}</div>"
        )
    return f"<section class='stats'>{''.join(tiles)}</section>"


def _exit_code(value: object) -> tuple[str, str]:
    """A stored exit code as text and the tone it earns.

    Only an integer is a recorded result: 0 is good, anything else is a failure. A hand-edited or older
    value is shown as unknown with a neutral tone rather than as a Python repr or a false failure.
    """
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value), ("ok" if value == 0 else "critical")
    return "?", "neutral"


def _outcome_tone(outcome: str) -> str:
    """The tone a recorded outcome carries: an accepted delivery is good, a drop is the loss it is."""
    if not isinstance(outcome, str):
        return "neutral"
    return {"delivered": "ok", "dropped": "critical"}.get(outcome, "neutral")


def _statement_facts(record: Mapping, events: Sequence[tuple[str, Mapping]] = ()) -> list[tuple[str, str]]:
    """What a text states, one fact per distinct row of the messages: the words, whose text it is and of which CVE."""
    facts: dict[tuple[str, str], None] = {}
    for rows in (record.get("stated"), *(event.get("stated") for _, event in events)):
        for row in rows if isinstance(rows, list) else ():
            if found := core._statement(row):
                source = "CVE record" if found["source"] == "record" else "vendor's item"
                facts[f"Exploitation stated in the {source}", esc(f"{_field(row.get('cve'))}: {found['text']}")] = None
    return list(facts)


#: Measured values are shown for this many CVEs of an advisory that is not itself a CVE; each CVE has its own page.
_MEASURED_CVES = 5
_ESTIMATE = "Model estimate, not a measured score"


def _estimate(state: Mapping, cve: str) -> str:
    """What a decision model made of the description of a watched CVE, escaped; empty once the CVE has any score."""
    watch, cache = (value if isinstance(value, dict) else {} for value in (state.get("watch"), state.get("cache")))
    entry = watch.get(cve)
    held = entry.get("estimate") if isinstance(entry, dict) else None
    if not isinstance(held, dict) or not isinstance(held.get("answers"), dict):
        return ""
    # A lookup that failed in part updates neither, so either one can be the first to know a score. The severity of a
    # GHSA counts for every CVE that it aliases.
    advisories = [row for row in cache.values() if isinstance(row, dict) and cve in _stored_strings(row.get("cves"))]
    for row in (entry, cache.get(cve), *advisories):
        if isinstance(row, dict) and core._number(row.get("cvss")) is not None:
            return ""
    facts = decide.words(held["answers"])
    source = f"(model {esc(_field(held.get('model')))}, {esc(_day_text(held.get('at')))})"
    return f"{esc(facts)} <span class='muted small'>{source}</span>" if facts else ""


def _measured_values(state: Mapping, cves: Sequence[str]) -> str:
    """What the providers said about each CVE at the last complete lookup, and when; empty for no CVE.

    A value nobody gave, or that was not looked up, reads "not measured": it must not look like a low one.
    """
    unknown = "<span class='muted'>not measured</span>"
    cache = state.get("cache")
    cache = cache if isinstance(cache, dict) else {}

    def score(value: object) -> str:
        number = None if isinstance(value, str) else core._number(value)
        return unknown if number is None else esc(f"{number:g}")

    def held(entry: object) -> dict:
        found = entry.get("evidence") if isinstance(entry, dict) else None
        return found if isinstance(found, dict) else {}

    def vectors(entry: object) -> list:
        found = held(entry).get("cvss")
        return found if isinstance(found, list) else []

    blocks = []
    for cve in cves[:_MEASURED_CVES]:
        entry = cache.get(cve)
        entry = entry if isinstance(entry, dict) else {}
        found = held(entry)
        ssvc = found.get("ssvc")
        ssvc = ssvc if isinstance(ssvc, dict) else {}
        epss = score(entry.get("epss"))
        if epss != unknown:
            epss += f", percentile {score(entry.get('percentile'))}, dated {esc(found.get('epss_date') or 'unknown')}"
        listed, day, read = core.kev_listing(state, cve)
        if listed:
            kev_text = f"listed, added {esc(day or 'on an unknown day')}"
        else:
            kev_text = unknown if listed is None else f"not listed (catalogue read {esc(_when(read))})"
        # An OSV advisory that aliases the CVE is one more provider, with a time of its own.
        advisories = [
            other for other in cache.values() if isinstance(other, dict) and cve in _stored_strings(other.get("cves"))
        ]
        # A CVE without a score of its own is judged on the label of such an advisory (``core.level_of``).
        used = score(entry.get("cvss"))
        labels = [value for other in advisories if score(value := other.get("cvss")) != unknown]
        if used == unknown and labels:
            used = f"{score(max(labels))} (OSV label, approximate)"
        cwes = [cwe for source in (entry, *advisories) for cwe in _stored_strings(held(source).get("cwe"))]
        rows = "".join(
            f"<tr><td>{esc(row[0])}</td><td>{esc(row[1]) or unknown}</td><td>{score(row[2])}</td>"
            f"<td class='mono small'>{esc(row[3]) or unknown}</td>"
            f"<td class='muted nowrap'>{esc(_when(source.get('at')))}</td></tr>"
            for source in (entry, *advisories)
            for row in vectors(source)
            if isinstance(row, list) and len(row) == 4
        )
        blocks.append(
            f"<h3>{esc(cve)}</h3>"
            + _facts(
                [
                    ("Measured (UTC)", esc(_when(entry.get("at"))) or unknown),
                    ("CVSS score used", used),
                    *([(_ESTIMATE, estimate)] if (estimate := _estimate(state, cve)) else []),
                    ("Exploitation (SSVC)", esc(ssvc.get("Exploitation") or entry.get("ssvc") or "") or unknown),
                    ("Automatable (SSVC)", esc(ssvc.get("Automatable") or "") or unknown),
                    ("Technical impact (SSVC)", esc(ssvc.get("Technical Impact") or "") or unknown),
                    ("EPSS probability", epss),
                    ("CISA KEV", kev_text),
                    ("Weakness (CWE)", esc(", ".join(dict.fromkeys(cwes))) or unknown),
                    ("Affected versions", esc(found.get("affected") or "") or unknown),
                ]
            )
            + (
                "<div class='scroll'><table class='levels'><tr><th scope='col'>Provider</th><th scope='col'>CVSS</th>"
                "<th scope='col'>Base score</th><th scope='col'>Vector</th><th scope='col'>Read (UTC)</th></tr>"
                f"{rows}</table></div>"
                if rows
                else "<p class='muted'>No CVSS vector is on record for this CVE.</p>"
            )
        )
    if not blocks:
        return ""
    more = f" The first {_MEASURED_CVES} CVEs are shown; each has its own page." if len(cves) > _MEASURED_CVES else ""
    return (
        "<h2>Measured values</h2><p class='muted small'>What each provider said at the last complete lookup, kept "
        "while the CVE is watched. Not measured means that no value is known, never that it is low. Providers can "
        f"disagree, and every statement is listed.{more}</p>" + "".join(blocks)
    )


def _seen_advisory(
    record: Mapping,
    delivery: Mapping | None = None,
    events: Sequence[tuple[str, Mapping]] = (),
    evidence: tuple[str, str] | None = None,
    measured: str = "",
    unsent: Mapping | None = None,
    identifier: str = "",
) -> str:
    """The detail page for an identifier the state has seen: the snapshot, or only what the seen record holds.

    That is all an older record ever held, and all that is left of one whose snapshot moved to an archive file.
    ``unsent`` is what was kept about an advisory that was judged and not sent (``core.unsent_note``).
    """
    outcome = _field(record.get("outcome"))
    facts: list[tuple[str, str]] = [
        ("Outcome", _badge(outcome, _outcome_tone(outcome)) if outcome else "<span class='muted'>—</span>"),
        ("Recorded (UTC)", esc(_when(record.get("at"))) or "<span class='muted'>not recorded</span>"),
    ]
    # The seen record's pointer to the event it already shows; the snapshot itself does not carry it.
    reference = record.get("delivery")
    # A pointer whose snapshot is gone: a pass moved it to an archive file (see ``retention``).
    archived = isinstance(reference, str) and not isinstance(delivery, Mapping)
    record = delivery if isinstance(delivery, Mapping) else record
    back = "<p class='back'><a href='/alerts'>← Back to alerts</a></p>"
    history = _notification_history(events, exclude=reference if isinstance(reference, str) else None)
    if unsent is not None and outcome in UNSENT_OUTCOMES:
        vectors = " · ".join(f"<code>{esc(vector)}</code>" for vector in _stored_strings(unsent.get("vectors")))
        facts += [
            (
                "Why it was not sent then",
                esc(_field(unsent.get("reason"))) or "<span class='muted'>not recorded</span>",
            ),
            *([("CVSS vector", vectors)] if vectors else []),
            ("Identifiers", _identifier_list(unsent.get("ids"))),
            *_statement_facts(record, events),
            *([evidence] if evidence else []),
            ("Advisory", _external_link(unsent.get("link")) or "<span class='muted'>not recorded</span>"),
        ]
        # Only a message that names this CVE told about it: ``events`` also has those about another CVE of the advisory.
        told = any(
            core.channel_accepted(event) and identifier in _stored_strings(event.get("cves")) for _, event in events
        )
        return (
            f"<p class='lead'><b>{esc(_field(unsent.get('title')))}</b></p>"
            "<p>When this advisory was first seen, it was judged and no message was delivered for it, so a tag and a "
            f"message text were not recorded.{' What happened later is listed below.' if events else ''}</p>"
            + (
                "<p>It was recorded as a warning, and the <code>warnings</code> setting keeps warnings here. If it "
                "becomes critical while it is watched, or is added to CISA KEV later, one message is sent.</p>"
                if outcome == "panel" and identifier.startswith("CVE-") and not told  # Only a CVE is watched.
                else ""
            )
            + _facts(facts)
            + measured
            + history
            + back
        )
    if not any(key in record for key in ("tag", "source", "title", "levels", "scores", "delivered_to")):
        explanation = (
            "<p class='muted'>The delivered message's details are no longer in the state: a pass moves the details "
            "of a delivery older than two years into a state-archive file beside the state file, and nothing reads "
            "that file back into the state. The identifier, its outcome and when it was recorded stay here, so this "
            "advisory is still known and is not reported again.</p>"
            if archived
            else "<p class='muted'>The delivered message's details were not recorded: this record was written by an "
            "older version of advisory-radar, or no message was delivered for this identifier. Nothing is "
            "reconstructed here, and the message body is not retained.</p>"
        )
        return (
            "<p>The state holds this identifier, but only its outcome and when it was recorded.</p>"
            + explanation
            + _facts([*facts, *([evidence] if evidence else [])])
            + measured
            # A suppressed CVE gets no snapshot, so its original record is minimal -- but a later escalation
            # still added an event, and the page must show it rather than hide the only explanation.
            + history
            + back
        )
    accepted = record.get("delivered_to")
    if isinstance(accepted, list) and accepted:
        delivered = ", ".join(esc(value) for value in accepted)
    elif outcome == "dropped":
        delivered = "<span class='muted'>none: dropped before any channel accepted it</span>"
    else:
        delivered = "<span class='muted'>not recorded</span>"
    title = _field(record.get("title"))
    facts += [
        ("Tag", esc(_field(record.get("tag"))) or "<span class='muted'>not recorded</span>"),
        # The configured source is provenance; the heading is display text. They are different facts and the
        # source filter matches only the id.
        ("Source id", esc(_field(record.get("source_id"))) or "<span class='muted'>not recorded</span>"),
        ("Heading", esc(_field(record.get("source"))) or "<span class='muted'>not recorded</span>"),
        ("Message kind", esc(_field(record.get("kind"))) or "<span class='muted'>not recorded</span>"),
        ("Identifiers", _identifier_list(record.get("ids"))),
        ("CVEs in this message", _identifier_list(record.get("cves"))),
        ("KEV-only (not scored here)", _identifier_list(record.get("kev_only"))),
        ("Matched products", _identifier_list(record.get("products"))),
        *_statement_facts(record, events),
        # Confirmed applicability sits under the text relevance it is kept apart from.
        *([evidence] if evidence else []),
        ("Accepted by", delivered),
        # A CVE that the message named as suppressed and that rose to a warning later, without a message.
        *(
            [("Recorded later, not sent", f"{esc(_field(unsent.get('reason')))} ({esc(_when(unsent.get('at')))})")]
            if unsent is not None
            else []
        ),
        ("Advisory", _external_link(record.get("link")) or "<span class='muted'>not recorded</span>"),
    ]
    return (
        (f"<p class='lead'><b>{esc(title)}</b></p>" if title else "")
        + _facts(facts)
        + "<h2>CVEs and levels</h2>"
        + _levels_table(record.get("levels"), record.get("scores"))
        + measured
        + history
        + back
    )


def _queued_advisory(
    state_label: str,
    entry: Mapping,
    events: Sequence[tuple[str, Mapping]] = (),
    evidence: tuple[str, str] | None = None,
    measured: str = "",
) -> str:
    """The detail page for a pending or parked message: everything the queued entry itself holds.

    ``events`` is the identifier's delivery history, if it has one: an escalation about an already-delivered
    CVE shows the actionable message first and the delivery that preceded it below.
    """
    attempts = _number(entry.get("attempts"), 0)
    first = _when(entry.get("first_attempt_at"))
    parked_at = _when(entry.get("parked_at"))
    status = entry.get("last_status")
    attempts_text = f"{attempts}" + (f" (last HTTP {esc(status)})" if status is not None else "")
    if not attempts:
        attempts_text = "0 (never attempted)"
    accepted = entry.get("sent_to")
    title = _field(entry.get("title"))
    facts = [
        ("State", _badge(state_label, "warning" if state_label == "parked" else "neutral")),
        ("Tag", esc(_field(entry.get("tag"))) or "<span class='muted'>not recorded</span>"),
        ("Source id", esc(_field(entry.get("source_id"))) or "<span class='muted'>not recorded</span>"),
        ("Heading", esc(_field(entry.get("source"))) or "<span class='muted'>not recorded</span>"),
        ("Message kind", esc(_field(entry.get("kind"))) or "<span class='muted'>not recorded</span>"),
        ("Identifiers", _identifier_list(entry.get("ids"))),
        ("CVEs in this message", _identifier_list(entry.get("cves"))),
        ("KEV-only (not scored here)", _identifier_list(entry.get("kev_only"))),
        ("Matched products", _identifier_list(entry.get("products"))),
        *_statement_facts(entry),
        *([evidence] if evidence else []),
        ("Accepted by", _identifier_list(accepted)),
        ("Delivery attempts", attempts_text),
        ("First attempt (UTC)", esc(first) or "<span class='muted'>not attempted yet</span>"),
        ("Advisory", _external_link(entry.get("link")) or "<span class='muted'>not recorded</span>"),
    ]
    if parked_at:
        facts.append(("Parked (UTC)", esc(parked_at)))
    return (
        (f"<p class='lead'><b>{esc(title)}</b></p>" if title else "")
        + _facts(facts)
        + "<h2>CVEs and levels</h2>"
        + _levels_table(entry.get("levels"), entry.get("scores"))
        + measured
        + _notification_history(events)
        + "<p class='back'><a href='/parked'>← Back to the parked queue</a></p>"
    )


def last_pass_code(state: dict) -> int:
    """The last pass's exit code, or -1. Normalises ``runs`` the same way ``readiness`` does: a malformed
    document must not raise from a probe or a scrape."""
    runs = state.get("runs")
    if not isinstance(runs, list) or not runs or not isinstance(runs[-1], dict):
        return -1
    return _number(runs[-1].get("code"), -1)


def _budget_deferred(run: object) -> int | None:
    """The units of work a pass's time budget left for the next pass, or ``None`` when the pass was not incomplete.

    Only a record that says ``incomplete`` counts, so an older record, or a hand-edited one, is never read as a pass
    that ran out of budget. The outcome is a second fact beside the exit code: an incomplete pass still exits 0.
    """
    if not isinstance(run, dict) or run.get("outcome") != "incomplete":
        return None
    return _number(run.get("deferred"))


#: A pass may be this many poll intervals late before the instance is not ready. Two skipped runs of slack keeps a
#: slow source from flapping the probe, and a stopped scheduler still surfaces within a few intervals.
READY_AGE_FACTOR = 3
#: Floor for the staleness limit: a 30 s poll interval must not declare itself unready between two passes.
READY_MIN_AGE_SECONDS = 300
#: A run timestamp further ahead than this is a copied state file or a clock that moved, not a fresh pass.
READY_CLOCK_SKEW_SECONDS = 60


def readiness(cfg: Config, state: dict, now: int) -> tuple[bool, str]:
    """Whether a pass finished recently enough to trust, and the sentence a caller shows."""
    runs = state.get("runs") or []
    if not isinstance(runs, list) or not runs:
        return False, "not ready: no pass has completed yet"
    last = runs[-1]
    at = 0
    if isinstance(last, dict):
        # ``at`` is when the pass started; a record written before completion times existed falls back to it.
        at = _number(last.get("finished_at")) or _number(last.get("at"))
    if not at:
        return False, "not ready: the last run record has no timestamp"
    limit = max(READY_AGE_FACTOR * cfg.poll_interval_seconds, READY_MIN_AGE_SECONDS)
    age = now - at
    if age < -READY_CLOCK_SKEW_SECONDS:
        # A future timestamp is not freshness: it would hide a stopped scheduler until that moment, so it is
        # reported rather than trusted.
        return False, f"not ready: the last run is recorded {-age // 60} min in the future (state replaced?)"
    if age > limit:
        return False, f"not ready: the last pass finished {age // 60} min ago (limit {limit // 60} min)"
    return True, "ready"


def _parked_digest(entries: Iterable[object]) -> str:
    """A digest of the parked messages a page lists, in queue order: what its "release all" and "drop all" submit.

    ``core.manage_parked`` computes the same value from the queue it loads under the state lock, and refuses when
    the two differ, so a bulk action acts on the messages the operator saw and not on whatever was parked by the
    time the form arrived. It is built from the per-row :func:`core.parked_token` values the page already carries,
    so it moves with a message's time, identifiers, title and link, with an added or removed message, and with
    the order.
    """
    tokens = ",".join(core.parked_token(entry) for entry in entries if isinstance(entry, dict))
    return hashlib.sha256(tokens.encode("utf-8")).hexdigest()[:16]


#: What ``core.manage_parked`` returns when the digest a bulk form submitted names a different queue than the one
#: it loaded; ``0`` is done and ``1`` is a store that could not be read.
PARKED_QUEUE_CHANGED = 2
#: How many distinct identifiers of one parked message are tried when looking for the one whose advisory page
#: shows it; a message that owns none of the first few is listed without a link.
PARKED_LINK_IDS = 4


def _parked_queue(state: Mapping) -> list:
    """The parked list as stored; a missing or malformed one is an empty queue."""
    parked = state.get("parked")
    return parked if isinstance(parked, list) else []


def _parked_count(count: int) -> str:
    """How many parked messages, in the words the parked pages use: ``1 parked message``, ``3 parked messages``."""
    return f"{count} parked message{'' if count == 1 else 's'}"


def _parked_page_id(state: dict, entry: dict) -> str:
    """The identifier whose advisory page a parked row links to, or empty when none of its identifiers has one.

    ``/advisories/<id>`` shows the message that owns ``<id>`` (``core.owner_of``), and another message that names
    the same identifier can own it instead: an older one, or a newer escalation about the same CVE. A row
    therefore prefers an identifier whose page shows this very message. Failing that it takes the first
    identifier that has a page at all, which is still the evidence about that identifier. The identifiers it
    introduced (``fresh``) are tried first, then the ones it names (``ids``, which is all a message written
    before ownership was recorded has).
    """
    tried: set[str] = set()
    elsewhere = ""
    for key in ("fresh", "ids"):
        values = entry.get(key)
        for identifier in values if isinstance(values, list) else ():
            if not isinstance(identifier, str) or identifier in tried:
                continue
            if len(tried) == PARKED_LINK_IDS:
                return elsewhere
            tried.add(identifier)
            owner = core.owner_of(state, identifier)
            if owner is None:
                continue
            if owner[1] is entry:
                return identifier
            elsewhere = elsewhere or identifier
    return elsewhere


def _parked_table(state: dict, csrf: str | None = None) -> str:
    """The parked queue as a table with one row per message, in queue order.

    A row says what the message is (tag, title, identifiers) and what delivery has done with it so far: how many
    attempts it took and which channels had already accepted it, as the state recorded them. A value the state
    does not hold, or holds as something that is not a count or a list, is shown as missing and never invented.
    The title links to the advisory page of the message's identifier (see :func:`_parked_page_id`). With ``csrf``
    (the form-token input) each row also offers its own Release and Drop; without it the table only lists, as on
    the drop confirmation.
    """
    rows = []
    for index, entry in enumerate(_parked_queue(state)):
        if not isinstance(entry, dict):
            continue
        identities = entry.get("ids")
        shown = ""
        if isinstance(identities, list):
            shown = ", ".join(value for value in identities if isinstance(value, str))
        tag = _field(entry.get("tag"))
        linked = _parked_page_id(state, entry)
        title = esc(_field(entry.get("title")) or linked)
        if linked:
            title = f"<a href='/advisories/{esc(_advisory_token(linked))}'>{title}</a>"
        attempts = _number(entry.get("attempts"), -1)
        row = (
            f"<tr><td>{_badge(tag, tag) if tag else '—'}</td><td>{title}</td>"
            f"<td class='muted'>{esc(shown[:80])}</td>"
            f"<td>{attempts if attempts >= 0 else "<span class='muted'>not recorded</span>"}</td>"
            f"<td>{_identifier_list(entry.get('sent_to'))}</td>"
        )
        if csrf is not None:
            token = esc(core.parked_token(entry))
            row += (
                "<td><div class='row-actions'>"
                f"<form method='post' action='/parked/{index}/release'>{csrf}"
                f"<input type='hidden' name='token' value='{token}'>"
                "<button class='btn btn-primary'>Release</button></form>"
                f"<form method='post' action='/parked/{index}/drop'>{csrf}"
                f"<input type='hidden' name='token' value='{token}'>"
                "<button class='btn btn-danger'>Drop</button></form></div></td>"
            )
        rows.append(row + "</tr>")
    headings = ["Tag", "Title", "IDs", "Attempts", "Accepted by", *(["Actions"] if csrf is not None else [])]
    return (
        "<div class='scroll'><table class='compact'><tr>"
        + "".join(f"<th scope='col'>{name}</th>" for name in headings)
        + "</tr>"
        + "".join(rows)
        + "</table></div>"
    )


def _parked_bulk_form(action: str, csrf: str, digest: str, label: str, css: str = "btn") -> str:
    """One bulk form. It names the queue the page listed (``digest``), which its action refuses to differ from."""
    return (
        f'<form method="post" action="{action}">{csrf}'
        f"<input type='hidden' name='digest' value='{digest}'>"
        f'<button class="{css}">{esc(label)}</button></form>'
    )


#: A login form is a handful of bytes; an unauthenticated request must not be able to make us buffer more.
LOGIN_BODY_LIMIT = 8 * 1024
#: The form field and the header that carry the per-session token; a state-changing POST needs one of them.
CSRF_FIELD = "csrf"
#: What a /config form submits besides its input: the token and the state it was rendered from. A page drawn again
#: after a refusal carries fresh ones, so these are never part of what is given back.
FORM_STATE_FIELDS = (CSRF_FIELD, "fingerprint", "revision")
CSRF_HEADER = "x-csrf-token"
#: A settings form carries one row per configured plugin; still a bounded read, and the CSRF dependency
#: hands the body to the handler that edits it.
FORM_BODY_LIMIT = 64 * 1024
#: Feeds one OPML import may add. Every feed's host is resolved to judge its destination before anything is
#: written, and the document is pasted by a browser session: a bound keeps one request from becoming thousands of
#: lookups, and a larger list is imported in parts.
OPML_FEED_LIMIT = 100


def _notifier_field_text(value: object) -> str:
    """Render a plain notifier field for an HTML text input, joining list values with commas."""
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)
    if value is None:
        return ""
    return str(value)


def notifier_form_keys(spec: NotifierSpec) -> tuple[str, ...]:
    """The keys the /config form edits as plain text for one notifier type, in the catalogue's order.

    Not a credential (those are references, ``secret_keys``), not a key only the YAML writes (``yaml_only``) and
    not structure (``enabled`` has its own checkbox): a catalogue key left over is a value with no secrecy in it.
    """
    skipped = {"id", "type", "enabled", *spec.secret_keys, *spec.yaml_only}
    return tuple(key for key in (*spec.required, *spec.optional) if key not in skipped)


#: The one credential-bearing key the row of a YAML-defined notifier edits, as an environment reference: ``secret``
#: signs a generic webhook's requests, and a value that is not a whole ``${NAME}``/``${NAME_FILE}`` reference is
#: refused when the overlay is saved. The merge carries ``headers`` and YAML-owned credential keys (``url``,
#: ``secret``, ``password``, ``token``, ``key``) over by ``(id, type)``; the others remain add-only. The row of a
#: notifier that only the overlay defines offers every credential key while a value may be typed
#: (``typed_secret_refusal``).
NOTIFIER_REFERENCE_KEYS = ("secret",)


def notifier_row_references(spec: NotifierSpec) -> tuple[str, ...]:
    """The reference keys the row of a configured notifier of this type edits: ``secret``, on the one type with it."""
    return tuple(key for key in NOTIFIER_REFERENCE_KEYS if key in spec.secret_keys)


def notifier_reference_field(spec: NotifierSpec, key: str) -> str:
    """The form field one reference key of a *new* notifier is posted under.

    The first reference key keeps the name ``new:reference`` the form has always used for the credential a type
    needs first, so a page rendered before this one still posts what the handler reads; every other reference key
    is named for the key it fills.
    """
    return "new:reference" if key == spec.secret_keys[0] else f"new:{key}"


#: The stored value is bound to the id as written, and a reference in it could change which channel that is.
COMPOSED_ID_REFUSAL = "an id that contains ${NAME} works with references only; use a plain id to type a credential."


def _credential_field(name: str) -> bool:
    """Whether a field of the notifier form is a credential position, in the "new" block or in a row."""
    block, _, rest = name.partition(":")
    if name == "new:reference":
        return True
    return block in ("new", "field") and rest.rsplit(":", 1)[-1] in NOTIFIER_SECRET_KEYS


def _typed_credentials(form: Mapping[str, list[str]]) -> list[str]:
    """Every credential value a notifier form carries that is not a whole reference, wherever it was posted.

    For redaction, so nothing is judged here. A value too short to be stored is left out: it is refused before
    anything reads it, and replacing every occurrence of one or two characters would make a message unreadable.
    """
    return [
        value.strip()
        for name, values in form.items()
        if _credential_field(name)
        for value in values
        if len(value.strip()) >= secrets_store.MIN_VALUE_LENGTH and not is_reference(value.strip())
    ]


def _credential_input(name: str, label: str) -> str:
    """The input for a credential that may be typed: masked, never filled by the browser or by this page."""
    return (
        f"<input type='password' name='{esc(name)}' value='' autocomplete='new-password' "
        f"placeholder='value or ${{NAME}}' aria-label='{esc(label)}'>"
    )


def notifier_catalogue_table() -> str:
    """Every notifier type with what it needs, before anything is submitted: one row and one Add link per type."""
    rows = "".join(
        f"<tr><td><b>{esc(spec.kind)}</b></td><td>{esc(spec.summary)}</td>"
        f"<td>{esc(', '.join(spec.required) or '(none)')}</td>"
        f"<td>{esc(', '.join(spec.secret_keys) or '(none)')}</td>"
        f"<td>{esc(', '.join(spec.yaml_only) or '(none)')}</td>"
        f"<td><a href='/config?add_notifier={esc(spec.kind)}#new-notifier'>Add</a></td></tr>"
        for spec in NOTIFIER_SPECS.values()
    )
    return (
        "<div class='scroll'><table><tr><th scope='col'>Type</th><th scope='col'>What it does</th>"
        "<th scope='col'>Needs</th><th scope='col'>Reference keys</th><th scope='col'>YAML only</th>"
        f"<th scope='col' class='narrow'>Add</th></tr>{rows}</table></div>"
    )


def new_notifier_form(spec: NotifierSpec, draft: Mapping[str, str] | None = None, *, typed: bool = False) -> str:
    """The inputs that add one notifier of one type: that type's keys only, each marked required or optional.

    The enclosing form carries the CSRF token and the stale-edit state. A reference input is posted as
    ``new:reference`` for the type's first credential, the name the handler has always read, and as ``new:<key>``
    for each further one. ``draft`` is what the person typed before a refusal; a reference input gets its value
    back only when it is a whole reference, so a literal that was refused is never sent back to the page. ``typed``
    makes the credential inputs accept the value itself too; those are always drawn empty.
    """
    draft = draft or {}

    def field(key: str, name: str, *, reference: bool = False) -> str:
        marks = ["required" if key in spec.required else "optional"]
        if reference and typed:
            marks.append("credential or reference")
            return (
                f"<label>{esc(key)} <span class='muted small'>({esc(', '.join(marks))})</span>"
                f"{_credential_input(name, f'{key} of the new notifier')}</label>"
            )
        if reference:
            marks.append("environment reference")
        value = draft.get(name, "")
        if reference and not is_reference(value):
            value = ""
        placeholder = " placeholder='${NAME}'" if reference else ""
        return (
            f"<label>{esc(key)} <span class='muted small'>({esc(', '.join(marks))})</span>"
            f"<input type='text' name='{esc(name)}' value='{esc(value)}'{placeholder}></label>"
        )

    structure = {"id", "type", "enabled", *spec.yaml_only}
    fields = [
        "<label>id <span class='muted small'>(required)</span>"
        f"<input type='text' name='new:id' value='{esc(draft.get('new:id', ''))}'></label>"
    ]
    for key in (*spec.required, *spec.optional):
        if key in structure:
            continue
        if key in spec.secret_keys:
            fields.append(field(key, notifier_reference_field(spec, key), reference=True))
        else:
            fields.append(field(key, f"new:{key}"))
    yaml_notes = "".join(
        f"<p class='muted small'><code>{esc(key)}</code> is set in the YAML file: this page never writes it, because "
        "it can carry a credential. Add it there after saving; saving on this page keeps what the file holds.</p>"
        for key in spec.yaml_only
    )
    reference_note = (
        "<p class='muted small'>A credential field takes the value itself, which this program then stores, or "
        "<code>${NAME}</code> or <code>${NAME_FILE}</code>: the name of an environment variable listed under "
        "<code>overlay_references</code> in the YAML file. What you type is never shown again, so after an error "
        "you type it again. An id that contains <code>${NAME}</code> works with references only.</p>"
        if typed
        else "<p class='muted small'>A reference field takes <code>${NAME}</code> or <code>${NAME_FILE}</code>: the "
        "name of an environment variable, never the secret itself. The variable has to be listed under "
        "<code>overlay_references</code> in the YAML file, and a literal value is refused and never shown again.</p>"
    )
    reference_note = reference_note if spec.secret_keys else ""
    example = yaml.safe_dump(spec.example, sort_keys=False)
    return (
        f"<h3 id='new-notifier'>New {esc(spec.kind)} notifier</h3>"
        f"<p class='muted small'>{esc(spec.summary)}</p>"
        f"<input type='hidden' name='new:type' value='{esc(spec.kind)}'>"
        f"<div class='fields'>{''.join(fields)}</div>{yaml_notes}{reference_note}"
        f"<p class='muted small'>The same notifier in the YAML file:</p><pre>{esc(example)}</pre>"
        f"<p class='muted small'><a href='/config#notifiers'>Choose another type</a> · documented in "
        f"<code>{esc(spec.docs_anchor)}</code></p>"
    )


def source_keys(spec: SourceSpec) -> tuple[str, ...]:
    """The keys the /config form edits for one source type: what the catalogue lists, minus structure and the tag.

    ``tag`` is a column of every row (it scopes a changedetection.io poll), not a field of the type.
    """
    return tuple(key for key in (*spec.required, *spec.optional) if key not in ("id", "type", "enabled", "tag"))


#: Every editable key of a built-in source kind, so a submission is recognised as a "new source" whichever kind it
#: names. Which of them the chosen kind actually reads comes from the catalogue.
SOURCE_FORM_KEYS = tuple(sorted({key for spec in SOURCE_SPECS.values() for key in source_keys(spec)}))
#: Keys every source kind accepts, whether or not the catalogue names them: a per-source poll pace is not a
#: property of a kind, so it is offered once rather than repeated in every ``SourceSpec``.
SOURCE_UNIVERSAL_KEYS = ("interval",)
#: What a sources form submits for its rows. A submission that carries any of them rendered the rows; one that
#: carries none (the probe page's "Add this source" form posts the new block alone) did not, so an absent row is
#: not an unticked one.
SOURCE_ROW_FIELD_PREFIXES = ("enabled:", "tag:", "interval:", "remove:", "added_")


def source_catalogue_table() -> str:
    """Every source type with what it needs, before anything is submitted: one row and one Add link per type."""
    rows = "".join(
        f"<tr><td><b>{esc(spec.kind)}</b></td><td>{esc(spec.summary)}</td>"
        f"<td>{esc(', '.join(spec.required) or '(none)')}</td>"
        f"<td>{esc(', '.join(spec.secret_keys) or '(none)')}</td>"
        f"<td><a href='/config?add_source={esc(spec.kind)}#new-source'>Add</a></td></tr>"
        for spec in SOURCE_SPECS.values()
    )
    return (
        "<div class='scroll'><table><tr><th scope='col'>Type</th><th scope='col'>What it does</th>"
        "<th scope='col'>Needs</th><th scope='col'>Reference keys</th>"
        f"<th scope='col' class='narrow'>Add</th></tr>{rows}</table></div>"
    )


def default_interval(kind: object) -> str:
    """What an empty interval field means, as an example for the field: the type's own pace, or the usual one."""
    spec = SOURCE_SPECS.get(kind) if isinstance(kind, str) else None
    return (spec.default_interval if spec else None) or "15m"


def new_source_form(spec: SourceSpec, draft: Mapping[str, str] | None = None, *, prefix: str = "") -> str:
    """The inputs that add one source of one type: that type's keys only, each marked required or optional.

    The enclosing form carries the CSRF token and the stale-edit state, and the buttons. ``draft`` is what the
    person typed before a refusal; a reference input gets its value back only when it is a whole reference, so a
    literal that was refused is never sent back to the page.
    """
    draft = draft or {}

    def field(label: str, name: str, marks: list[str], *, reference: bool = False, placeholder: str = "") -> str:
        value = draft.get(name, "")
        if reference and not is_reference(value):
            value = ""
        hint = " placeholder='${NAME}'" if reference else (f" placeholder='{esc(placeholder)}'" if placeholder else "")
        return (
            f"<label>{esc(label)} <span class='muted small'>({esc(', '.join(marks))})</span>"
            f"<input type='text' name='{esc(name)}' value='{esc(value)}'{hint}></label>"
        )

    keys = source_keys(spec)
    fields = [field("id", "new:id", ["optional, taken from the url host when empty" if "url" in keys else "required"])]
    for key in keys:
        marks = ["required" if key in spec.required else "optional"]
        if key in spec.secret_keys:
            marks.append("environment reference")
        fields.append(field(key, f"new:{key}", marks, reference=key in spec.secret_keys))
    fields.extend(
        field(key, f"new:{key}", ["optional, every type"], placeholder=default_interval(spec.kind))
        for key in SOURCE_UNIVERSAL_KEYS
    )
    reference_note = (
        "<p class='muted small'>A reference field takes <code>${NAME}</code> or <code>${NAME_FILE}</code>: the "
        "name of an environment variable, never the secret itself. The variable has to be listed under "
        "<code>overlay_references</code> in the YAML file, and a literal value is refused and never shown again.</p>"
        if spec.secret_keys
        else ""
    )
    url_note = (
        "<p class='muted small'>The url is fetched as written. It may be one whole <code>${NAME}</code> "
        "reference, and a url that embeds a variable is set in the YAML file. An address on a private network is "
        "refused unless the YAML sets <code>allow_private_sources</code>.</p>"
        if "url" in keys
        else "<p class='muted small'>This type needs no address: it reads the CISA KEV catalogue that every pass "
        "downloads, and reports the new rows that name a product on your <a href='/watchlist'>watchlist</a>. "
        "Without products there it is off.</p>"
        if spec.kind == "kev"
        else "<p class='muted small'>This type needs no address: it asks the NVD for newly published CVEs and reports "
        "those whose affected data names a product on your <a href='/watchlist'>watchlist</a>. Without products there "
        "it is off. It is new and can be noisy: try it with the <code>log</code> notifier or its own route first.</p>"
        if spec.kind == "nvd_recent"
        else "<p class='muted small'>This type has no address to read: items are pushed to "
        f"<code>{esc(prefix)}/webhooks/&lt;id&gt;</code>, so the id is what names it.</p>"
    )
    example = yaml.safe_dump(spec.example, sort_keys=False)
    return (
        f"<h3 id='new-source'>New {esc(spec.kind)} source</h3>"
        f"<p class='muted small'>{esc(spec.summary)}</p>"
        f"<input type='hidden' name='new:type' value='{esc(spec.kind)}'>"
        f"<div class='fields'>{''.join(fields)}</div>{reference_note}{url_note}"
        f"<p class='muted small'>The same source in the YAML file:</p><pre>{esc(example)}</pre>"
        f"<p class='muted small'><a href='/config#sources'>Choose another type</a> · documented in "
        f"<code>{esc(spec.docs_anchor)}</code></p>"
    )


def sentence(text: str) -> str:
    """``text`` ended as a sentence, for a reason spliced into a notice: the checks word theirs without a stop."""
    return text if text[-1:] in (".", "!", "?") else f"{text}."


def form_draft(form: Mapping[str, list[str]]) -> dict[str, str]:
    """What a refused /config form held, one value per field: the state the page itself adds is not part of it."""
    return {name: values[0] for name, values in form.items() if values and name not in FORM_STATE_FIELDS}


#: Every page is server-rendered HTML with one inline stylesheet: no scripts, no fonts, no external origins.
#: A page that needs any of those widens this deliberately, in the same change that adds it.
CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
#: Failed logins one peer may make inside this window before the endpoint refuses; the token is 24 random bytes,
#: so throttling only has to make online guessing pointless, not impossible.
LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_FAILURES = 5
#: Peers the throttle remembers. Bounded because a rotating-address attacker must not turn it into unbounded
#: memory; see LoginThrottle for why the oldest peer is evicted rather than a new peer refused.
LOGIN_MAX_PEERS = 1024
#: Test messages one notifier may be sent inside the window. Each one is a real message to a real channel, so the
#: button is not a free probe. The sign-in throttle's mechanics serve, counting sends instead of failures.
TEST_SEND_WINDOW_SECONDS = 60
TEST_SEND_MAX = 3
#: How long a save waits for the addresses of the typed urls, and how many saves may have a lookup running. The system
#: resolver takes no deadline, so a lookup nobody waits for any more still holds its place until it ends.
TYPED_URL_LOOKUP_SECONDS = 10.0
TYPED_URL_LOOKUPS = 4
#: How long /readyz and /metrics reuse one read of the state document. Both are unauthenticated and each request
#: used to read and parse the whole document; readiness is judged in minutes (``READY_MIN_AGE_SECONDS``), so a view a
#: few seconds old cannot change an answer, and a scrape interval shorter than this costs nothing.
PROBE_CACHE_SECONDS = 5.0


class LoginThrottle:
    """Failed sign-in attempts per peer inside a rolling window.

    Two properties the endpoint depends on:

    * :meth:`refusal` reflects every failure recorded *so far*, so the handler can call it again after the
      body arrived and immediately before comparing credentials -- a check made before an attacker-controlled
      wait cannot be the only one.
    * the map is bounded. At the cap the least recently failing peer is evicted rather than a new peer being
      refused: refusing newcomers would let an attacker who fills the map lock the operator out, and the
      secret being guessed is 24 random bytes that no rate of online guessing reaches.
    """

    def __init__(
        self,
        window: float = LOGIN_WINDOW_SECONDS,
        attempts: int = LOGIN_MAX_FAILURES,
        peers: int = LOGIN_MAX_PEERS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._window = window
        self._attempts = attempts
        self._peers = peers
        self._clock = clock
        self._failures: dict[str, list[float]] = {}

    @property
    def tracked(self) -> int:
        """How many peers are being remembered (a test, and an operator reading a debugger, both want this)."""
        return len(self._failures)

    def _prune(self, now: float) -> None:
        """Forget every peer whose newest failure has left the window, not only the caller's."""
        stale = [peer for peer, stamps in self._failures.items() if not stamps or now - stamps[-1] >= self._window]
        for peer in stale:
            self._failures.pop(peer, None)

    def refusal(self, peer: str) -> int | None:
        """Seconds until this peer may try again, or None when it may try now."""
        now = self._clock()
        self._prune(now)
        recent = [stamp for stamp in self._failures.get(peer, ()) if now - stamp < self._window]
        if recent:
            self._failures[peer] = recent
        if len(recent) < self._attempts:
            return None
        return max(1, int(self._window - (now - recent[0])))

    def failed(self, peer: str) -> None:
        now = self._clock()
        self._prune(now)
        self._failures.setdefault(peer, []).append(now)
        while len(self._failures) > self._peers:
            self._failures.pop(min(self._failures, key=lambda name: self._failures[name][-1]), None)

    def succeeded(self, peer: str) -> None:
        self._failures.pop(peer, None)


class RunningNotifier(NamedTuple):
    """The notifier a test message goes through, read from one snapshot of the live configuration.

    The confirmation page and the send both use it, so they describe and reach the same notifier: ``live`` is the
    expanded entry ``notifier`` was built from, ``cfg`` the configuration it runs under (the message language, the
    values to keep off a page) and ``binding`` what a confirmation form carries to say which notifier it was shown
    for.
    """

    id: str
    notifier: Notifier
    live: dict
    cfg: Config
    binding: str


class BodyTooLarge(Exception):
    """The request body exceeded the endpoint's limit; it is refused before it is fully read."""


async def _body(request: Request, limit: int) -> bytes:
    """Read a request body with a hard limit, streaming, so a chunked request cannot pre-allocate memory."""
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise BodyTooLarge
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise BodyTooLarge
        chunks.append(chunk)
    return b"".join(chunks)


# --- the installed-software inventory ----------------------------------------------------------------------

#: What an inventory upload carries besides the file: the form token and the multipart framing.
UPLOAD_OVERHEAD_BYTES = 64 * 1024
#: The whole request body an upload may have. A larger one is refused while it streams, before it is held in full.
MAX_INVENTORY_UPLOAD_BYTES = inventory.MAX_INVENTORY_BYTES + UPLOAD_OVERHEAD_BYTES
_UPLOAD_PARTS = frozenset({CSRF_FIELD, "file"})
_BOUNDARY = re.compile(r"[0-9A-Za-z'()+_,\-./:=?]{1,70}")
_PART_HEAD_LIMIT = 2048


class UploadRefused(ValueError):
    """An upload body that is not the one form this page offers. The message is fixed text, never request content."""


def _header_text(value: object) -> str | None:
    """A multipart header parameter as text, or ``None`` when it is not plain text (an RFC 2231 tuple, or absent)."""
    return value if isinstance(value, str) else None


def parse_upload(body: bytes, content_type: str) -> tuple[bytes, str, bytes]:
    """The form token, the file name and the file content of an inventory upload, read strictly.

    Exactly two parts are accepted, ``csrf`` and ``file``, once each, with nothing before the first boundary and
    nothing after the last. This reads the one form the Inventory page offers, not multipart in general, and it
    needs no third-party parser.
    """
    header = Message()
    header["content-type"] = content_type
    boundary = header.get_boundary()
    if header.get_content_type() != "multipart/form-data" or not boundary or not _BOUNDARY.fullmatch(boundary):
        raise UploadRefused("the upload is not a multipart form")
    chunks = (b"\r\n" + body).split(b"\r\n--" + boundary.encode("ascii"))
    closing = chunks[-1]
    if len(chunks) < 3 or chunks[0] or not closing.startswith(b"--") or closing[2:].strip(b" \t\r\n"):
        raise UploadRefused("the multipart body is malformed")
    fields: dict[str, tuple[str | None, bytes]] = {}
    for part in chunks[1:-1]:
        head, found, content = part[2:].partition(b"\r\n\r\n")
        if not part.startswith(b"\r\n") or not found or len(head) > _PART_HEAD_LIMIT:
            raise UploadRefused("the multipart body is malformed")
        # A browser sends a file name as raw UTF-8. Decoded here, the email parser sees text and keeps it; handed
        # the bytes, it would replace every non-ASCII character of the name.
        headers = HeaderParser().parsestr(head.decode("utf-8", "replace"))
        name = _header_text(headers.get_param("name", header="content-disposition"))
        if headers.get_content_disposition() != "form-data" or name not in _UPLOAD_PARTS or name in fields:
            raise UploadRefused("the form carries a part this page does not offer")
        fields[name] = (_header_text(headers.get_filename()), content)
    uploaded = fields.get("file")
    if uploaded is None or uploaded[0] is None:
        raise UploadRefused("the form carries no file")
    return fields.get(CSRF_FIELD, (None, b""))[1], uploaded[0], uploaded[1]


#: The sentence of each verdict: ``(label, tone, text)``. The label is what the filter and the page call it.
def _evidence_text(found: applicability.Evidence, max_age_days: int) -> tuple[str, str, str]:
    installed = found.installed or "no version"
    package = found.package
    match found.reason:
        case "affected":
            fix = f"fixed in {found.fixed}" if found.fixed else "no fixed version recorded"
            return "applies", "critical", f"installed {found.installed or 'version not recorded'}, {fix} ({package})"
        case "fixed":
            return "not affected", "ok", f"installed {installed} is at or after the fix, {found.fixed} ({package})"
        case "outside":
            return "not affected", "ok", f"installed {installed} is outside the affected versions ({package})"
        case "no_component":
            return (
                "unknown",
                "neutral",
                f"no matching component in the inventory for {package}: an SBOM or a scan can omit packages",
            )
        case "unknown_version":
            return (
                "unknown",
                "neutral",
                f"the inventory lists {package} without a version that can be compared ({installed})",
            )
        case "unsupported":
            ecosystem = package.split(" ", 1)[0]
            return "unknown", "neutral", f"versions of {ecosystem} packages are not compared ({package}, {installed})"
        case "partial":
            return (
                "unknown",
                "neutral",
                "the inventory is a scan, which lists only the packages it found something in, so it cannot rule out "
                f"another installed version ({package}, installed {installed})",
            )
        case "stale":
            return (
                "unknown",
                "warning",
                f"the inventory is {found.age_days} days old (limit {max_age_days}): it can no longer confirm that "
                f"this advisory does not apply ({package}, installed {installed})",
            )
        case _:
            return (
                "unknown",
                "neutral",
                "no comparable affected-version data is recorded for this advisory, or not for every vulnerability "
                "it names",
            )


@dataclass(frozen=True)
class _InventoryView:
    """The stored inventory as one request sees it: loaded once, or the reason it could not be."""

    stored: inventory.Inventory | None
    problem: str
    now: int
    max_age_days: int

    @property
    def active(self) -> bool:
        return self.stored is not None or bool(self.problem)

    def evidence(self, state: Mapping, ids: Sequence[str]) -> applicability.Evidence | None:
        if self.stored is None:
            return None
        return applicability.evidence_for(state, self.stored, ids, self.now, self.max_age_days)

    def matches(self, state: Mapping, ids: Sequence[str], status: str) -> bool:
        if self.stored is None:
            # The page says "unknown" for an inventory that cannot be read, so the filter lists it as unknown too.
            return self.active and status == "unknown"
        found = self.evidence(state, ids)
        return found is not None and found.status == status

    def row(self, state: Mapping, ids: Sequence[str]) -> tuple[str, str] | None:
        """The advisory page's fact row, or ``None`` when no inventory was ever imported."""
        if not self.active:
            return None
        label = "Inventory evidence"
        if self.stored is None:
            return label, (
                f"{_badge('unknown')} no evidence can be shown because the stored inventory cannot be read "
                f"({esc(self.problem)}). <a href='/inventory'>Open Inventory</a>."
            )
        found = self.evidence(state, ids)
        assert found is not None
        name, tone, text = _evidence_text(found, self.max_age_days)
        extra = ""
        if found.status == "applies" and (
            self.stored.format == "osv-scanner" or (self.stored.format == "merged" and self.stored.findings_for(ids))
        ):
            # A scan that ran no call analysis for this finding (or for its language) says nothing: unknown, never
            # "not called".
            reach = "unknown" if found.called is None else "called" if found.called else "not called"
            extra = f" Reachability (scanner call analysis): {reach}, extra evidence only."
        if found.stale and found.reason != "stale":
            extra += f" The inventory is {found.age_days} days old (limit {self.max_age_days})."
        source = f"{self.stored.format} {self.stored.name}, imported {_when(self.stored.imported_at)} UTC"
        if self.stored.oldest_file and (found.stale or self.stored.data_at < self.stored.imported_at):
            source += f", oldest data in {self.stored.oldest_file} (unchanged since {_when(self.stored.data_at)} UTC)"
        return label, (
            f"{_badge(name, tone)} {esc(text)}.{esc(extra)}"
            f"<br><span class='muted small'>From {esc(source)}. Text relevance is shown separately above.</span>"
        )


def _evidence_ids(identifier: str, *records: object) -> list[str]:
    """The identifiers an advisory goes by: the one asked for, and every id its records name."""
    ids = [identifier]
    for record in records:
        if isinstance(record, Mapping):
            ids += _stored_strings(record.get("ids"))
    return list(dict.fromkeys(ids))


def _cves_of(identifier: str, *records: object) -> list[str]:
    """The CVE itself, or the CVEs its records name for an identifier that is not one."""
    ids = [identifier] if identifier.startswith("CVE-") else _evidence_ids(identifier, *records)
    return [name for name in ids if name.startswith("CVE-")]


def _inventory_body(
    view: _InventoryView,
    directory: Path | None,
    drop: object,
    csrf: str,
    notice: str = "",
    *,
    inventory_mode: str = "latest",
) -> str:
    """The Inventory page: what is stored, how to replace it, and where the drop directory stands."""
    if view.stored is not None:
        stored = view.stored
        age = max(0, view.now - stored.data_at)
        stale = age > view.max_age_days * 86400
        facts = [
            ("Format", _badge(stored.format)),
            ("File name", esc(stored.name)),
            ("SHA-256", f"<code>{esc(stored.sha256)}</code>"),
            ("Size", f"{stored.size:,} bytes"),
            ("Imported (UTC)", esc(_when(stored.imported_at))),
            ("Imported by", "web upload" if stored.origin == "upload" else "drop directory"),
            ("Document time", esc(stored.created) or "<span class='muted'>not stated</span>"),
            ("Components", str(len(stored.components))),
        ]
        if stored.format == "osv-scanner" or stored.findings:
            facts.append(("Scan findings", str(len(stored.findings))))
        if stored.skipped:
            facts.append(("Skipped", f"{stored.skipped} without a package URL of a supported type"))
        facts.append(
            (
                "Lists",
                "every component the SBOM declares"
                if stored.complete
                else "only the packages the scan found something in; an absent package says nothing",
            )
        )
        if stored.oldest_file:
            oldest = f"{esc(stored.oldest_file)}, unchanged since {esc(_when(stored.data_at))} UTC"
            facts.append(("Oldest data", oldest))
        facts.append(
            (
                "Age",
                f"{_age_text(age)} "
                + (
                    _badge(f"stale after {view.max_age_days} days", "warning")
                    if stale
                    else f"<span class='muted'>fresh for {view.max_age_days} days</span>"
                ),
            )
        )
        current = _facts(facts)
    elif view.problem:
        current = _notice(f"<strong>The stored inventory cannot be read.</strong> {esc(view.problem)}.", "critical")
    else:
        current = _empty(
            "No inventory has been imported. Advisories are matched on text only, and no applicability evidence "
            "is shown until one is."
        )
    if directory is None:
        drop_text = (
            "<p class='muted'>No drop directory is configured. Set <code>inventory.dir</code> in the YAML "
            "configuration to pick up a file a scanner or a CI job writes there.</p>"
        )
    else:
        look = drop if isinstance(drop, Mapping) else {}
        outcome = _field(look.get("outcome"))
        last = (
            f"Last file looked at: {esc(_field(look.get('name')))}, {esc(outcome)} at {esc(_when(look.get('at')))} UTC"
            + (f" ({esc(_field(look.get('error')))})" if look.get("error") else "")
            + "."
            if outcome
            else "No file has been picked up yet."
        )
        if inventory_mode == "merge":
            drop_text = (
                f"<p>Drop directory: <code>{esc(directory)}</code>. Every non-hidden <code>*.json</code> file is "
                f"merged at the start of each pass when content changed; any invalid file refuses the whole merge. "
                f"{last}</p>"
            )
        else:
            drop_text = (
                f"<p>Drop directory: <code>{esc(directory)}</code>. The newest <code>*.json</code> file is read at "
                f"the start of each pass and replaces the inventory when its content changed. {last}</p>"
            )
    limit = inventory.MAX_INVENTORY_BYTES // (1024 * 1024)
    form = (
        '<form method="post" action="/inventory/upload" enctype="multipart/form-data">'
        f'<input type="hidden" name="{CSRF_FIELD}" value="{esc(csrf)}">'
        "<label>OSV-Scanner JSON, CycloneDX JSON or SPDX 2.x JSON "
        '<input type="file" name="file" accept=".json,application/json" required></label> '
        '<button class="btn btn-primary">Import</button></form>'
    )
    return (
        notice
        + current
        + "<h2>Replace the inventory</h2>"
        + form
        + f"<p class='muted small'>Up to {limit} MiB and {inventory.MAX_ENTRIES:,} components. The file is read as "
        "data only: nothing in it is run, fetched or followed. A file that is refused leaves the current inventory "
        "in place, and an import replaces the previous inventory as a whole.</p>"
        "<h2>Drop directory</h2>" + drop_text
    )


class InboxFull(Exception):
    """A webhook source's inbox is at capacity; the sender must retry, nothing is discarded."""


#: Why an item is outside the scope, as the sentence the watchlist page shows. ``core.filter_reason`` returns
#: the key, so the explanation and the pass's decision are the same decision.
_SCOPE_REASONS = {
    "excluded-product": "it matches an excluded product",
    "no-product-match": "it matches none of the configured products",
    "debian-package": "it is a Debian item whose package matches no debian_source_packages pattern",
    "nginx-keyword": "it is an nginx.org item with no security keyword",
    "gitlab-no-security-fix": "it is a GitLab patch release without a security fix",
}
#: A product row's field widths in characters, so an alias or a domain is readable without widening the table.
_ALIASES_SIZE = 34
_DOMAINS_SIZE = 24
#: What the watchlist page says a product needs; repeated wherever a save is refused, so the reason and the
#: rule are one text.
_WATCHLIST_HELP = (
    "An id is lowercase letters, digits and hyphens, at least two characters and unique; a product needs at "
    "least one alias; a domain looks like <code>nodejs.org</code>; the package list needs at least one pattern "
    "(<code>*</code> allows every package)."
)


def _form_value(form: Mapping[str, list[str]], name: str) -> str:
    """The one value a submitted form carries for ``name``; no python-multipart, no repeated fields."""
    return (form.get(name) or [""])[0]


def _form_words(value: str) -> list[str]:
    """A comma-separated field as a set of words, trimmed and de-duplicated, in the order it was typed."""
    return list(dict.fromkeys(part.strip() for part in value.split(",") if part.strip()))


def _form_lines(value: str) -> list[str]:
    """A one-entry-per-line textarea as a set of entries, trimmed and de-duplicated, in the order typed."""
    return list(dict.fromkeys(line.strip() for line in value.splitlines() if line.strip()))


def _representable(value: str) -> bool:
    """Whether a form control can carry this value at all.

    A control character does not survive a form, and a lone surrogate cannot be rendered, so a value holding one
    would come back changed from a save nobody meant to change. It is offered as text instead.
    """
    if any(character < " " or character == "\x7f" for character in value):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _alias_holds(alias: str) -> bool:
    """Whether the comma-separated aliases field can round-trip this alias unchanged: the field's own answer."""
    return _representable(alias) and _form_words(alias) == [alias]


def _line_holds(entry: str) -> bool:
    """Whether a one-entry-per-line textarea can round-trip this entry unchanged: the field's own answer."""
    return _representable(entry) and _form_lines(entry) == [entry]


def _list_field(name: str, label: str, entries: Sequence[str]) -> str:
    """One one-entry-per-line field: editable, or read-only with the exact list beside it.

    Read-only is the same rule a product row follows: an entry the textarea would split or rewrite (a line break,
    a control character) is carried exactly in a hidden field instead of being changed by a save nobody meant to
    make.
    """
    text = "\n".join(entries)
    if all(_line_holds(entry) for entry in entries):
        return f"<label>{esc(label)} (one per line)<textarea name='{name}' rows='4'>{esc(text)}</textarea></label>"
    return (
        f"<label>{esc(label)} (one per line, read-only)"
        f"<textarea rows='4' readonly>{esc(text)}</textarea>"
        f"<input type='hidden' name='{name}_json' value='{esc(json.dumps(list(entries)))}'>"
        "<span class='muted small'>kept exactly: this field cannot hold one of these entries</span></label>"
    )


def _product_rows(products: Sequence[Mapping[str, object]], state: Mapping | None) -> str:
    """One editable row per product: its aliases, its domains, its last match, and whether it is being removed.

    ``state`` is ``None`` when it cannot be read. The last match is then unknown instead of "never", and so is a
    damaged one.

    The id is rendered as text, not as an editable field: it is what a routing rule and an exclusion name, so
    a rename would silently change both. Renaming is a remove and an add.

    A row holding an alias its field cannot carry (see :func:`_alias_holds`) is rendered read-only, with the exact
    list in a hidden field so the row still submits as one row; the save keeps the value from the document
    (``metadata_only`` too, which has no control here), because a hidden field is not a promise the page keeps.
    """
    matches = state.get("product_matches", {}) if state is not None else None
    rows = []
    for product in products:
        identifier = str(product.get("id", ""))
        if isinstance(matches, dict):
            last = _day_text(matches[identifier]) or "unknown" if identifier in matches else "never"
        else:
            last = "unknown"
        aliases = [str(alias) for alias in product.get("aliases") or ()]
        domains = ", ".join(str(domain) for domain in product.get("domains") or ())
        removed = " checked" if product.get("remove") is True else ""
        if all(_alias_holds(alias) for alias in aliases):
            aliases_cell = (
                f"<td><input type='text' size='{_ALIASES_SIZE}' name='product:{esc(identifier)}:aliases' "
                f"value='{esc(', '.join(aliases))}' aria-label='aliases for {esc(identifier)}'></td>"
            )
        else:
            aliases_cell = (
                f"<td><input type='text' size='{_ALIASES_SIZE}' value='{esc(', '.join(aliases))}' readonly "
                f"aria-label='aliases for {esc(identifier)}, read-only'>"
                f"<input type='hidden' name='product:{esc(identifier)}:aliases_json' "
                f"value='{esc(json.dumps(aliases))}'>"
                "<br><span class='muted small'>kept exactly: this field cannot hold an alias here</span></td>"
            )
        rows.append(
            f"<tr><td><b>{esc(identifier)}</b></td>"
            f"{aliases_cell}"
            f"<td><input type='text' size='{_DOMAINS_SIZE}' name='product:{esc(identifier)}:domains' "
            f"value='{esc(domains)}' aria-label='domains for {esc(identifier)}'></td>"
            f"<td class='muted small'>{last}</td>"
            f"<td><input type='checkbox' name='remove:{esc(identifier)}' value='1'{removed} "
            f"aria-label='remove {esc(identifier)}'></td></tr>"
        )
    return "".join(rows)


class _SourcesRefused(Exception):
    """The product picker's sources were not saved; carries the page that says why."""

    def __init__(self, response):
        super().__init__("sources refused")
        self.response = response


class _BadForm(ValueError):
    """A submitted form this page did not issue: refused with a message rather than guessed at."""


#: The fields one watchlist submission carries besides its per-row ones.
_WATCHLIST_FIELDS = frozenset(
    {
        "csrf",
        "fingerprint",
        "debian_packages",
        "excluded_products",
        "debian_packages_json",
        "excluded_products_json",
        "new:id",
        "new:aliases",
        "new:domains",
    }
)
#: What a product id in a field name must look like: the shape the document itself accepts.
_PRODUCT_ID = re.compile(r"[a-z][a-z0-9-]+")


def _one(form: Mapping[str, list[str]], name: str) -> str | None:
    """The single value a field carries, ``None`` when it is absent; a repeated field is refused."""
    values = form.get(name)
    if not values:
        return None
    if len(values) != 1:
        raise _BadForm(f"{name} was submitted {len(values)} times")
    return values[0]


def _json_list(name: str, raw: str) -> list[str]:
    """A hidden exact list: readable JSON, a list, and strings only. Anything else is refused."""
    try:
        parsed = json.loads(raw)
    except (ValueError, RecursionError):  # a deep enough nesting raises before it is a value
        raise _BadForm(f"{name} is not readable") from None
    if not isinstance(parsed, list) or any(not isinstance(item, str) for item in parsed):
        raise _BadForm(f"{name} is not a list of entries")
    return parsed


#: The deepest container nesting the webhook intake accepts; the top-level value counts as one level. JSON
#: decoding has an interpreter-specific limit, so the refusal must not depend on which interpreter read the body.
WEBHOOK_MAX_DEPTH = 100


def _nested_too_deeply(value: object, limit: int = WEBHOOK_MAX_DEPTH) -> bool:
    """Whether containers in ``value`` nest more than ``limit`` levels deep.

    Iterative on an explicit stack: the check for decoder-defeating depth must not recurse itself, or the
    refusal would again depend on the interpreter that decoded the body.
    """
    stack = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > limit:
            return True
        if isinstance(current, dict):
            children = current.values()
        elif isinstance(current, list):
            children = current
        else:
            continue
        stack.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))
    return False


def _lists(form: Mapping[str, list[str]], name: str, split: Callable[[str], list[str]]) -> list[str]:
    """Exactly one of a list's two representations: the visible field, or the exact hidden one.

    Never both and never neither. The page renders one of them, so a payload with both says two things at once
    and a payload with neither is a submission that never came from the page.
    """
    plain, exact = _one(form, name), _one(form, f"{name}_json")
    if (plain is None) == (exact is None):
        raise _BadForm(f"{name} must be submitted once")
    if exact is not None:
        return _json_list(name, exact)
    return split(plain)


def _row_field(name: str) -> tuple[str, str] | None:
    """``(id, leaf)`` for a per-product field name, or ``None`` when the name is not one."""
    prefix, _, rest = name.partition(":")
    if prefix == "product":
        identifier, _, leaf = rest.rpartition(":")
        return (identifier, leaf) if leaf in {"aliases", "aliases_json", "domains"} else None
    if prefix == "remove":
        return (rest, prefix) if rest and ":" not in rest else None
    return None


def _parse_watchlist_form(
    form: Mapping[str, list[str]],
) -> tuple[list[dict], list[str], list[str], dict[str, str]]:
    """The rows, the two lists and the pending new row one submission carries, or a refusal.

    The shape is checked whole before any of it is interpreted. An unknown field, a repeated field, a row field
    whose row is missing its aliases or its domains, a flag that is not the value the page sends, an id the
    document could not hold, or two representations of one list are all payloads this page never emits -- and
    guessing at one is how a malformed request clears a scope instead of being refused.
    """
    _one(form, "csrf")  # cardinality only: the CSRF dependency judged the value
    _one(form, "fingerprint")
    identifiers = []
    for name in form:
        if name in _WATCHLIST_FIELDS:
            continue
        field = _row_field(name)
        if field is None:
            raise _BadForm(f"{name} is not a field of this form")
        identifier, _ = field
        if not _PRODUCT_ID.fullmatch(identifier):
            raise _BadForm(f"{identifier!r} is not a product id")
        if identifier not in identifiers:
            identifiers.append(identifier)
    rows = []
    for identifier in identifiers:
        aliases = _lists(form, f"product:{identifier}:aliases", _form_words)
        domains, remove = _one(form, f"product:{identifier}:domains"), _one(form, f"remove:{identifier}")
        if domains is None:
            raise _BadForm(f"the row {identifier!r} is incomplete")
        if remove not in (None, "1"):
            raise _BadForm(f"remove:{identifier} is not a flag: {remove!r}")
        rows.append(
            {
                "id": identifier,
                "aliases": aliases,
                "domains": _form_words(domains),
                "remove": remove == "1",
            }
        )
    pending = {name: (_one(form, f"new:{name}") or "").strip() for name in ("id", "aliases", "domains")}
    return (
        rows,
        _lists(form, "debian_packages", _form_lines),
        _lists(form, "excluded_products", _form_lines),
        pending,
    )


def _watchlist_document(
    rows: Sequence[Mapping[str, object]],
    packages: Sequence[str],
    excluded: Sequence[str],
    new_row: Mapping[str, str],
    base: Mapping[str, object] | None,
) -> dict:
    """The document a submission describes, merged with the document the page was rendered from.

    ``base`` is that document (``None`` before the first save). It is what makes the submission speak about the
    document it saw rather than about whatever a request claims: the rows it rendered are the only rows a save may
    touch, so omitting one can no longer delete a product, and the values the page does not offer for editing --
    ``metadata_only``, and a control it rendered read-only -- come from it rather than from the form.

    Every list field is a set: a blank entry is dropped and a repeated one keeps its first place, so a pasted list
    saves once instead of being refused. The shape -- which ids, domains and package patterns are acceptable --
    stays ``watchlist.parse_policy``'s answer, the same one a pass gets from the file.
    """
    previous = {
        str(product["id"]): product
        for product in (base or {}).get("products", [])
        if isinstance(product, dict) and isinstance(product.get("id"), str)
    }
    submitted = [str(row["id"]) for row in rows]
    missing = sorted(set(previous) - set(submitted))
    unknown = sorted(set(submitted) - set(previous))
    if missing or unknown:
        raise _BadForm(
            "the rows do not match the document this page was loaded from"
            + (f"; missing {', '.join(missing)}" if missing else "")
            + (f"; unknown {', '.join(unknown)}" if unknown else "")
        )
    products = []
    for row in rows:
        if row["remove"]:
            continue
        was = previous[str(row["id"])]
        kept = [str(alias) for alias in was.get("aliases") or ()]
        # A row the page rendered read-only holds the document's aliases, not the submission's; an editable row is
        # the edit the operator made.
        products.append(
            {
                "id": row["id"],
                "aliases": [str(alias) for alias in row["aliases"]] if all(map(_alias_holds, kept)) else kept,
                "domains": row["domains"],
                "metadata_only": was.get("metadata_only") is True,
            }
        )
    identifier = new_row.get("id", "")
    if identifier:
        products.append(
            {
                "id": identifier,
                "aliases": _form_words(new_row.get("aliases", "")),
                "domains": _form_words(new_row.get("domains", "")),
                "metadata_only": False,
            }
        )
    return {
        "schema": watchlist.SCHEMA,
        "debian_source_packages": _kept_or_submitted(packages, (base or {}).get("debian_source_packages"), _line_holds),
        "excluded_products": _kept_or_submitted(excluded, (base or {}).get("excluded_products"), _line_holds),
        "products": products,
    }


def _kept_or_submitted(submitted: Sequence[str], kept: object, holds: Callable[[str], bool]) -> list[str]:
    """A list field: the document's entries when the page rendered them read-only, else the submission's.

    The page renders a whole field read-only when one of its entries cannot survive the control, so the field's
    value is then the document's, and a hidden field that disagrees with it changes nothing.
    """
    entries = [entry for entry in kept if isinstance(entry, str)] if isinstance(kept, list) else None
    if entries is not None and not all(holds(entry) for entry in entries):
        return entries
    return list(submitted)


def _insecure_cookies(env: Mapping[str, str]) -> bool:
    """Whether the plaintext-cookie opt-out is set (development only; the default is a Secure cookie)."""
    return env.get("ADVISORY_RADAR_INSECURE_COOKIES", "").strip().lower() in {"1", "true", "yes", "on"}


def _public_https(env: Mapping[str, str]) -> bool:
    """Whether TLS terminates in front of this process, so HSTS may be sent (opt-in: a wrong HSTS pins a browser)."""
    return env.get("ADVISORY_RADAR_PUBLIC_HTTPS", "").strip().lower() in {"1", "true", "yes", "on"}


def _browser_connection_is_private(request: Request, env: Mapping[str, str]) -> bool:
    """Whether what a browser sends with this request does not cross a network in clear text.

    The scheme already went through uvicorn's trusted-proxy check (``forwarded_allow_ips``), so a header from an
    untrusted peer has not changed it. A proxy that is not trusted for headers is covered by the operator's own
    ``ADVISORY_RADAR_PUBLIC_HTTPS`` together with the ``Secure`` session cookie, which a browser returns over HTTPS
    only. A loopback ``Host`` counts for a direct request alone: a proxy may put its upstream's name there, so any
    sign of one makes the name no evidence of where the browser is.

    The address of the peer decides nothing. Through the published port of a container it is the address of the
    bridge, so a rule that asks for a loopback peer would refuse the documented setup on localhost. A browser
    sends a loopback ``Host`` only for a page that it opened there. A signed-in client that forges the name
    exposes nothing but the value that it sends itself.
    """
    if request.scope.get("scheme") == "https" or (_public_https(env) and not _insecure_cookies(env)):
        return True
    if any(name in ("forwarded", "via", "x-real-ip") or name.startswith("x-forwarded-") for name in request.headers):
        return False
    try:
        host = urllib.parse.urlsplit(f"//{request.headers.get('host', '')}").hostname or ""
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def create_app(
    runtime: Runtime | Config,
    env: Mapping[str, str],
    *,
    run_pass: Callable[..., int] | None = None,
    clock: Callable[[], float] = time.time,
    http: Http = urllib_http,
    resolve: Callable[[str], Iterable[str]] = resolve_host,
    monotonic: Callable[[], float] = time.monotonic,
) -> FastAPI:
    """The web UI over one live configuration.

    ``runtime`` is the process's :class:`~advisory_radar.runtime.Runtime`; pages read ``runtime.cfg``
    and the intake looks the configured sources up per request, so a reload applies without a
    restart. A bare :class:`Config` is wrapped in a runtime that never reloads, for a caller that
    constructs the app from an already-loaded config. ``http`` is the transport a source probe uses; it is
    injectable so a test can answer without a network.
    """
    prefix = root_path(env)
    page = _page_for(prefix)
    RedirectResponse = _redirect_for(prefix)  # noqa: N806

    def _drop_legacy_cookie(resp) -> None:
        if prefix:
            sec = not _insecure_cookies(env)
            resp.delete_cookie("advisory_radar_session", path="/", httponly=True, samesite="lax", secure=sec)

    bare_config = not isinstance(runtime, Runtime)
    if bare_config:
        # The environment is kept: a bare Config's document is already expanded, but a form value the operator
        # types into it still has to resolve against the same environment the configuration did.
        runtime = Runtime.from_config(runtime, environment=dict(env))
    # Both process secrets are resolved here, once: a ``_FILE`` form is read at startup, and the login compare and
    # the webhook intake close over these values instead of re-reading the environment on every request. A
    # rotation therefore takes a restart, as it already did for the cookie the token signs.
    token = env_secret(env, "ADVISORY_RADAR_AUTH_TOKEN", minimum=MIN_SECRET_LENGTH)
    if not token:
        # The session cookie is signed with this token; an empty key is a public key, so anyone could
        # mint a cookie for a protected endpoint.
        raise ConfigError(
            "ADVISORY_RADAR_AUTH_TOKEN must be set to serve the web UI "
            "(or ADVISORY_RADAR_AUTH_TOKEN_FILE, naming a file that holds it)"
        )
    webhook_secret = env_secret(env, "ADVISORY_RADAR_WEBHOOK_SECRET", minimum=MIN_SECRET_LENGTH)
    process_secrets = [value for value in (token, webhook_secret) if value]
    created_redactor: RedactFilter | None = None
    if runtime._redactor is None:
        created_redactor = pipeline.attach_redaction(process_secrets)
        runtime._redactor = created_redactor
    else:
        runtime._redactor.add(process_secrets)
    if bare_config and created_redactor is not None:

        @asynccontextmanager
        async def _lifespan(_app: FastAPI):
            if created_redactor not in pipeline.LOG.filters:
                pipeline.LOG.addFilter(created_redactor)
            try:
                yield
            finally:
                pipeline.LOG.removeFilter(created_redactor)

        app = FastAPI(title="advisory-radar", docs_url=None, redoc_url=None, lifespan=_lifespan, root_path=prefix)
        weakref.finalize(app, pipeline.LOG.removeFilter, created_redactor)
        app.state.detach_redaction = lambda: pipeline.LOG.removeFilter(created_redactor)
    else:
        app = FastAPI(title="advisory-radar", docs_url=None, redoc_url=None, root_path=prefix)
    auth = Auth(token)

    def webhook_source_ids() -> set[str]:
        """Webhooks are open to a configured webhook source id only, read from the live runtime."""
        return {source.id for source in runtime.sources if getattr(source, "kind", "") == "webhook"}

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        """Headers on every response, including /healthz and /metrics.

        ``default-src 'none'`` is honest today: the pages ship no script and load nothing external. An
        authenticated response lists advisories and run history, as JSON (``/api/state``) as much as HTML, so
        none may sit in a shared proxy's cache. ``no-store`` is therefore the default for every response, and a
        new endpoint cannot forget it; a route that sets its own ``Cache-Control`` keeps it.
        """
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Content-Security-Policy", CSP)
        if _public_https(env):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        """A browser gets a page, a script gets JSON; neither leaks why a token was refused."""
        if "text/html" in request.headers.get("accept", ""):
            actions = sign_out_form(request) if auth.valid(request) else ""
            return page(
                "Error",
                _notice(esc(exc.detail), "critical"),
                active=_section(_route_path(request)),
                actions=actions,
                status_code=exc.status_code,
            )
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)

    def _state_unavailable(request: Request, exc: SourceError | StoreUnavailable):
        route = _route_path(request)
        detail = pipeline.redact(str(exc), secret_values(runtime.cfg))
        LOG.warning("web %s: state unavailable: %s", route, log_safe(detail))
        authenticated = auth.valid(request)
        if route.startswith("/webhooks/"):
            return JSONResponse({"error": "state store is unavailable"}, status_code=503, headers={"Retry-After": "30"})
        if route.startswith("/api/"):
            message = detail if authenticated else "state store is unavailable"
            return JSONResponse({"error": "state store is unavailable", "detail": message}, status_code=503)
        actions = sign_out_form(request) if authenticated else ""
        notice = (
            f"The state store is currently unavailable: {esc(detail)}"
            if authenticated
            else "The state store is currently unavailable."
        )
        return page(
            "State unavailable",
            _notice(notice, "critical"),
            active=_section(route),
            actions=actions,
            status_code=503,
        )

    @app.exception_handler(SourceError)
    async def source_error(request: Request, exc: SourceError):
        return _state_unavailable(request, exc)

    @app.exception_handler(StoreUnavailable)
    async def store_unavailable_error(request: Request, exc: StoreUnavailable):
        return _state_unavailable(request, exc)

    def csrf_token(request: Request) -> str:
        """The HMAC of this session's cookie: a token bound to the session, with no extra state to store."""
        session = request.cookies.get("advisory_radar_session") or ""
        return hmac.new(token.encode(), session.encode(), hashlib.sha256).hexdigest()

    def csrf_field(request: Request) -> str:
        return f'<input type="hidden" name="{CSRF_FIELD}" value="{esc(csrf_token(request))}">'

    def sign_out_form(request: Request) -> str:
        """The nav's sign-out button, present on every authenticated page."""
        return (
            f'<form method="post" action="/logout">{csrf_field(request)}<button type="submit">Sign out</button></form>'
        )

    async def require_csrf(request: Request) -> None:
        """Refuse a state-changing POST no page of ours issued.

        SameSite=Lax already keeps the cookie off a cross-site POST; this is the second lock, for a browser or
        proxy that does not apply it. The body is read once and kept on the request: a settings form's handler
        edits the body this dependency has already consumed.
        """
        if not auth.valid(request):  # the endpoint itself redirects an unauthenticated caller
            return
        try:
            raw = await _body(request, FORM_BODY_LIMIT)
        except BodyTooLarge:
            raise HTTPException(status_code=413, detail="payload too large") from None
        request.state.form_body = raw
        supplied = request.headers.get(CSRF_HEADER, "")
        if not supplied:
            form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
            supplied = (form.get(CSRF_FIELD) or [""])[0]
        # Compared as bytes: hmac.compare_digest raises TypeError on a non-ASCII str, and a form field is
        # attacker-supplied -- "%C3%A9" must be a refused token, not a 500.
        if not supplied or not hmac.compare_digest(
            csrf_token(request).encode(), supplied.encode("utf-8", "surrogatepass")
        ):
            raise HTTPException(status_code=403, detail="invalid form token; reload the page and try again")

    throttle = LoginThrottle()
    test_throttle = LoginThrottle(window=TEST_SEND_WINDOW_SECONDS, attempts=TEST_SEND_MAX, clock=clock)
    test_throttle_lock = threading.Lock()
    #: Made when the app starts, kept in memory and shown to nobody: it keys the digest a test confirmation carries
    #: (see ``confirmation_binding``). One process serves the page, as its throttles above assume.
    confirmation_key = token_bytes(32)

    def require_auth(request: Request) -> bool:
        return auth.valid(request)

    state_cache_lock = threading.Lock()
    state_cache: list[tuple[str, object, dict]] = []

    def load_state() -> dict:
        from . import core

        store = runtime.cfg.store()
        store_key = repr(store)
        token_fn = getattr(store, "version_token", None)
        token = token_fn() if callable(token_fn) else None
        if token is None:
            loaded = store.load()
            with state_cache_lock:
                state_cache.clear()
            return loaded if loaded is not None else core.new_state()
        with state_cache_lock:
            if state_cache and state_cache[0][0] == store_key and state_cache[0][1] == token:
                return state_cache[0][2]
        loaded = store.load()
        if loaded is None:
            with state_cache_lock:
                state_cache.clear()
            return core.new_state()
        token_after = token_fn() if callable(token_fn) else None
        with state_cache_lock:
            if token_after == token:
                state_cache[:] = [(store_key, token, loaded)]
            elif state_cache and state_cache[0][0] == store_key and state_cache[0][1] == token:
                state_cache.clear()
        return loaded

    probe_lock = threading.Lock()
    probe_view: list[tuple[float, dict | None, Exception | None]] = []

    def probe_state() -> tuple[dict | None, Exception | None]:
        """The state /readyz and /metrics judge: one read, shared for ``PROBE_CACHE_SECONDS``, a failed read too.

        Both are unauthenticated, and each request read and parsed the whole document, so a loop of requests -- or
        a scrape interval shorter than a pass -- re-read a state that grows with the watch list, and a broken
        store was hit once per probe. Neither answer can change inside a few seconds, so a view that old is
        enough; every authenticated page keeps its own live read. One lock covers the refresh: a caller that
        arrives while a read runs waits for it instead of starting another. Returns ``(state, None)`` or
        ``(None, the error)``; the error is returned, never re-raised, so a cached one does not grow a traceback.
        """
        with probe_lock:
            now = monotonic()
            if not probe_view or now >= probe_view[0][0]:
                from . import core

                try:
                    probe_view[:] = [(now + PROBE_CACHE_SECONDS, runtime.cfg.store().load() or core.new_state(), None)]
                except (SourceError, StoreUnavailable) as exc:
                    probe_view[:] = [(now + PROBE_CACHE_SECONDS, None, exc)]
            return probe_view[0][1], probe_view[0][2]

    @app.get("/login", response_class=HTMLResponse)
    def login_form():
        return page(
            "Sign in",
            "<div class='login'><p class='muted small'>Enter the token this instance runs with: "
            "<code>ADVISORY_RADAR_AUTH_TOKEN</code>.</p>"
            '<form method="post" action="/login"><input type="password" name="token" '
            'placeholder="auth token" aria-label="Auth token" autofocus>'
            '<button class="btn btn-primary">Sign in</button></form></div>',
            minimal=True,
        )

    @app.post("/login")
    async def login(request: Request):
        peer = request.client.host if request.client else "unknown"

        def throttled(wait: int):
            return page(
                "Too many attempts",
                _notice("Too many failed sign-in attempts. Try again shortly.", "warning"),
                minimal=True,
                status_code=429,
                headers={"Retry-After": str(wait)},
            )

        wait = throttle.refusal(peer)
        if wait is not None:
            # Refuse before reading the body: a throttled peer costs this process nothing.
            return throttled(wait)
        # parse the urlencoded body by hand: no python-multipart dependency
        try:
            raw = await _body(request, LOGIN_BODY_LIMIT)
        except BodyTooLarge:
            return PlainTextResponse("payload too large", status_code=413)
        form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
        supplied = (form.get("token") or [""])[0]
        # Re-check with a fresh timestamp now the body has arrived: the first check happened before a wait the
        # caller controls, so concurrent requests could all have passed it and then guessed.
        wait = throttle.refusal(peer)
        if wait is not None:
            return throttled(wait)
        # constant-time compare: a byte-by-byte comparison leaks how much of the token matched
        if supplied and hmac.compare_digest(supplied.encode(), token.encode()):
            throttle.succeeded(peer)
            response = RedirectResponse("/", status_code=303)
            # Secure by default: without it a browser may send a seven-day session over plaintext HTTP to the
            # same host. ADVISORY_RADAR_INSECURE_COOKIES=1 opts out, for a plain-HTTP development instance only.
            response.set_cookie(
                "advisory_radar_session",
                auth.login_cookie(),
                httponly=True,
                samesite="lax",
                secure=not _insecure_cookies(env),
                path=prefix or "/",
            )
            _drop_legacy_cookie(response)
            return response
        throttle.failed(peer)
        return page(
            "Sign in",
            "<div class='login'>"
            + _notice("Wrong token.", "critical")
            + '<form method="post" action="/login"><input type="password" name="token" '
            'aria-label="Auth token" autofocus><button class="btn btn-primary">Sign in</button></form></div>',
            minimal=True,
        )

    @app.post("/logout", dependencies=[Depends(require_csrf)])
    def logout():
        """Clear the session cookie. The token cannot be revoked, but the browser stops sending it."""
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(
            "advisory_radar_session",
            httponly=True,
            samesite="lax",
            secure=not _insecure_cookies(env),
            path=prefix or "/",
        )
        _drop_legacy_cookie(response)
        return response

    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        result = auth.read_run_result(request.query_params.get("result"), request.cookies.get("advisory_radar_session"))
        try:
            state = load_state()
        except (SourceError, StoreUnavailable) as exc:
            if result is None:
                raise
            # This page is the redirect from the pass request, and that pass failed because the state cannot be
            # read. Report the failure here rather than raising out of the redirect: the counts and last pass
            # would be guesses, so the page carries only this request's result and the read error.
            detail = pipeline.redact(str(exc), secret_values(runtime.cfg))
            return page(
                "Dashboard",
                _run_notice(result) + _notice(f"The state document cannot be read: {esc(detail)}", "critical"),
                active="/",
                actions=sign_out_form(request),
            )
        pending = state.get("pending")
        pending = [entry for entry in pending if isinstance(entry, dict)] if isinstance(pending, list) else []
        parked = state.get("parked")
        parked = [entry for entry in parked if isinstance(entry, dict)] if isinstance(parked, list) else []
        seen = state.get("seen")
        seen = seen if isinstance(seen, dict) else {}
        runs = state.get("runs")
        runs = runs if isinstance(runs, list) else []
        last = runs[-1] if runs and isinstance(runs[-1], dict) else {}
        now = int(clock())
        queued = [_queue_time(entry) for entry in pending]
        oldest = min((stamp for stamp in queued if stamp), default=0)
        undated = sum(1 for stamp in queued if not stamp)
        carry = state.get("carry")
        carried = (
            sum(len(items) for items in carry.values() if isinstance(items, list)) if isinstance(carry, dict) else 0
        )
        deferred_enrichment = _length(state.get("enrich_retry")) + _length(state.get("enrich_pending"))
        coverage = enrichment.coverage(state.get("watch"), now)
        health = state.get("source_health")
        health = health if isinstance(health, dict) else {}
        unhealthy = sum(
            1
            for source in runtime.cfg.sources
            if _source_health_state(
                health.get(str(source.get("id", ""))),
                runtime.cfg.source_intervals.get(str(source.get("id", ""))),
                now,
            )
            not in ("ok", "off")
        )
        rows = inbox_rows(state, now=now, quiet_hours=runtime.cfg.quiet_hours)
        today = _day_text(now)
        today_start = _day_start(today, "today")
        week = _day_text(now - 6 * 86400)
        week_start = _day_start(week, "week")
        undelivered_critical = held_count = parked_count = carried_count = pending_count = delivered_today = 0
        panel_week = 0
        # One pass matching _matches_inbox semantics so each tile and its /inbox link cannot disagree.
        for row in rows:
            is_open_critical = is_held = is_parked = is_carried = is_pending = is_delivered_today = False
            is_panel_week = False
            for fact in row.get("facts") or ():
                if fact.get("mention"):
                    continue
                fact_state = fact.get("state")
                if fact_state in INBOX_OPEN_STATES and fact.get("tag") == "critical":
                    is_open_critical = True
                if fact_state == "held":
                    is_held = True
                    is_pending = True
                elif fact_state == "pending":
                    is_pending = True
                elif fact_state == "parked":
                    is_parked = True
                elif fact_state == "carried":
                    is_carried = True
                elif fact_state in ("delivered", "panel"):
                    at = _epoch(fact.get("at")) if isinstance(fact.get("at"), int) else None
                    if fact_state == "panel":
                        is_panel_week = at is not None and at >= week_start
                    elif at is not None and at >= today_start:
                        is_delivered_today = True
            undelivered_critical += is_open_critical
            held_count += is_held
            parked_count += is_parked
            carried_count += is_carried
            pending_count += is_pending
            delivered_today += is_delivered_today
            panel_week += is_panel_week
        deferred = len(pending) + len(parked) + carried
        code_text, code_tone = _exit_code(last.get("code"))
        left_by_budget = _budget_deferred(last)
        when = _when(last.get("at"))
        completed = _when(last.get("finished_at"))
        successful = next(
            (run for run in reversed(runs) if isinstance(run, dict) and _number(run.get("code"), -1) == 0),
            None,
        )
        success_when = _when((successful or {}).get("finished_at")) or _when((successful or {}).get("at"))
        attempted_text = esc(when) if when else "<span class='muted'>never</span>"
        completed_text = esc(completed) if completed else "<span class='muted'>not recorded</span>"
        success_text = esc(success_when) if success_when else "<span class='muted'>none recorded</span>"
        if not when:
            pass_line = "<p class='grow'><span class='dot'></span>No pass has completed yet.</p>"
        elif code_tone == "ok" and left_by_budget is not None:
            # Exit 0 and incomplete are both true: the pass did not fail, and its time budget ran out before it
            # was done. The next pass starts with what it left.
            pass_line = (
                f"<p class='grow'><span class='dot'></span>Last pass: {esc(when)} {_badge(code_text, code_tone)} "
                f"{_badge('incomplete', 'warning')} its time budget ran out with {left_by_budget} unit(s) of work "
                "left for the next pass</p>"
            )
        elif code_tone == "ok" and deferred:
            # Exit 0 says the pass finished, not that nothing is left: the two facts stay separate.
            pass_line = (
                f"<p class='grow'><span class='dot'></span>Last pass finished {esc(when)} with "
                f"{deferred} item(s) still owed {_badge('deferred work', 'warning')}</p>"
            )
        elif code_tone == "ok":
            pass_line = (
                f"<p class='grow'><span class='dot dot-ok'></span>Last pass: {esc(when)} "
                f"{_badge(code_text, code_tone)}</p>"
            )
        else:
            pass_line = (
                f"<p class='grow'><span class='dot dot-bad'></span>Last pass: {esc(when)} "
                f"{_badge(code_text, code_tone)}</p>"
            )
        body = (
            _stats(
                [
                    ("Undelivered criticals", undelivered_critical, "/inbox?state=open&tag=critical"),
                    ("Held by quiet hours", held_count, "/inbox?state=held"),
                    ("Parked", parked_count, "/inbox?state=parked"),
                    ("Awaiting classification", carried_count, "/inbox?state=carried"),
                ]
            )
            + _run_notice(result)
            + "".join(
                _notice(
                    f"Notifier {esc(identifier)}: secret missing: {esc(reason)}. Its messages are not sent and stay "
                    "queued or parked. <a href='/config#notifiers'>Open notifiers</a>.",
                    "critical",
                )
                for identifier, reason in runtime.cfg.missing_secrets.items()
            )
            + _rule_notice(runtime.cfg, state)
            + no_scope_notice()
            + "<div class='pass'>"
            + pass_line
            + f"<p class='muted small'>attempted {attempted_text} · completed {completed_text} · "
            f"last success {success_text}</p>"
            f'<form method="post" action="/run">{csrf_field(request)}'
            "<button class='btn btn-primary'>Run a pass now</button></form>"
            "</div>"
            + "<h2>Work owed</h2>"
            + _facts(
                [
                    (
                        "Queued advisories",
                        f"{pending_count} <a class='small' href='/inbox?state=pending'>open the queue</a>",
                    ),
                    (
                        # Not "the oldest message": one entry with no clock could be older than every dated one.
                        "Oldest recorded queue time",
                        f"{esc(_age_text(now - oldest))} ago ({esc(_when(oldest))})"
                        if oldest
                        else "<span class='muted'>no queued message has a recorded time</span>",
                    ),
                    (
                        "Queued with no recorded time",
                        f"{undated} (age unknown)" if undated else "<span class='muted'>none</span>",
                    ),
                    (
                        "Deferred enrichment",
                        f"{deferred_enrichment} item(s) awaiting a retry"
                        if deferred_enrichment
                        else "<span class='muted'>none</span>",
                    ),
                    (
                        "CVE enrichment",
                        f"{coverage.measured} measured · {coverage.deferred} deferred · {coverage.failed} failed · "
                        f"{coverage.kev_only} KEV-only",
                    ),
                    *(
                        [
                            (
                                "NVD API key",
                                f"{_badge('rejected', 'warning')} NVD refused it when last asked: check "
                                "<code>nvd_api_key</code>. Scores only NVD has stay unmeasured.",
                            )
                        ]
                        if state.get("nvd_key_rejected") is True and runtime.cfg.nvd_api_key
                        else []
                    ),
                    (
                        "Oldest outstanding enrichment",
                        f"{esc(_age_text(coverage.oldest_age))}"
                        if coverage.oldest_age is not None
                        else "<span class='muted'>none outstanding</span>",
                    ),
                    (
                        "Sources not healthy",
                        f"{unhealthy} <a class='small' href='/sources?state=unhealthy'>review sources</a>"
                        if unhealthy
                        else "<span class='muted'>none</span>",
                    ),
                    (
                        # A calendar day, so the count and its link agree exactly: the inbox turns ``since``
                        # into that day's UTC midnight, and a rolling cutoff could not be expressed there.
                        "Delivered today (UTC)",
                        f"{delivered_today} <a class='small' "
                        f"href='/inbox?state=delivered&amp;since={esc(today)}'>open the inbox</a>",
                    ),
                    (
                        "Identifiers of warnings kept in the panel without a message, last 7 days (UTC)",
                        f"{panel_week} <a class='small' "
                        f"href='/inbox?state=panel&amp;since={esc(week)}'>open the list</a>",
                    ),
                    ("Total identifiers", f"{len(seen)} <a class='small' href='/alerts'>open alerts</a>"),
                ]
            )
            + "<p class='muted small'>Each count links to the filtered view it describes. Delivery is "
            "transport, not remediation. A pass that exited 0 while work is outstanding says 'deferred "
            "work', because finishing is not the same as having nothing left.</p>"
            + "<p class='muted small'>CVE enrichment counts the watched CVEs by how their lookups stand. KEV-only ones "
            "were named by a message but never measured: they are checked against the KEV catalogue on every pass "
            "and measured a few per pass, one source in turn. A CVE stays watched for "
            f"{core.REEVAL_WINDOW // core.DAY} days after its message, and for up to "
            f"{enrichment.EXTENDED_WINDOW // core.DAY} days while its enrichment is outstanding.</p>"
        )
        return page("Dashboard", body, active="/", actions=sign_out_form(request))

    @app.post("/run", dependencies=[Depends(require_csrf)])
    def run_now(request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        code = run_pass(lock_blocking=False) if run_pass is not None else -1
        token = auth.run_result(code, request.cookies.get("advisory_radar_session") or "")
        return RedirectResponse(f"/?result={token}", status_code=303)

    @app.get("/alerts", response_class=HTMLResponse)
    def alerts(request: Request):
        """The seen identifiers, filtered and paged from the URL alone, so a reload or a shared link keeps them."""
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        state = load_state()
        seen = state.get("seen")
        seen = seen if isinstance(seen, dict) else {}
        filters = {key: (request.query_params.get(key) or "").strip() for key in ALERT_FILTERS}
        since = _day_start(filters["since"], "since") if filters["since"] else None
        until = _day_start(filters["until"], "until") + 86400 if filters["until"] else None
        # ``cursor`` wins when both are present: the links never produce both, and a hand-written URL that
        # does still gets a page rather than an error.
        cursor = _cursor_decode(request.query_params["cursor"]) if request.query_params.get("cursor") else None
        before = _cursor_decode(request.query_params["before"]) if request.query_params.get("before") else None
        deliveries = state.get("deliveries")
        deliveries = deliveries if isinstance(deliveries, dict) else {}
        held = inventory_view()

        def resolved(record: dict) -> dict:
            """The snapshot a seen record points at; the record's own time and outcome stay authoritative.

            A record written before the delivery table has no ``delivery`` key and is rendered as it is.
            """
            reference = record.get("delivery")
            snapshot = deliveries.get(reference) if isinstance(reference, str) else None
            if not isinstance(snapshot, dict):
                return record
            return {**snapshot, "at": record.get("at"), "outcome": record.get("outcome")}

        rows = []
        for identifier, record in seen.items():
            if not isinstance(record, dict):
                continue
            view = resolved(record)
            if _matches_seen(identifier, view, filters, since, until):
                wanted = filters["inventory"]
                if wanted and not held.matches(state, _evidence_ids(identifier, view), wanted):
                    continue  # confirmed applicability is a separate filter from the text ones above
                rows.append((_position(identifier, view), view))
        window, previous, following = _alert_page(rows, cursor, before)

        def link(**overrides: str) -> str:
            """This page's filters plus one pagination position; empties never reach the URL."""
            params = {key: value for key, value in filters.items() if value}
            params.update({key: value for key, value in overrides.items() if value})
            return "/alerts" + (f"?{urllib.parse.urlencode(sorted(params.items()))}" if params else "")

        def option(value: str, current: str) -> str:
            selected = " selected" if value == current else ""
            return f"<option value='{esc(value)}'{selected}>{esc(value or 'any')}</option>"

        outcome_values = SEEN_OUTCOMES
        if filters["outcome"] and filters["outcome"] not in SEEN_OUTCOMES:
            outcome_values = (*SEEN_OUTCOMES, filters["outcome"])
        inventory_options = "".join(option(value, filters["inventory"]) for value in ("", *applicability.STATUSES))
        inventory_select = (
            f"<label>Inventory<select name='inventory'>{inventory_options}</select></label>" if held.active else ""
        )
        filter_form = (
            "<form class='toolbar' method='get' action='/alerts'>"
            f"<label>Tag<select name='tag'>{''.join(option(value, filters['tag']) for value in ('', *TAGS))}"
            "</select></label>"
            f"<label>Source id<input type='text' name='source' value='{esc(filters['source'])}'></label>"
            f"<label>Outcome<select name='outcome'>"
            f"{''.join(option(value, filters['outcome']) for value in ('', *outcome_values))}</select></label>"
            f"{inventory_select}"
            f"<label>Text<input type='text' name='q' value='{esc(filters['q'])}'></label>"
            f"<label>Since<input type='date' name='since' value='{esc(filters['since'])}'></label>"
            f"<label>Until<input type='date' name='until' value='{esc(filters['until'])}'></label>"
            "<div class='toolbar-actions'><button class='btn btn-primary'>Filter</button>"
            "<a class='btn btn-quiet' href='/alerts'>Reset</a></div></form>"
        )
        table_rows = []
        for (_, identifier), record in window:
            path = _advisory_token(identifier)
            tag = _field(record.get("tag"))
            outcome = _field(record.get("outcome"))
            source_id = _field(record.get("source_id"))
            title = _field(record.get("title"))
            tone = {"delivered": " dot-ok", "dropped": " dot-bad"}.get(outcome, "")
            table_rows.append(
                f"<tr><td><a href='/advisories/{esc(path)}'>{esc(identifier)}</a></td>"
                f"<td>{_badge(tag, tag) if tag else "<span class='muted'>—</span>"}</td>"
                f"<td>{esc(source_id) if source_id else "<span class='muted'>—</span>"}</td>"
                f"<td>{_short(title) if title else '—'}</td>"
                f"<td><span class='dot{tone}'></span>{esc(outcome)}</td>"
                f"<td class='muted nowrap'>{esc(_when(record.get('at')))}</td></tr>"
            )
        if table_rows:
            table = (
                "<div class='scroll'><table><tr><th scope='col'>ID</th><th scope='col'>Tag</th>"
                "<th scope='col'>Source id</th><th scope='col'>Title</th><th scope='col'>Outcome</th>"
                "<th scope='col'>Recorded (UTC)</th></tr>" + "".join(table_rows) + "</table></div>"
            )
        elif any(filters.values()):
            table = _empty("No records match these filters.", "<a href='/alerts'>Clear the filters</a>")
        else:
            table = _empty("No advisory has been recorded yet: the first pass fills this list.")
        pager = []
        if previous is not None:
            pager.append(f"<a class='btn' href='{esc(link(before=_cursor_encode(*previous)))}'>← Newer</a>")
        if following is not None:
            pager.append(f"<a class='btn' href='{esc(link(cursor=_cursor_encode(*following)))}'>Older →</a>")
        body = (
            filter_form + f"<p class='muted small'>{len(rows)} matching record(s). A dash means the record carries no "
            "value for that column: one written before the delivery snapshot has no tag, source id or title, "
            "and neither does one whose snapshot moved to an archive file after two years. A source filter matches "
            "only the configured source id, never the advisory heading.</p>" + table
        )
        if pager:
            body += f"<nav class='pager' aria-label='Pages'>{''.join(pager)}</nav>"
        elif cursor is not None or before is not None:
            body += _empty(
                f"No records on this page. <a href='{esc(link())}'>Newest alerts</a>.",
            )
        from . import core

        # Escalations and Adobe bulletins never appear as seen rows: the first is a later notification about an
        # advisory already listed, the second has no first-seen record at all. Showing their events beside the
        # table is what lets the general history discover them after the queue entry is gone.
        recent = [
            (event_id, event)
            for event_id, event in core.delivery_events(state)
            if _field(event.get("kind")) in {"escalation", "adobe", "adobe-kev", "summary"}
        ][:20]
        if recent:
            body += (
                "<h2>Recent notifications</h2>"
                "<p class='muted small'>Escalation, Adobe and daily summary delivery events, newest first, independent "
                "of the filters above. The first-seen record keeps its own row; these events are added beside it and "
                "never overwrite it.</p>" + _events_table(recent)
            )
        return page("Alerts", body, active="/alerts", actions=sign_out_form(request))

    @app.get("/inbox", response_class=HTMLResponse)
    def inbox(request: Request):
        """Every advisory the state holds, in one work list: queue, held, carried, parked and history.

        Filters live in the URL and pagination is keyset, so a reload or a shared link keeps both. Transport
        state is shown apart from remediation: this version does not track whether a vulnerability was fixed,
        so "accepted by a channel" is never rendered as a fix.
        """
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        state = load_state()
        filters = {key: (request.query_params.get(key) or "").strip() for key in INBOX_FILTERS}
        since = _day_start(filters["since"], "since") if filters["since"] else None
        until = _day_start(filters["until"], "until") + 86400 if filters["until"] else None
        cursor = _cursor_decode(request.query_params["cursor"]) if request.query_params.get("cursor") else None
        before = _cursor_decode(request.query_params["before"]) if request.query_params.get("before") else None
        now = int(clock())
        rows = inbox_rows(state, now=now, quiet_hours=runtime.cfg.quiet_hours)
        # Only an identifier the advisory page can resolve is linked: a carried item's other ids have no
        # record yet, and a link to a 404 is worse than the identifier as text.
        detail_ids = {row["identifier"] for row in rows if row.get("detail")}
        matched = [((row["at"], row["identifier"]), row) for row in rows if _matches_inbox(row, filters, since, until)]
        window, previous, following = _alert_page(matched, cursor, before)

        def link(**overrides: str) -> str:
            """This page's filters plus one pagination position; empties never reach the URL."""
            params = {key: value for key, value in filters.items() if value}
            params.update({key: value for key, value in overrides.items() if value})
            return "/inbox" + (f"?{urllib.parse.urlencode(sorted(params.items()))}" if params else "")

        def option(value: str, current: str) -> str:
            selected = " selected" if value == current else ""
            return f"<option value='{esc(value)}'{selected}>{esc(value or 'any')}</option>"

        filter_form = (
            "<form class='toolbar' method='get' action='/inbox'>"
            "<label>State<select name='state'>"
            f"{''.join(option(value, filters['state']) for value in ('', 'open', *INBOX_STATES))}</select></label>"
            f"<label>Tag<select name='tag'>{''.join(option(value, filters['tag']) for value in ('', *TAGS))}"
            "</select></label>"
            f"<label>Source id<input type='text' name='source' value='{esc(filters['source'])}'></label>"
            f"<label>Text<input type='text' name='q' value='{esc(filters['q'])}'></label>"
            f"<label>Since<input type='date' name='since' value='{esc(filters['since'])}'></label>"
            f"<label>Until<input type='date' name='until' value='{esc(filters['until'])}'></label>"
            "<div class='toolbar-actions'><button class='btn btn-primary'>Filter</button>"
            "<a class='btn btn-quiet' href='/inbox'>Reset</a></div></form>"
        )

        def row_html(row: Mapping) -> str:
            identifier = _field(row.get("identifier"))
            state_name = _field(row.get("state")) or "unknown"
            tag = _field(row.get("tag"))
            title = _field(row.get("title"))
            if row.get("detail"):
                advisory = f"<a href='/advisories/{esc(_advisory_token(identifier))}'>{esc(identifier)}</a>"
            else:
                advisory = _external_link(row.get("link"), identifier) if row.get("link") else esc(identifier)
            aliases = [alias for alias in row.get("aliases") or () if isinstance(alias, str)]
            related = ""
            if aliases:
                shown = ", ".join(
                    f"<a href='/advisories/{esc(_advisory_token(alias))}'>{esc(alias)}</a>"
                    if alias in detail_ids
                    else esc(alias)
                    for alias in aliases
                )
                more_count = max(0, _number(row.get("alias_count"), 0) - len(aliases))
                more = f" +{more_count}" if more_count else ""
                related = f"<br><span class='muted small'>Related: {shown}{more}</span>"
            also = _inbox_also(row)
            sources = ", ".join(esc(source) for source in row.get("sources") or ()) or "<span class='muted'>—</span>"
            age = (
                f" <span class='muted small'>({_age_text(now - _number(row.get('at'), 0))})</span>"
                if row.get("at")
                else " <span class='muted small'>(age unknown)</span>"
            )
            title_cell = (
                _external_link(row.get("link"), title)
                if title and row.get("link")
                else (esc(title) if title else "<span class='muted'>—</span>")
            )
            if estimate := _estimate(state, identifier):
                title_cell += f"<br><span class='muted small'>{_ESTIMATE}: {estimate}</span>"
            return (
                f"<tr><td class='nowrap'>{advisory}{related}{also}</td>"
                f"<td>{_badge(state_name, _inbox_tone(state_name))}<br>"
                f"<span class='muted small'>{esc(_transport_text(row))}</span></td>"
                f"<td>{_badge(tag, tag) if tag else "<span class='muted'>—</span>"}</td>"
                f"<td class='mono small nowrap'>{sources}</td>"
                f"<td>{title_cell}</td>"
                f"<td class='muted small'>not tracked</td>"
                f"<td class='muted nowrap'>{esc(_when(row.get('at')) or 'unknown')}{age}</td></tr>"
            )

        if window:
            table = (
                "<div class='scroll'><table><tr><th scope='col'>Advisory</th><th scope='col'>Transport</th>"
                "<th scope='col'>Tag</th><th scope='col'>Sources</th><th scope='col'>Title</th>"
                "<th scope='col'>Remediation</th><th scope='col'>Since (UTC)</th></tr>"
                + "".join(row_html(row) for _, row in window)
                + "</table></div>"
            )
        elif any(filters.values()):
            table = _empty("No advisory matches these filters.", "<a href='/inbox'>Clear the filters</a>")
        else:
            table = _empty("No advisory is recorded yet: the first pass fills this queue.")
        pager = []
        if previous is not None:
            pager.append(f"<a class='btn' href='{esc(link(before=_cursor_encode(*previous)))}'>← Newer</a>")
        if following is not None:
            pager.append(f"<a class='btn' href='{esc(link(cursor=_cursor_encode(*following)))}'>Older →</a>")
        body = (
            filter_form
            + f"<p class='muted small'>{len(matched)} advisory record(s). One row per identifier: identifiers "
            "named by the same message are listed as related, never merged, because the state records "
            "co-occurrence rather than an alias map. Transport is delivery, not remediation: this version "
            "does not track whether a vulnerability was fixed, so an accepted message never means safe.</p>" + table
        )
        if pager:
            body += f"<nav class='pager' aria-label='Pages'>{''.join(pager)}</nav>"
        elif cursor is not None or before is not None:
            body += _empty(f"No records on this page. <a href='{esc(link())}'>Newest rows</a>.")
        return page("Inbox", body, active="/inbox", actions=sign_out_form(request))

    @app.get("/advisories/{token}", response_class=HTMLResponse)
    def advisory_page(token: str, request: Request):
        """One advisory, from the message that owns the identifier (see ``core.owner_of``)."""
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        from . import core

        identifier = _advisory_identifier(token)
        state = load_state()
        events = core.delivery_events(state, identifier)
        # The same ownership projection the inbox row was built from, read-only: a live owning message is
        # the actionable fact (an escalation about an already-delivered CVE opens as the escalation, with the
        # delivered history listed below it); otherwise the seen record is the identifier's history, and only
        # then does the legacy claim rule decide between older entries.
        owner = core.owner_of(state, identifier)
        if owner is not None:
            label, record = owner
            if label == "seen":
                deliveries = state.get("deliveries")
                reference = record.get("delivery")
                snapshot = (
                    deliveries.get(reference) if isinstance(deliveries, dict) and isinstance(reference, str) else None
                )
                unsent = core.unsent_note(state, identifier)
                evidence = inventory_view().row(state, _evidence_ids(identifier, record, snapshot))
                body = _seen_advisory(
                    record,
                    snapshot if isinstance(snapshot, dict) else None,
                    events,
                    evidence,
                    _measured_values(state, _cves_of(identifier, snapshot, unsent)),
                    unsent,
                    identifier,
                )
            else:
                body = _queued_advisory(
                    label,
                    record,
                    events,
                    inventory_view().row(state, _evidence_ids(identifier, record)),
                    _measured_values(state, _cves_of(identifier, record)),
                )
            return page(f"Advisory {identifier}", body, active="/alerts", actions=sign_out_form(request))
        if events:
            # An Adobe bulletin is recorded only as its delivery event: it never had a seen record, so the
            # event list is the whole history and the page must not answer 404 after its queue entry left.
            body = _event_advisory(identifier, events)
            return page(f"Advisory {identifier}", body, active="/alerts", actions=sign_out_form(request))
        # The detail is display text and a JSON encoder cannot write a raw surrogate, so it is escaped here;
        # the identifier itself was already compared exactly above.
        raise HTTPException(status_code=404, detail=f"no advisory {_response_text(identifier)} is recorded")

    def inventory_view() -> _InventoryView:
        """The stored inventory for one request, loaded once; an unreadable one carries its reason, not silence."""
        cfg = runtime.cfg
        try:
            stored, problem = inventory.load(inventory.inventory_path(cfg.state_path)), ""
        except inventory.InventoryError as exc:
            stored, problem = None, str(exc)
        return _InventoryView(stored, problem, int(clock()), cfg.inventory_max_age_days)

    def inventory_page(request: Request, *, status: int = 200, notice: str = ""):
        try:
            drop = load_state().get("inventory_drop")
        except (SourceError, StoreUnavailable):
            drop = None  # the page is still the way to replace an inventory while the store is unreadable
        body = _inventory_body(
            inventory_view(),
            runtime.cfg.inventory_dir,
            drop,
            csrf_token(request),
            notice,
            inventory_mode=runtime.cfg.inventory_mode,
        )
        return page("Inventory", body, active="/inventory", actions=sign_out_form(request), status_code=status)

    @app.get("/inventory", response_class=HTMLResponse)
    def inventory_get(request: Request):
        """What is imported, with its provenance, and the form that replaces it."""
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        done = request.query_params.get("imported") == "1"
        notice = (
            _notice("<strong>Imported.</strong> The inventory below replaced the previous one.", "ok") if done else ""
        )
        return inventory_page(request, notice=notice)

    async def require_upload(request: Request) -> None:
        """Refuse an inventory upload in the order that costs least: session, size, framing, then the form token.

        ``require_csrf`` cannot serve here: its body is a 64 KiB urlencoded form, and the token of this form is a
        part of the multipart body. The body is read once, bounded while it streams, and kept on the request.
        """
        if not auth.valid(request):  # the endpoint itself redirects an unauthenticated caller
            return
        try:
            raw = await _body(request, MAX_INVENTORY_UPLOAD_BYTES)
        except BodyTooLarge:
            raise HTTPException(status_code=413, detail="the upload is too large") from None
        try:
            supplied, filename, content = parse_upload(raw, request.headers.get("content-type", ""))
        except UploadRefused as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        sent = request.headers.get(CSRF_HEADER, "").encode("utf-8", "surrogatepass") or supplied
        if not sent or not hmac.compare_digest(csrf_token(request).encode(), sent):
            raise HTTPException(status_code=403, detail="invalid form token; reload the page and try again")
        request.state.upload = (filename, content)

    @app.post("/inventory/upload", dependencies=[Depends(require_upload)])
    def inventory_upload(request: Request):
        """Import the uploaded file as the inventory, or refuse it whole and keep the current one."""
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        filename, content = request.state.upload
        try:
            document = inventory.parse(content, name=filename, now=int(clock()), origin="upload")
        except inventory.InventoryError as exc:
            # The message names a limit or a field, never the offending value; it is escaped all the same.
            refusal = _notice(
                f"<strong>Not imported.</strong> {esc(exc)}. The current inventory is unchanged.", "critical"
            )
            return inventory_page(request, status=400, notice=refusal)
        try:
            inventory.save(inventory.inventory_path(runtime.cfg.state_path), document)
        except OSError as exc:
            # RedactFilter removes exc_info, so the class and redacted reason go in the message itself.
            text = log_safe(pipeline.redact(str(exc), secret_values(runtime.cfg)))
            reason = f"{type(exc).__name__}: {text}" if text else type(exc).__name__
            LOG.error("the inventory could not be stored: %s", reason)
            failed = _notice("<strong>Not imported.</strong> The inventory could not be stored.", "critical")
            return inventory_page(request, status=500, notice=failed)
        return RedirectResponse("/inventory?imported=1", status_code=303)

    @app.get("/parked", response_class=HTMLResponse)
    def parked_page(request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        state = load_state()
        parked = _parked_queue(state)
        listed = sum(isinstance(entry, dict) for entry in parked)
        if listed:
            csrf = csrf_field(request)
            digest = _parked_digest(parked)
            body = (
                "<p class='muted'>Delivery kept failing for these messages, so they wait here for a decision. "
                "Release returns a message to the delivery queue, where the next run retries it; a channel that "
                "already accepted it is not sent it again. Drop discards a message: it is not delivered and nothing "
                "is remediated.</p>"
                + _parked_table(state, csrf)
                + f"<p class='muted'>Release all returns {_parked_count(listed)} to the delivery queue in one step. "
                "Drop all shows what it would discard first, and discards only after you confirm.</p>"
                # Both bulk forms name the queue this page listed: the action refuses, and changes nothing, when the
                # queue is no longer that one (see ``parked_bulk``).
                + '<div class="bulk">'
                + _parked_bulk_form("/parked/release", csrf, digest, f"Release all ({listed})")
                + _parked_bulk_form("/parked/drop", csrf, digest, f"Drop all ({listed})", "btn btn-danger")
                + "</div>"
            )
        else:
            body = _empty("Nothing is parked: no message is waiting for a decision.")
        return page("Parked messages", body, active="/parked", actions=sign_out_form(request))

    def parked_decision(index: int, release: bool, request: Request):
        """Release or drop one parked message under the state lock; a stale row is a 404.

        The bulk routes block on the lock, as they always have. A per-row action answers 409 instead: an
        operator who clicked one row should not be left waiting for a whole pass to finish. The hidden token
        the row carried is checked under the lock, so a message that moved into that position is not touched.
        """
        from . import core

        expected = first(form_body(request), "token")
        if not re.fullmatch(r"[0-9a-f]{16}", expected):
            # Fail closed: a form without the row token is not a row this page offered, so there is no
            # message it could be asking about.
            raise HTTPException(status_code=400, detail="missing or malformed row token; reload the parked queue")
        store = runtime.cfg.store()
        try:
            with store.lock(blocking=False):
                changed = core.manage_parked_entry(store, index, release, now=int(time.time()), expected=expected)
        except LockBusy:
            return page(
                "Busy",
                "<p>A pass holds the state lock, so the queue was not changed. Try again shortly.</p>"
                "<p><a href='/parked'>Back to the parked queue</a></p>",
                active="/parked",
                actions=sign_out_form(request),
                status_code=409,
            )
        if not changed:
            raise HTTPException(
                status_code=404, detail=f"no parked message at position {index}; reload the parked queue"
            )
        return RedirectResponse("/parked", status_code=303)

    @app.post("/parked/{index}/release", dependencies=[Depends(require_csrf)])
    def parked_release_one(index: int, request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        return parked_decision(index, release=True, request=request)

    @app.post("/parked/{index}/drop", dependencies=[Depends(require_csrf)])
    def parked_drop_one(index: int, request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        return parked_decision(index, release=False, request=request)

    def queue_changed(request: Request):
        """The answer when a bulk form names a queue other than the current one: 409, and nothing was written."""
        return page(
            "Not changed",
            "<p>The parked queue is not the one this page listed, so nothing was changed. "
            "Review the queue again before you decide.</p>"
            "<p><a href='/parked'>Back to the parked queue</a></p>",
            active="/parked",
            actions=sign_out_form(request),
            status_code=409,
        )

    def parked_bulk(release: bool, request: Request):
        """Release or drop the whole parked queue, but only the queue the form's page listed.

        The form carries a digest of the messages it showed. It is compared under the state lock against the
        queue that is about to change, so a message parked after the page was rendered is never released or dropped
        unseen: the answer is 409 and nothing is written. A form with no digest (an older tab, a script) names no
        queue and is refused the same way, never read as "whatever is queued now". The bulk routes block on the
        lock, as they always have.
        """
        from . import core

        expected = first(form_body(request), "digest")
        if re.fullmatch(r"[0-9a-f]{16}", expected):
            store = runtime.cfg.store()
            with store.lock():
                status = core.manage_parked(store, release=release, now=int(time.time()), expected=expected)
            if status != PARKED_QUEUE_CHANGED:
                return RedirectResponse("/parked", status_code=303)
        return queue_changed(request)

    @app.post("/parked/release", dependencies=[Depends(require_csrf)])
    def parked_release(request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        return parked_bulk(release=True, request=request)

    @app.post("/parked/drop", dependencies=[Depends(require_csrf)])
    def parked_drop(request: Request):
        """Show what "Drop all" would discard, and change nothing: the form on that page confirms the drop.

        The queue is read here, not locked, so this answer is a preview. The digest it checks is handed on to
        ``/parked/drop/confirm``, which compares it under the state lock, so a queue that moves while the
        operator reads is refused there.
        """
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        state = load_state()
        parked = _parked_queue(state)
        digest = _parked_digest(parked)
        if first(form_body(request), "digest") != digest:
            return queue_changed(request)
        listed = sum(isinstance(entry, dict) for entry in parked)
        if not listed:
            # Nothing is parked, so there is nothing to confirm (the old single-step drop also ended here).
            return RedirectResponse("/parked", status_code=303)
        count = _parked_count(listed)
        effect = "none of them is delivered" if listed != 1 else "it is not delivered"
        body = (
            _notice(f"{count} will be discarded; {effect} and nothing is remediated.", "critical")
            + _parked_table(state)
            + '<div class="bulk">'
            + _parked_bulk_form("/parked/drop/confirm", csrf_field(request), digest, f"Drop {count}", "btn btn-danger")
            + "<a class='btn' href='/parked'>Cancel</a></div>"
        )
        return page("Drop parked messages", body, active="/parked", actions=sign_out_form(request))

    @app.post("/parked/drop/confirm", dependencies=[Depends(require_csrf)])
    def parked_drop_confirm(request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        return parked_bulk(release=False, request=request)

    # --- the settings overlay: /config and the POSTs that write and apply it ---------------------

    def form_body(request: Request) -> dict[str, list[str]]:
        """The urlencoded body the CSRF dependency already read; no python-multipart dependency."""
        raw = getattr(request.state, "form_body", b"")
        return urllib.parse.parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)

    def first(form: dict[str, list[str]], name: str) -> str:
        return _form_value(form, name)

    def submitted_revision(form: dict[str, list[str]]) -> int | None:
        """The overlay revision a form was rendered from, or ``None`` for a form emitted before the field.

        ``None`` keeps the old unconditional write for a page loaded before this version; a field that is
        present but is not a revision number is the caller's bad request, never a silent ``None``.
        """
        if "revision" not in form:
            return None
        value = first(form, "revision").strip()
        if not value.isdigit():
            raise ValueError(value)
        return int(value)

    def saved_overlay() -> tuple[dict, int]:
        """The overlay as saved and its revision.

        An unreadable file counts as revision 0: the save that follows replaces it, and the page shows the
        error. Both come from one read, and the revision is what a form submits so that
        :func:`save_settings` can refuse a write from a page another process has since replaced.
        """
        if runtime.overlay_path is None:
            return {}, 0
        try:
            stored = load_settings_document(runtime.overlay_path)
            return dict(stored["settings"]), int(stored["revision"])
        except ConfigError:
            return dict(runtime.overlay["settings"]), 0

    def form_fingerprint(document: dict) -> str:
        """A stable hash of the configuration a form was rendered from.

        The saved revision alone is not enough: deleting the overlay resets the counter, and a YAML edit does
        not move it, so a form issued before either would pass a revision check and rewrite rows it never saw.
        """
        canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def stale_form(request: Request, form: dict, document: dict, revision: int | None = None):
        """Refuse a form rendered against a different configuration.

        A second tab would rewrite the whole section from its own rows: the fingerprint it carries covers both
        the saved overlay and the YAML the rows came from, so any change is a refusal rather than a silent loss.
        This is the broader check -- it also catches a YAML edit, which moves no overlay revision; the revision
        the form carries is the cross-process guarantee, enforced where the write happens. A caller that writes
        nothing and draws the form again passes the ``revision`` it read, and a form that carries another one is
        refused too.
        """
        moved = revision is not None and "revision" in form and first(form, "revision").strip() != str(revision)
        if first(form, "fingerprint") == form_fingerprint(document) and not moved:
            return None
        return page(
            "Not saved",
            "<p>The configuration changed since this page was loaded. Reload "
            "<a href='/config'>the configuration page</a> and make the change again.</p>",
            active="/config",
            actions=sign_out_form(request),
            status_code=409,
        )

    def form_document(overlay: dict) -> tuple[dict, str]:
        """The document the forms edit: the saved overlay merged over the YAML.

        Not ``runtime.document``: a revision saved while a pass held the lock has not been applied yet, and
        editing another section from the live snapshot would silently drop it. Falls back to the live
        document, with the reason, when the saved overlay cannot be merged.
        """
        if runtime.config_path is None:
            return runtime.document, ""
        try:
            return load_document(runtime.config_path, settings=overlay), ""
        except ConfigError as exc:
            return runtime.document, esc(str(exc))

    def applied_settings() -> dict:
        try:
            value = load_state().get("settings")
        except (SourceError, StoreUnavailable):
            return {}
        return value if isinstance(value, dict) else {}

    def notifier_notes(entry: dict) -> str:
        """What a notifier carries, for display: a reference by name, never a credential."""
        notes = []
        for key in SECRET_KEYS:
            if key not in entry:
                continue
            if entry[key] == STORED_SECRET_MARKER:
                notes.append(f"{key}=stored secret")
                continue
            if key in NOTIFIER_REFERENCE_KEYS:
                # A reference is rendered in its own editable field; a literal value stays hidden, as every
                # other credential position does.
                if not is_reference(entry[key]):
                    notes.append(f"{key} set (not shown)")
                continue
            notes.append(f"{key}={entry[key]}" if is_reference(entry[key]) else f"{key} set (not shown)")
        if "headers" in entry:
            notes.append("headers set in the YAML (not shown)")
        return esc(", ".join(notes))

    def notifier_spec(entry: dict) -> NotifierSpec | None:
        """The catalogue entry for a configured notifier, or None for a type the catalogue does not know."""
        kind = entry.get("type")
        return NOTIFIER_SPECS.get(kind) if isinstance(kind, str) else None

    def panel_notifier_ids(entries: object) -> set[str]:
        """The ids of the notifiers only the overlay defines: the page may store their credentials and remove them.

        Read from the YAML itself, because the merged list does not say who owns an entry. A file that cannot be
        read gives no id, so nothing is offered.
        """
        if runtime.config_path is None:
            return set()
        try:
            defined = load_document(runtime.config_path).get("notifiers")
        except ConfigError:
            return set()
        owned = [entry.get("id") for entry in (defined if isinstance(defined, list) else []) if isinstance(entry, dict)]
        return {
            entry["id"]
            for entry in (entries if isinstance(entries, list) else [])
            if isinstance(entry, dict) and isinstance(entry.get("id"), str) and entry["id"] not in owned
        }

    def typed_secret_refusal(request: Request) -> str:
        """Why this request may not carry a typed credential, or "" when it may. Judged when drawing and when saving."""
        instead = "Use a ${NAME} or ${NAME_FILE} reference instead."
        if not secrets_store.enabled(runtime.environment):
            return f"Typing a credential on this page is switched off by {secrets_store.SWITCH_VARIABLE}. {instead}"
        if not _browser_connection_is_private(request, env):
            return (
                "A credential can be typed on this page only over HTTPS or on localhost, because this connection "
                f"would send it in clear text. {instead}"
            )
        return ""

    def credential_fields(
        entry: dict, spec: NotifierSpec, record: Mapping | None, draft: Mapping[str, str] | None, *, typed: bool
    ) -> str:
        """The credentials of a notifier only the overlay defines: what is set, an input, and a way to remove it.

        Without ``typed`` there is no input, but a stored value can still be removed. A webhook's ``secret`` keeps
        its reference field then (see ``notifier_row_references``).
        """
        identifier, parts, enabled = entry["id"], [], secrets_store.enabled(runtime.environment)
        for key in spec.secret_keys:
            value = entry.get(key)
            stored = value == STORED_SECRET_MARKER
            if not typed and not stored:
                continue
            if stored:
                day = _day_text(record["set_at"]) if record and key in record["values"] else ""
                status = f"stored on {day}" if day else "stored value missing" if enabled else "stored, switched off"
            else:
                status = str(value) if is_reference(value) else "not set"
            box = f"remove-secret:{identifier}:{key}"
            remove = (
                f"<label class='check'><input type='checkbox' name='{esc(box)}' value='1'"
                f"{' checked' if draft and box in draft else ''} aria-label='Remove {esc(key)} of {esc(identifier)}'>"
                f"remove {esc(key)}</label>"
                if value is not None
                else ""
            )
            name = f"{esc(key)} <span class='small'>({esc(status)})</span>"
            field = (
                f"<label>{name}{_credential_input(f'field:{identifier}:{key}', f'{key} for {identifier}')}</label>"
                if typed
                else f"<span class='muted small'>{name}</span>"
            )
            if typed and key in notifier_row_references(spec):
                # An empty field means keep here and clear in the reference field: the save must know which one it was.
                field += f"<input type='hidden' name='typed:{esc(identifier)}:{esc(key)}' value='1'>"
            parts.append(f"<div>{field}{remove}</div>")
        return " ".join(parts)

    def notifier_form_entries(
        entries,
        running: Mapping[str, tuple[Notifier, dict]] | None = None,
        draft: Mapping[str, str] | None = None,
        *,
        typed: bool = False,
    ) -> str:
        """One block per configured notifier: enabled, the keys its type reads, and its secret reference.

        ``running`` is what runs now, by id (see :func:`running_notifiers`); an enabled row it does not run as the row
        is saved is marked, because a test message would not reach it: the id is not running, or its notifier was
        built from an entry that has been edited or saved since. ``None`` (a runtime with no configuration file)
        marks nothing. ``draft`` is the refused submission of this very form: every row shows what was typed in it,
        the way the save would have read it (a box missing from the submission is unchecked), and a reference field
        gets only a whole reference back. ``typed`` says whether this request may carry a typed credential.
        """
        rows = []
        stored = runtime.stored_secrets()
        panel = panel_notifier_ids(entries)
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
                continue
            identifier = entry["id"]
            typing = typed and "$" not in identifier  # see ``COMPOSED_ID_REFUSAL``
            spec = notifier_spec(entry)
            missing = missing_secret(entry, stored)
            enabled = enabled_flag(entry, runtime.environment) if draft is None else f"enabled:{identifier}" in draft
            checked = " checked" if enabled else ""
            # Only the keys the type reads are rendered, but every one of them, not only those the entry already
            # carries: a defaulted value must be settable, and a value cleared in one save must be settable
            # again in the next. A key the type does not read is not the form's to change, so it stays as written.
            fields = " ".join(
                f"<label>{key}<input type='text' name='field:{esc(identifier)}:{key}' "
                f"value='{esc(shown)}' "
                f"aria-label='{esc(key)} for {esc(identifier)}'></label>"
                for key in (notifier_form_keys(spec) if spec else ())
                for shown in [
                    _notifier_field_text(entry.get(key, ""))
                    if draft is None
                    else draft.get(f"field:{identifier}:{key}", "")
                ]
            )
            # A credential position is shown only when it is a reference: echoing a literal value into the page
            # would publish the secret the field exists to keep out of the configuration file.
            references = " ".join(
                f"<label>{key} reference<input type='text' name='field:{esc(identifier)}:{key}' "
                f"value='{esc(shown) if is_reference(shown) else ''}' "
                f"placeholder='${{NAME}}' aria-label='{esc(key)} reference for {esc(identifier)}'></label>"
                for key in (notifier_row_references(spec) if spec else ())
                if identifier not in panel or not (typing or entry.get(key) == STORED_SECRET_MARKER)
                for shown in [entry.get(key, "") if draft is None else draft.get(f"field:{identifier}:{key}", "")]
            )
            if spec and identifier in panel:
                references += credential_fields(entry, spec, stored.records.get(identifier), draft, typed=typing)
            unknown = "" if spec else "a type outside the catalogue: only its enabled flag can be changed here"
            note = "; ".join(part for part in (notifier_notes(entry), esc(unknown), esc(missing)) if part)
            pending = (
                " " + _badge("not live yet", "warning")
                if checked and running is not None and not runs_as_saved(entry, running, stored)
                else ""
            )
            if missing:
                pending += " " + _badge("secret missing", "critical")
            # The button submits this form's body to the confirmation page through ``formaction``, as a source's
            # Test button does; the page asks before anything is sent, and only an enabled notifier can send.
            test_button = (
                "<button class='btn' type='submit' formaction='/config/notifiers/test' name='id' "
                f"value='{esc(identifier)}' title='asks first, then sends one real message through the running "
                "notifier'>Send test message</button>"
                if checked
                else ""
            )
            removing = " checked" if draft and f"remove:{identifier}" in draft else ""
            remove = (
                f"<label class='check'><input type='checkbox' name='remove:{esc(identifier)}' value='1'{removing} "
                f"aria-label='Remove {esc(identifier)}'>remove this notifier</label>"
                if identifier in panel
                else ""
            )
            rows.append(
                "<div class='notifier'><div class='notifier-head'>"
                f"<b>{esc(identifier)}</b><span class='muted'>{esc(entry.get('type', ''))}</span>{pending}"
                f"<label class='check'><input type='checkbox' name='enabled:{esc(identifier)}' value='1'{checked} "
                f"aria-label='Enabled {esc(identifier)}'>enabled</label>{test_button}"
                f"</div><div class='field-grid'>{fields} {references}</div>"
                f"<p class='muted small'>{note or 'no secret reference recorded'}</p>{remove}</div>"
            )
        return "".join(rows)

    def new_notifier_from_form(form: dict[str, list[str]]) -> tuple[dict | None, str]:
        """The notifier the form's "new" block describes, or why it cannot be saved: ``(None, "")`` when unused.

        The block is posted whole with its type hidden, so one nobody filled in is not an error. A filled block
        has to name an id and carry every key its type requires: a builder raises a bare ``KeyError`` for a
        missing one, which tells the person at the form nothing. The type's reference keys are read from the
        fields the catalogue names; whether a value is a whole ``${NAME}`` reference, and whether the variable
        may be named at all, is the overlay validator's to judge, so a literal is refused there and never echoed.
        """
        filled = any(
            value.strip()
            for name, values in form.items()
            if name.startswith("new:") and name != "new:type"
            for value in values
        )
        if not filled:
            return None, ""
        identifier = first(form, "new:id").strip()
        if not identifier:
            return None, "A new notifier needs an id."
        kind = first(form, "new:type").strip()
        spec = NOTIFIER_SPECS.get(kind)
        if spec is None:
            known = ", ".join(NOTIFIER_SPECS)
            if not kind:
                return None, f"A new notifier needs a type: {known}."
            return None, f"{kind} is not a notifier type: {known}."
        new = {"id": identifier, "type": kind}
        for key in notifier_form_keys(spec):
            value = first(form, f"new:{key}").strip()
            if value:
                new[key] = value
        for key in spec.secret_keys:
            value = first(form, notifier_reference_field(spec, key)).strip()
            if value:
                new[key] = value
        missing = [key for key in spec.required if key not in new]
        if missing:
            return None, f"{kind} needs {', '.join(missing)}."
        return new, ""

    def source_spec(entry: dict):
        """The catalogue entry for a configured source, or None for a type the catalogue does not know."""
        kind = entry.get("type")
        return SOURCE_SPECS.get(kind) if isinstance(kind, str) else None

    def added_source_ids(settings: dict) -> set[str]:
        """The ids the overlay itself adds; a configured row outside this set belongs to the YAML."""
        added = settings.get("sources_added")
        if not isinstance(added, list):
            return set()
        return {entry["id"] for entry in added if isinstance(entry, dict) and isinstance(entry.get("id"), str)}

    def saved_source_entries(overlay: dict) -> list[dict]:
        """The merged source list the forms edit: every YAML entry plus every entry the overlay adds."""
        document, _ = form_document(overlay)
        sources = document.get("sources") if isinstance(document, dict) else None
        return [entry for entry in (sources or []) if isinstance(entry, dict) and isinstance(entry.get("id"), str)]

    def page_title(text: str) -> str:
        """A page title with the configuration's secrets removed; ``page()`` escapes what it is given.

        A title is not exempt from the rule the body follows: on the live path the submitted id is the expanded
        one, so it can be a value a reference was meant to keep out of sight.
        """
        return pipeline.redact(text, secret_values(runtime.cfg))

    def safe_text(value: object) -> str:
        """A configuration-derived value rendered as text: redacted against the secrets, then escaped.

        Diagnostics compare expanded values; what they *show* may be a reference, an id from the live snapshot or
        a document that was already expanded (a bare ``Config`` runtime keeps one). Redacting every one of them
        is cheaper than reasoning per call site about which document it came from.
        """
        return esc(pipeline.redact(str(value), secret_values(runtime.cfg)))

    def expand_text(value: object) -> str:
        """A configured string as the loader will use it, or as written when a reference cannot resolve."""
        if not isinstance(value, str) or not value:
            return ""
        try:
            return str(expand_entry({"value": value}, runtime.environment).get("value") or value)
        except ConfigError:
            return value

    def effective_id(entry: dict) -> str:
        """The id this configured entry occupies once its references are expanded."""
        return expand_text(entry["id"]) or entry["id"]

    def running_notifiers() -> tuple[Config, dict[str, tuple[Notifier, dict]]]:
        """The live configuration and, by id, each notifier it runs with the expanded entry it was built from.

        One read of the snapshot: ``cfg.notifiers`` and the built notifiers are the same list twice, so a reload
        landing between two separate reads could pair an entry with another configuration's notifier. A runtime
        made from a bare ``Config`` builds none, so nothing there is running.
        """
        cfg, _, built = runtime.snapshot()
        return cfg, {notifier.id: (notifier, live) for live, notifier in zip(cfg.notifiers, built, strict=False)}

    def missing_secret(entry: dict, stored: StoredSecrets) -> str:
        """Why the secret this saved entry stores cannot be used; empty when it can, or when it stores none."""
        try:
            return expand_notifier(entry, runtime.environment, stored)[1] if stored_secret_keys(entry) else ""
        except ConfigError:
            return ""  # an unset variable, which the load reports itself

    def runs_as_saved(entry: dict, running: Mapping[str, tuple[Notifier, dict]], stored: StoredSecrets) -> bool:
        """Whether the live snapshot runs this saved entry as it stands: the id is there, built from the same keys.

        The saved entry is compared as the loader would expand it, so a type, a topic or a reference changed in the
        YAML or the overlay and not reloaded yet is not running as saved. An entry whose references cannot be
        resolved cannot have been built, so it is not running either.
        """
        found = running.get(effective_id(entry))
        if found is None:
            return False
        try:
            expanded, _ = expand_notifier(entry, runtime.environment, stored)
            if "enabled" in expanded:
                expanded["enabled"] = _bool_option(expanded["enabled"], f"{entry.get('id', 'plugin')}: enabled")
            return expanded == found[1]
        except ConfigError:
            return False

    def confirmation_binding(live: dict, language: str) -> str:
        """What a test confirmation is bound to: the entry the running notifier was built from, and the language.

        A confirmation is good for the notifier it was shown for, so a reload that replaces that notifier before
        the button is pressed is refused instead of sending through the new one, whatever it changed: a topic, a
        variable, a literal URL or what a ``${NAME}_FILE`` secret holds. The entry carries its credentials, and
        the destination is usually one of them, so the digest is an HMAC under ``confirmation_key``: a page holds
        a value nobody can reverse or check a guess at a credential against without that key, and a restart, which
        makes a new key, refuses the confirmation it outlived.
        """
        canonical = json.dumps(
            {"notifier": live, "language": language}, sort_keys=True, separators=(",", ":"), default=str
        )
        return hmac.new(confirmation_key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def source_entry_by_id(overlay: dict, identifier: str, *, effective: bool) -> dict | None:
        """The configured entry the submitted id names, looked up the way the page that submitted it renders.

        ``/config`` renders the YAML as written, so its Test button submits a raw id, and raw ids are unique.
        ``/sources`` renders the expanded configuration and lists the enabled sources only, so its button
        submits an effective id and the lookup is limited to what that page could have shown -- otherwise a
        disabled entry whose reference expands to the same value could shadow the row that was clicked.
        """
        candidates = saved_source_entries(overlay)
        if effective:
            candidates = [entry for entry in candidates if enabled_flag(entry, runtime.environment)]
            return next((entry for entry in candidates if effective_id(entry) == identifier), None)
        return next((entry for entry in candidates if entry["id"] == identifier), None)

    def derive_source_id(url: str, kind: str, taken: set[str]) -> str:
        """A stable id from a source URL's host, unique against the ids already configured.

        Deterministic on purpose: the same URL added twice yields the same base and takes the next free suffix,
        so the operator can recognise the row and a collision can never silently take over another source.
        """
        try:
            host = urllib.parse.urlsplit(url).hostname
        except ValueError:
            host = None  # a URL nobody can parse still yields a usable id; the fetch reports the rest
        base = re.sub(r"[^a-z0-9]+", "-", (host or kind).lower()).strip("-")[:40] or kind
        identifier, suffix = base, 1
        while identifier in taken:
            suffix += 1
            identifier = f"{base}-{suffix}"
        return identifier

    def effective_plugin_ids(overlay: dict) -> set[str]:
        """Every id the configuration occupies, sources and notifiers alike, as the validator will see them.

        A derived id has to miss these, not merely the ids written in the file: an id is unique across both
        plugin kinds, an entry written ``${FEED_ID}`` occupies the value it expands to, and a *disabled*
        entry's raw id still takes part in the validator's raw-id check. Reserving the expanded ids of disabled
        entries too is therefore deliberately conservative: a wasted suffix is cheaper than a save refused after
        the operator has typed everything else.
        """
        document, _ = form_document(overlay)
        ids: set[str] = set()
        for key in ("sources", "notifiers"):
            entries = document.get(key) if isinstance(document, dict) else None
            for entry in entries or []:
                if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                    ids.add(effective_id(entry))
        # Built-in Adobe Commerce bulletins permanently own ADOBE_SOURCE_ID; queued ones keep it across reloads.
        ids.add(core.ADOBE_SOURCE_ID)
        return ids

    def new_source_from_form(form: dict[str, list[str]]) -> tuple[dict | None, str]:
        """The source the "new source" block describes, or why it cannot be one yet.

        Only the keys the chosen kind declares are kept: the block shows every kind's keys, so a value left in a
        field another kind reads must not become a key this source ignores.
        """
        kind = first(form, "new:type").strip()
        spec = SOURCE_SPECS.get(kind)
        if spec is None:
            return None, f"{kind or 'the new source'} is not a built-in source type"
        entry: dict = {"type": kind}
        for key in source_keys(spec):
            value = first(form, f"new:{key}").strip()
            if value:
                entry[key] = value
        for key in SOURCE_UNIVERSAL_KEYS:
            value = first(form, f"new:{key}").strip()
            if value:
                entry[key] = value
        identifier = first(form, "new:id").strip()
        if not identifier and "url" in entry:
            identifier = derive_source_id(entry["url"], kind, effective_plugin_ids(saved_overlay()[0]))
        if identifier:
            if "$" in identifier:
                # An id becomes a page value and a metric label; a reference there would publish its value.
                return None, "the id must be literal text, not a ${NAME} reference"
            entry["id"] = identifier
        if not entry.get("id"):
            return None, "the new source needs an id, or a url to derive one from"
        missing = [key for key in spec.required if not entry.get(key)]
        if missing:
            return None, f"{kind} needs {', '.join(missing)}"
        # Before the probe or the save acts on it: both expand a reference, and the probe fetches the result.
        refusal = reference_refusal(entry)
        if refusal:
            return None, refusal
        return entry, ""

    def new_source_used(form: dict[str, list[str]]) -> bool:
        """Whether anything was typed into the "new source" block at all."""
        return any(
            first(form, name).strip()
            for name in ("new:id", *(f"new:{key}" for key in (*SOURCE_FORM_KEYS, *SOURCE_UNIVERSAL_KEYS)))
        )

    def added_source_fields(entry: dict, spec, draft: Mapping[str, str] | None = None) -> str:
        """The editable keys of one added source, as inline inputs.

        The stored value is shown, not the origin: an operator fixing a feed path needs the whole URL. A URL
        may hold a reference only as the whole value, and only for a variable the YAML lists under
        ``overlay_references``; a URL that embeds a credential is configured in the YAML. ``draft`` is the
        refused submission of this form: a field it carried shows what was typed, one it did not shows what is
        stored, and a credential field shows only a whole reference, never a literal that was refused.
        """
        if spec is None:
            return "<span class='muted small'>unknown type</span>"
        cells = []
        for key in source_keys(spec):
            reference = " placeholder='${NAME}'" if key in spec.secret_keys else ""
            value = str(entry.get(key, "") or "")
            if draft is not None:
                value = draft.get(f"added_{key}:{entry['id']}", value)
                if key in spec.secret_keys and not is_reference(value):
                    value = ""
            cells.append(
                f"<label class='inline'>{esc(key)}"
                f"<input type='text' name='added_{esc(key)}:{esc(entry['id'])}' value='{esc(value)}'"
                f"{reference}></label>"
            )
        return "".join(cells)

    def source_row(entry: dict, *, added: bool, draft: Mapping[str, str] | None = None) -> str:
        """One configured source: id, kind, origin, enable flag, watch tag, its keys and a probe button.

        The row's fields belong to the save form; its ``Test`` button submits the same body to the probe endpoint
        through ``formaction``, so one form serves both and no nested form is needed. ``draft`` is the refused
        submission of the form: the row shows the flags and text that were typed, the way the save would have
        read them (a box missing from the submission is unticked).
        """
        identifier = entry["id"]
        spec = source_spec(entry)
        if draft is None:
            enabled = enabled_flag(entry, runtime.environment)
            tag, interval, removing = str(entry.get("tag") or ""), str(entry.get("interval") or ""), False
        else:
            enabled = f"enabled:{identifier}" in draft
            tag, interval = draft.get(f"tag:{identifier}", ""), draft.get(f"interval:{identifier}", "")
            removing = f"remove:{identifier}" in draft
        checked = " checked" if enabled else ""
        # The origin only, redacted: a source URL can carry a token in its userinfo, query, path or host, and
        # a runtime built from a bare Config renders the document it was given, which is already expanded.
        public = redacted_origin(entry.get("url", ""), secret_values(runtime.cfg))
        origin = f"<br><span class='muted small'>{esc(public)}</span>" if public else ""
        badge = f"{_badge('added', 'neutral')} " if added else ""
        editable = (
            f"<td>{added_source_fields(entry, spec, draft)}</td>"
            if added
            else "<td><span class='muted small'>keys in the YAML</span></td>"
        )
        remove = (
            f"<td><input type='checkbox' name='remove:{esc(identifier)}' value='1'{' checked' if removing else ''} "
            f"aria-label='Remove {esc(identifier)}'></td>"
            if added
            else "<td></td>"
        )
        return (
            f"<tr><td>{badge}<b>{esc(identifier)}</b> <span class='muted'>{esc(str(entry.get('type', '')))}</span>"
            f"{origin}</td>"
            f"<td><input type='checkbox' name='enabled:{esc(identifier)}' value='1'{checked} "
            f"aria-label='Enabled {esc(identifier)}'></td>"
            f"<td><input type='text' name='tag:{esc(identifier)}' value='{esc(tag)}' "
            f"aria-label='Watch tag for {esc(identifier)}'></td>"
            f"<td><input type='text' name='interval:{esc(identifier)}' "
            f"value='{esc(interval)}' placeholder='{esc(default_interval(entry.get('type')))}' "
            f"aria-label='Poll interval for {esc(identifier)}'></td>"
            f"{editable}{remove}"
            f"<td><button class='btn' type='submit' formaction='/config/sources/probe' "
            f"name='id' value='{esc(identifier)}' title='fetches the saved values, not unsaved edits'>"
            f"Test</button></td></tr>"
        )

    def source_form_entries(entries, added_ids: set[str], draft: Mapping[str, str] | None = None) -> str:
        """One row per configured source, marking the ones the overlay adds as editable there."""
        return "".join(
            source_row(entry, added=entry["id"] in added_ids, draft=draft)
            for entry in entries
            if isinstance(entry, dict) and isinstance(entry.get("id"), str)
        )

    def submitted_fields(form: dict[str, list[str]], prefix: str) -> str:
        """Re-emit one block of a submitted form as hidden inputs, so a second form can carry it on unchanged."""
        return "".join(
            f"<input type='hidden' name='{esc(name)}' value='{esc(value)}'>"
            for name in sorted(form)
            if name.startswith(prefix)
            for value in form[name][:1]
        )

    def redacted_origin(link: object, secrets: Sequence[str]) -> str:
        """A link's origin with every secret removed, or a marker when removing one left nothing showable.

        The redaction runs on the whole value *before* the origin is extracted: extracting lowercases a
        hostname and would transform a reflected credential into a string the redactor no longer matches. A
        redacted host is left bracketed (``[redacted].example.net``), which is not a URL any more, so the
        fallback is the marker alone rather than a fabricated origin.
        """
        text = str(link or "")
        redacted = pipeline.redact(text, secrets)
        if redacted == text:
            return _public_url(text)
        return _public_url(redacted) or "[redacted]"

    def probe_window(window, secrets: Sequence[str]) -> str:
        """What one probe answered: the entry count, the truncation flag and the first few items.

        A title is a value the *source* chose: a feed can echo a request token back in one, so every rendered
        field is redacted before it is truncated and escaped, exactly as an error message is.
        """
        items = list(window.items)
        rows = "".join(
            f"<tr><td>{_short(pipeline.redact(item.title, secrets), 80)}</td>"
            f"<td class='mono nowrap'>{esc(_when(item.published))}</td>"
            f"<td>{esc(redacted_origin(item.link, secrets))}</td></tr>"
            for item in items[:5]
        )
        table = (
            "<div class='scroll'><table><tr><th scope='col'>Title</th><th scope='col'>Published</th>"
            f"<th scope='col'>Link</th></tr>{rows}</table></div>"
            if items
            else "<p class='muted'>The source answered, but its window holds no entries.</p>"
        )
        truncated = (
            "<p class='muted small'>This export is truncated: it reports fewer entries than the source holds.</p>"
            if window.truncated
            else ""
        )
        # What the source could not read is a window fact like truncation: the probe still answered, and the same
        # lines turn the source red in a pass. Redacted and cut like a title, one line each.
        unread = (
            _notice(
                "<b>This source could not read all that it offers:</b><br>"
                + "<br>".join(_short(pipeline.redact(problem, secrets), 300) for problem in window.problems),
                "warning",
            )
            if window.problems
            else ""
        )
        answered = _notice(f"Answered with {len(items)} entr{'y' if len(items) == 1 else 'ies'}.", "ok")
        return answered + unread + truncated + table

    def reference_refusal(entry: dict) -> str:
        """Why this source entry may not use the references it carries, or "" when it may.

        An entry the page has not saved is still probed, resolved and fetched with the values its references
        name, and ``${NAME}`` reads any variable of the process. So it is judged against the variables the YAML
        lists under ``overlay_references`` *before* anything expands it: by the time the save validator ran, a
        secret would already have left in a URL or a DNS lookup. The live configuration's list is used, which is
        the stricter reading when the file was edited and not yet reloaded.
        """
        return added_source_reference_error(entry, runtime.cfg.overlay_references) or ""

    def added_source_error(entry: dict) -> str:
        """Why a source added on this page may not be used, or "" when it may.

        The check runs on the *expanded* entry: ``${INTERNAL_HOST}`` is not a hostname, and the address it
        resolves to is the one the fetcher would contact. The stored entry keeps its references. A kind with no
        remote side (``webhook``) has no destination to judge. A reference is refused first, unexpanded: the
        address lookup below is itself a request, and a host label built from a secret would carry it out.
        """
        refusal = reference_refusal(entry)
        if refusal:
            return refusal
        try:
            expanded = expand_entry(entry, runtime.environment)
        except ConfigError as exc:
            return str(exc)  # a missing variable is named by name, never by value
        url = expanded.get("url")
        if not isinstance(url, str) or not url:
            return ""
        if _url_scheme(url) not in ("http", "https"):
            return "that source url is not an http or https url"
        if runtime.cfg.allow_private_sources or not private_destination(url, resolve):
            return ""
        return PRIVATE_SOURCE_REFUSAL

    def display_type(entry: dict) -> str:
        """The type to show: the kind in use when it is one, else the value as written.

        A ``type: ${SOME_KIND}`` that names a built-in shows the kind; one that resolves to anything else -- a
        disabled entry is never expanded by a configuration load, so it can hold any reference -- is shown as
        written rather than as resolved.
        """
        effective = expand_text(entry.get("type"))
        return effective if effective in SOURCE_SPECS else str(entry.get("type", ""))

    def probe_source(entry: dict, *, adding: bool, expand: bool = True) -> tuple[bool, str]:
        """Fetch one source entry the way a pass would, and render what it answered. Nothing is written.

        A probe can hold a source that was never saved, so the values it resolves are redacted together with the
        configuration's own secrets -- in an error *and* in what the source answered.

        ``adding`` marks the case this page has in common with the save form: a source that is not in the YAML
        yet. Only that case is subject to the private-destination rule, because only that case is reachable
        with the UI token alone.
        """
        resolved: list[str] = []
        if not expand:
            # A live entry was expanded when the configuration loaded, and expansion is not recursive: doing it
            # again would resolve a reference that was part of a *value*, so the probe could fetch a different
            # URL from the one the pass fetched.
            expanded = dict(entry)
        else:
            if adding:
                # A source the YAML does not own is the only one whose references the browser session chose.
                refusal = reference_refusal(entry)
                if refusal:
                    return False, _notice(esc(refusal), "critical")
            try:
                # Expanded before anything is judged: ``url: ${FEED_URL}`` and ``type: ${SOURCE_KIND}`` are
                # configured values, and a missing variable must be named as one.
                expanded = expand_entry(entry, runtime.environment, resolved)
            except Exception as exc:
                message = pipeline.redact(f"{type(exc).__name__}: {exc}", [*secret_values(runtime.cfg), *resolved])
                return False, _notice(esc(message), "critical")
        secrets = [*secret_values(runtime.cfg), *resolved]
        kind = expanded.get("type")
        spec = SOURCE_SPECS.get(kind) if isinstance(kind, str) else None
        if spec is None:
            # As written, not as expanded: a disabled entry may carry ``type: ${SOMETHING}``, and rendering the
            # resolved value here would publish it.
            return False, _notice(f"{safe_text(entry.get('type', ''))} is not a built-in source type.", "critical")
        if kind == "webhook":
            # Redacted with this probe's resolutions: a disabled source was never expanded by a load, so the
            # configuration's own secret list does not carry the value just resolved here.
            identifier = esc(pipeline.redact(str(expanded.get("id", "")), secrets))
            return False, _notice(
                "A webhook source has no remote side to read: push an item to "
                f"<code>{esc(prefix)}/webhooks/{identifier}</code> with the bearer secret.",
                "warning",
            )
        if "url" in spec.required:  # the address of a ``kev`` or ``nvd_recent`` source is not configured
            url = expanded.get("url")
            if not isinstance(url, str) or not url:
                return False, _notice("This source has no url to fetch.", "critical")
            scheme = _url_scheme(url)
            if not scheme:
                return False, _notice("That url cannot be read as a URL.", "critical")
            if scheme not in ("http", "https"):
                return False, _notice("Only http and https URLs can be fetched.", "critical")
            if adding and not runtime.cfg.allow_private_sources and private_destination(url, resolve):
                return False, _notice(esc(PRIVATE_SOURCE_REFUSAL), "critical")
        try:
            source = build_source(expanded, runtime.environment)
            window = pipeline.fetch_once(runtime.cfg, source, http, int(clock()))
        except Exception as exc:  # a probe reports every failure the pass would meet, and never a traceback
            message = pipeline.redact(f"{type(exc).__name__}: {exc}", secrets)
            return False, _notice(esc(message), "critical")
        if window.off:
            return False, _notice(esc(sentence(window.off)), "warning")
        return True, probe_window(window, secrets)

    def probe_result(request: Request, form: dict[str, list[str]], *, active: str) -> HTMLResponse:
        """The probe result page: one configured source by id, or the fields of a source that is not saved yet.

        A source that is not saved yet is described by the form's "new source" block. When it cannot be probed, or
        the probe fails, the answer is the configuration page with that block as it was typed and the reason, so
        the person corrects it in place instead of retyping it. Only that block is given back: a probe does not
        check the stale-form fingerprint, so the rows are drawn from the saved document, never from the submission.
        A probe that works keeps its own page, which carries the same values into an "Add this source" save.
        """
        back = active if active in ("/config", "/sources") else "/config"
        identifier = first(form, "id").strip()
        add_form = ""
        if identifier:
            settings = saved_overlay()[0]
            # ``/sources`` shows the live snapshot, so it probes the live snapshot: a saved overlay that could
            # not be applied yet must not make a row fetch something other than the row says. ``/config`` edits
            # the saved overlay, so it looks up what it renders -- a raw row id.
            on_sources_page = active == "/sources"
            if on_sources_page:
                entry = next(
                    (candidate for candidate in runtime.cfg.sources if candidate.get("id") == identifier), None
                )
            else:
                entry = source_entry_by_id(settings, identifier, effective=False)
            if entry is None:
                return page(
                    "Source probe",
                    _notice(f"No configured source has id {safe_text(identifier)}.", "critical")
                    + f"<p><a href='{back}'>Back</a></p>",
                    active=active,
                    actions=sign_out_form(request),
                    status_code=404,
                )
            # Ownership, not "already saved": a disabled overlay source is still a source this page added, and
            # probing it must not become the way around the destination rule. It is read off the entry that was
            # selected, never off the submitted value, or the two could disagree.
            ok, detail = probe_source(
                entry,
                adding=entry["id"] in added_source_ids(settings),
                # Expanded exactly as often as the loader did: the live snapshot always is, the merged document
                # of a file-backed runtime is not, and a bare ``Config`` runtime keeps the expanded one.
                expand=runtime.config_path is not None and not on_sources_page,
            )
            tone = _badge("answered", "ok") if ok else _badge("failed", "critical")
            heading = (
                f"<h2>{safe_text(identifier)} <span class='muted'>{safe_text(display_type(entry))}</span> {tone}</h2>"
                "<p class='muted small'>A configured source; the probe reads it and delivers nothing.</p>"
            )
            title = page_title(f"{identifier} probe")
        else:
            entry, problem = new_source_from_form(form)
            # Only the new block comes back. The answer is drawn with the form state of the saved document as it
            # is now, so a row drawn from this submission would be a page that may be older than a save, wearing
            # the state that lets it overwrite that save. The rows were not what the test was about.
            draft = {name: value for name, value in form_draft(form).items() if name.startswith("new:")}
            if entry is None:
                return render_config(
                    request,
                    draft=draft,
                    draft_section="sources",
                    result=_notice(
                        f"Cannot test the new source: {esc(sentence(problem))} <a href='#sources'>Go to the form</a>.",
                        "warning",
                    ),
                    status_code=400,
                )
            ok, detail = probe_source(entry, adding=True)
            if not ok:
                return render_config(
                    request,
                    draft=draft,
                    draft_section="sources",
                    result=(
                        f"<p>Test of the new {safe_text(display_type(entry))} source, which is not saved: it was "
                        "fetched with the values from the form below. <a href='#sources'>Go to the form</a>.</p>"
                        f"{detail}"
                    ),
                )
            tone = _badge("answered", "ok")
            heading = (
                f"<h2>New {safe_text(display_type(entry))} source {tone}</h2>"
                "<p class='muted small'>Not saved yet: the probe fetched it with the values from the form.</p>"
            )
            # The probed values are carried into a real save, so a working probe is one click from being stored.
            # The revision the probe form carried travels with them: without it this second form takes the
            # compatibility path and could overwrite an overlay that moved on since the page was rendered.
            revision_field = (
                f"<input type='hidden' name='revision' value='{esc(first(form, 'revision'))}'>"
                if "revision" in form
                else ""
            )
            add_form = (
                "<h2>Add this source</h2>"
                "<p class='muted small'>Saving stores these values in the settings overlay; the source is polled "
                "from the next pass.</p>"
                f"<form method='post' action='/config/sources'>{csrf_field(request)}"
                f"<input type='hidden' name='fingerprint' value='{esc(first(form, 'fingerprint'))}'>"
                f"{revision_field}"
                f"{submitted_fields(form, 'new:')}"
                "<button class='btn btn-primary'>Add this source</button></form>"
            )
            title = "Source probe"
        body = heading + detail + add_form + f"<p><a href='{back}'>&larr; Back</a></p>"
        return page(title, body, active=active, actions=sign_out_form(request))

    def notifier_choices(entries) -> list[tuple[str, bool]]:
        """Every configured notifier id with its enabled flag; a route may only select an enabled one."""
        choices = []
        for entry in entries:
            if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                choices.append((entry["id"], enabled_flag(entry, runtime.environment)))
        return choices

    def route_form_entries(routes: list, defaults: list, choices: list[tuple[str, bool]]) -> str:
        """Fixed route rows (at least three) and the default selection, prefilled from the merged config.

        More than three configured rules are rendered too: the form replaces the whole block, so a row it
        did not render would be lost on save.
        """
        rows = []
        for index in range(1, max(ROUTE_FORM_ROWS, len(routes)) + 1):
            route = routes[index - 1] if index <= len(routes) and isinstance(routes[index - 1], dict) else {}
            match = route.get("match")
            match = match if isinstance(match, dict) else {}
            selected = route.get("notifiers")
            selected = {value for value in selected if isinstance(value, str)} if isinstance(selected, list) else set()
            tag = match.get("tag") if isinstance(match.get("tag"), str) else ""
            # The document is unexpanded here: a ${...} reference is a valid configured value, and dropping it
            # from the select would silently broaden the rule the moment the form is saved.
            tag_values = ("", *TAGS, *((tag,) if tag and tag not in TAGS else ()))
            tag_options = "".join(
                f"<option value='{esc(value)}'{' selected' if value == tag else ''}>{esc(value or 'any tag')}</option>"
                for value in tag_values
            )
            known = {identifier for identifier, _ in choices}
            # A selection may be a ${...} reference (expanded when the configuration loads): offer it as its
            # own selected option, or the browser would submit only the literal ids and silently drop it.
            extra = sorted(value for value in selected if value not in known)
            options = "".join(
                f"<option value='{esc(identifier)}'{' selected' if identifier in selected else ''}>"
                f"{esc(identifier)}{'' if enabled else ' (disabled)'}</option>"
                for identifier, enabled in choices
            ) + "".join(f"<option value='{esc(value)}' selected>{esc(value)} (reference)</option>" for value in extra)
            kev = match.get("kev")
            if isinstance(kev, str) and _ENV_RE.search(kev):
                kv, ke = kev, f"<option value='{esc(kev)}' selected>{esc(kev)} (reference)</option>"
            elif "kev" in match:
                try:
                    kv, ke = str(_bool_option(kev, "kev")).lower(), ""
                except ConfigError:
                    kv, ke = str(kev), f"<option value='{esc(kev)}' selected>{esc(kev)}</option>"
            else:
                kv, ke = "", ""
            kev_options = (
                f"<option value=''{' selected' if 'kev' not in match else ''}>any</option>"
                f"<option value='true'{' selected' if kv == 'true' else ''}>in KEV</option>"
                f"<option value='false'{' selected' if kv == 'false' else ''}>not in KEV</option>{ke}"
            )
            raw_inv = match.get("inventory")
            inv_vals = [str(v) for v in (raw_inv if isinstance(raw_inv, list) else [raw_inv]) if v not in (None, "")]
            inv_boxes = "".join(
                f"<label class='check'><input type='checkbox' name='route:{index}:inventory' value='{lbl}'"
                f"{' checked' if v in inv_vals else ''}>{lbl}"
                f"{' (reference)' if v not in applicability.STATUSES and _ENV_RE.search(v) else ''}</label>"
                for v in dict.fromkeys((*applicability.STATUSES, *inv_vals))
                for lbl in (esc(v) if v in applicability.STATUSES else safe_text(v),)
            )
            rows.append(
                f"<tr><td><input type='text' name='route:{index}:source' "
                # ``safe_text``: a runtime built from a bare Config renders the already-expanded document, and
                # this field is a view of it. On the file-backed path the value is a reference and is unchanged.
                f"value='{safe_text(match.get('source', ''))}' placeholder='source id' "
                f"aria-label='Rule {index} source id'></td>"
                f"<td><select name='route:{index}:tag' aria-label='Rule {index} tag'>{tag_options}</select></td>"
                f"<td><input type='text' name='route:{index}:product' "
                f"value='{safe_text(match.get('product', ''))}' placeholder='product id' "
                f"aria-label='Rule {index} product id'></td>"
                f"<td><input type='text' name='route:{index}:ids' "
                f"value='{safe_text(match.get('ids', ''))}' placeholder='CVE-2026-*' "
                f"aria-label='Rule {index} ids pattern'></td>"
                f"<td><input type='text' name='route:{index}:min_cvss' size='4' "
                f"value='{safe_text(match.get('min_cvss', ''))}' placeholder='9.0' "
                f"aria-label='Rule {index} minimum CVSS'></td>"
                f"<td><input type='text' name='route:{index}:epss_gte' size='4' "
                f"value='{safe_text(match.get('epss_gte', ''))}' placeholder='0.1' "
                f"aria-label='Rule {index} minimum EPSS'></td>"
                f"<td><select name='route:{index}:kev' aria-label='Rule {index} KEV membership'>{kev_options}"
                "</select></td>"
                f"<td>{inv_boxes}</td>"
                f"<td><select name='route:{index}:notifiers' multiple size='2' "
                f"aria-label='Rule {index} notifiers'>{options}</select></td></tr>"
            )
        default_ids = {value for value in defaults if isinstance(value, str)}
        known = {identifier for identifier, _ in choices}
        extra_defaults = sorted(value for value in default_ids if value not in known)
        default_options = "".join(
            f"<option value='{esc(identifier)}'{' selected' if identifier in default_ids else ''}>"
            f"{esc(identifier)}{'' if enabled else ' (disabled)'}</option>"
            for identifier, enabled in choices
        ) + "".join(
            f"<option value='{esc(value)}' selected>{esc(value)} (reference)</option>" for value in extra_defaults
        )
        return (
            "<div class='scroll'><table><tr><th scope='col'>Source id</th><th scope='col'>Tag</th>"
            "<th scope='col'>Product id</th><th scope='col'>IDs pattern</th>"
            "<th scope='col'>Min CVSS</th><th scope='col'>Min EPSS</th><th scope='col'>KEV</th>"
            "<th scope='col'>Inventory</th>"
            f"<th scope='col'>Notifiers</th></tr>{''.join(rows)}</table></div>"
            "<p><label>Default notifiers (when no rule matches)"
            f"<select name='default' multiple size='3'>{default_options}</select></label></p>"
            "<p class='muted'>Rules are checked in order and the first match wins. An entirely empty row is "
            "ignored; a partly filled one is saved as written and the validator reports what is wrong. Only "
            "enabled notifiers may be selected. A numeric or KEV predicate matches only what the message "
            "measured: an advisory with no score never satisfies one.</p>"
            "<p class='muted'>An escalation, the later message about a CVE whose score or exploitation status rose, "
            "carries no source and no product, so a rule that names either never matches it. Its destination is the "
            "first rule that matches its tag, ids, score, EPSS or KEV, then the default notifiers, then every "
            "enabled notifier. <a href='/thresholds?kind=escalation'>Preview where an escalation goes.</a></p>"
        )

    def apply_overlay(revision: int, values: list[str]) -> None:
        """Make a saved overlay live; ``values`` are the secrets to keep out of the log."""
        try:
            runtime.reload(blocking=False)
        except LockBusy:
            LOG.info("settings revision %d saved; a pass holds the lock, so it is not live yet", revision)
        except (ConfigError, SourceError, StoreUnavailable) as exc:
            LOG.warning("settings revision %d saved but not applied: %s", revision, pipeline.redact(str(exc), values))

    def commit_overlay(
        request: Request,
        overlay: dict,
        *,
        notice: str = "",
        refuse: Callable[[str], HTMLResponse] | None = None,
        secrets: Mapping[str, Mapping[str, str]] | None = None,
        check: Callable[[list[str]], str] | None = None,
        apply: bool = True,
    ):
        """Validate, build, save and apply one overlay; nothing is written when any step refuses.

        Building the plugins here is what makes a saved overlay safe: it is the same build the next
        start and the reload perform, so a value that would fail then is refused now, while the live
        configuration and the file on disk are still untouched. The revision the form was rendered from is
        passed to :func:`save_settings`, so a save whose overlay another process replaced meanwhile is
        refused with ``409`` instead of overwriting it; the handler's fingerprint check stays the broader
        one, because a YAML edit moves no revision. ``notice`` turns a save that has something to report --
        an OPML import counted what it added and skipped -- into a rendered page; every other caller keeps
        the redirect that leaves a reloadable form. ``refuse`` takes the redacted reason an overlay was refused
        for -- validation, a build, or the file's own rules -- and draws the page the caller wants instead of the
        bare "Not saved" one, so a form can give itself back with what was typed. ``check`` goes with it: it gets the
        secrets of the live and of the new configuration right before the write and returns why the overlay must not
        be written, or an empty string. ``secrets`` holds the credentials typed in this save, by notifier id and key.
        The candidate is built with them as they would be stored, and the revision is mandatory: a value replaced by
        another moves no fingerprint. ``apply=False`` leaves the reload to the caller, who calls
        ``apply_overlay``.
        """
        if runtime.config_path is None or runtime.overlay_path is None:
            return page(
                "Not saved",
                "<p>This instance has no configuration file to update.</p>",
                active="/config",
                actions=sign_out_form(request),
                status_code=400,
            )
        try:
            expected_revision = submitted_revision(form_body(request))
            if secrets and expected_revision is None:
                raise ValueError("no revision")
        except ValueError:
            return page(
                "Not saved",
                "<p>This form carries no overlay revision that can be checked. Reload "
                "<a href='/config'>the configuration page</a> and make the change again.</p>",
                active="/config",
                actions=sign_out_form(request),
                status_code=400,
            )
        values = [*secret_values(runtime.cfg), *(value for new in (secrets or {}).values() for value in new.values())]
        candidate = None
        try:
            document = load_document(runtime.config_path, settings=overlay)
            stored_values = runtime.stored_secrets()
            if secrets:
                coming = stored_values.revision + 1
                stored_values = StoredSecrets(
                    secrets_store.updated_records(
                        stored_values.records, overlay, secrets, now=int(clock()), revision=coming
                    ),
                    revision=coming,
                )
            candidate = config_from_document(document, runtime.config_path, runtime.environment, stored=stored_values)
            values += secret_values(candidate)
            pipeline.build_plugins(candidate, runtime.environment)
        except (ConfigError, ValueError, KeyError) as exc:
            # Redacted before rendering: a builder error can carry a value expanded from the environment.
            if refuse is not None:
                return refuse((check(values) if check else "") or pipeline.redact(str(exc), values))
            message = esc(pipeline.redact(str(exc), values))
            return page(
                "Not saved",
                f"<p>{message}</p><p>The live configuration is unchanged and nothing was written.</p>",
                active="/config",
                actions=sign_out_form(request),
                status_code=400,
            )
        if refuse is not None and check is not None and (reason := check(values)):
            return refuse(reason)
        try:
            stored = save_settings(
                runtime.overlay_path,
                overlay,
                now=int(clock()),
                expected_revision=expected_revision,
                secrets=secrets,
            )
        except StaleSettings:
            return page(
                "Not saved",
                "<p>The configuration changed since this page was loaded. Reload "
                "<a href='/config'>the configuration page</a> and make the change again.</p>",
                active="/config",
                actions=sign_out_form(request),
                status_code=409,
            )
        except ConfigError as exc:
            if refuse is not None:
                return refuse(pipeline.redact(str(exc), values))
            return page(
                "Not saved",
                f"<p>{esc(pipeline.redact(str(exc), values))}</p>",
                active="/config",
                actions=sign_out_form(request),
                status_code=400,
            )
        except OSError as exc:
            # The cause names a path, so it goes to the log only.
            LOG.error("settings not saved: %s", pipeline.redact(str(exc), values))
            reason = "the settings file could not be written and nothing was saved; the server log has the cause"
            if refuse is not None:
                response = refuse(reason)
                response.status_code = 500
                return response
            return page(
                "Not saved",
                f"<p>{reason[0].upper()}{reason[1:]}.</p>",
                active="/config",
                actions=sign_out_form(request),
                status_code=500,
            )
        if apply:
            apply_overlay(stored["revision"], values)
        if notice:
            return page(
                "Sources imported",
                notice + "<p><a href='/config'>Back to configuration</a></p>",
                active="/config",
                actions=sign_out_form(request),
            )
        return RedirectResponse(f"/config?saved={stored['revision']}", status_code=303)

    @app.post("/config/settings", dependencies=[Depends(require_csrf)])
    def save_settings_form(request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        form = form_body(request)
        with SETTINGS_LOCK:
            overlay, revision = saved_overlay()
            base, _ = form_document(overlay)
            stale = stale_form(request, form, base)
            if stale is not None:
                return stale
            poll = first(form, "poll_interval").strip()
            if poll:
                overlay["poll_interval"] = poll
            else:
                overlay.pop("poll_interval", None)  # an empty field means "use the YAML value"
            overlay["hidden_source_hosts"] = [
                line.strip() for line in first(form, "hidden_source_hosts").splitlines() if line.strip()
            ]
            # Both are stored even when cleared: an unticked box or an empty window must override a YAML value,
            # and the merged validator refuses a window that is not HH:MM-HH:MM.
            overlay["digest"] = "digest" in form
            overlay["quiet_hours"] = first(form, "quiet_hours").strip()
            return commit_overlay(request, overlay)

    def parse_threshold_fields(form: dict[str, list[str]], prefix: str) -> dict:
        """The thresholds one block's fields carry: a number where one parses, the text as typed otherwise.

        Storing an unparseable value as typed is what makes the merged validator refuse it with the message
        the YAML would give (``thresholds.critical_cvss must be a number``); an empty field is simply absent,
        so it keeps following whatever block lies beneath this one.
        """
        values = {}
        for key in THRESHOLD_KEYS:
            value = first(form, f"{prefix}:{key}").strip()
            if not value:
                continue
            try:
                values[key] = float(value)
            except ValueError:
                values[key] = value
        return values

    def save_source_thresholds(overlay: dict, base: dict, form: dict[str, list[str]]) -> None:
        """Write each source's own threshold fields into the overlay entry that owns that source.

        A source the YAML defines is edited through the ``sources`` mapping, so its ``enabled``/``tag`` entry is
        kept as it stands; a source the overlay adds is stored whole in ``sources_added``, so its block belongs
        there. A source with every field empty stores no block: that is how an override is removed, and it is
        why the form renders the inherited value as a placeholder rather than as a value the browser would
        resubmit. A submission that did not render the per-source rows cannot clear them, exactly as the
        sources form refuses to read an absent row as a deliberate disable.
        """
        if not any(name.startswith("source_threshold:") for name in form):
            return
        added = added_source_ids(overlay)
        sources = overlay.get("sources")
        changes = dict(sources) if isinstance(sources, dict) else {}
        for entry in base.get("sources") or []:
            if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
                continue
            identifier = entry["id"]
            values = parse_threshold_fields(form, f"source_threshold:{identifier}")
            if identifier in added:
                stored = overlay.get("sources_added")
                entries = [dict(item) if isinstance(item, dict) else item for item in stored or []]
                for item in entries:
                    if not isinstance(item, dict) or item.get("id") != identifier:
                        continue
                    if values:
                        item["thresholds"] = values
                    else:
                        item.pop("thresholds", None)
                overlay["sources_added"] = entries
            elif values:
                change = dict(changes.get(identifier) or {})
                change["thresholds"] = values
                changes[identifier] = change
            elif "thresholds" in (changes.get(identifier) or {}):
                change = dict(changes[identifier])
                change.pop("thresholds", None)
                if change:
                    changes[identifier] = change
                else:
                    changes.pop(identifier, None)
        if changes:
            overlay["sources"] = changes
        else:
            overlay.pop("sources", None)

    @app.post("/config/thresholds", dependencies=[Depends(require_csrf)])
    def save_thresholds_form(request: Request):
        """Store the risk thresholds and rule choices the form carries; an empty one falls back to what is beneath.

        The global block and each source's own block are one rule set edited by one form: a source states only
        the numbers that differ, so the fields it leaves empty follow the global block rather than being frozen
        into it. A value that parses as a number is stored as one; anything else is stored as typed and judged
        by the merged validator like every other overlay value, and nothing is written when it refuses.
        """
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        form = form_body(request)
        with SETTINGS_LOCK:
            overlay, revision = saved_overlay()
            base, _ = form_document(overlay)
            stale = stale_form(request, form, base)
            if stale is not None:
                return stale
            changes = parse_threshold_fields(form, "threshold")
            if changes:
                # The block is rebuilt whole, so a field cleared here stops overriding the YAML for that key
                # instead of keeping the previous save.
                overlay["thresholds"] = changes
            else:
                overlay.pop("thresholds", None)
            save_source_thresholds(overlay, base, form)
            for key, _, _ in _RULE_CHOICES:
                if key not in form:
                    continue  # a submission without the field leaves the saved choice alone
                value = first(form, key)
                if not value:
                    overlay.pop(key, None)
                elif key == "include_login_required" and value in ("true", "false"):
                    overlay[key] = value == "true"
                else:
                    overlay[key] = value  # judged by the merged validator, as a YAML value is
            return commit_overlay(request, overlay)

    def refuse_sources(request: Request, form: dict[str, list[str]], message: str):
        """The configuration page again, with the sources form as it was submitted and the reason it was refused."""
        return render_config(request, draft=form_draft(form), draft_section="sources", problem=message, status_code=400)

    @app.post("/config/sources", dependencies=[Depends(require_csrf)])
    def save_sources_form(request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        form = form_body(request)
        with SETTINGS_LOCK:
            overlay, revision = saved_overlay()
            base, _ = form_document(overlay)
            stale = stale_form(request, form, base)
            if stale is not None:
                return stale
            # A row is only reconciled by a submission that rendered rows: every row submits at least its tag
            # field, even when the box is unchecked and the text is cleared. The probe result page's "Add this
            # source" form carries only the new block, and reconciling from it would read every row's absence as
            # a deliberate disable and clear.
            whole = any(name.startswith(SOURCE_ROW_FIELD_PREFIXES) for name in form)
            owned = added_source_ids(overlay)
            if whole:
                changes = {}
                for entry in base.get("sources") or []:
                    if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
                        continue
                    identifier = entry["id"]
                    if identifier in owned:
                        continue  # an added source is stored whole, below; two owners for one row would drift
                    # The row owns enablement, the watch tag and the polling interval; a threshold block saved
                    # by the thresholds form lives in the same entry and must survive this one, or editing a
                    # checkbox would silently drop the source's own numbers.
                    change = dict((overlay.get("sources") or {}).get(identifier) or {})
                    change["enabled"] = f"enabled:{identifier}" in form
                    change["tag"] = first(form, f"tag:{identifier}").strip()
                    interval = first(form, f"interval:{identifier}").strip()
                    if interval:
                        # An empty field means "use the YAML value", so the key is omitted rather than stored
                        # empty: a rebuilt overlay that omits it restores whatever the file says.
                        change["interval"] = interval
                    else:
                        # The form is authoritative for this field: clearing it must stop overriding the file,
                        # not leave the previous save in force.
                        change.pop("interval", None)
                    changes[identifier] = change
                overlay["sources"] = changes
            added: list[dict] = []
            error = ""
            stored = [entry for entry in (overlay.get("sources_added") or []) if isinstance(entry, dict)]
            if not whole:
                added = [dict(entry) for entry in stored]
            else:
                for entry in stored:
                    if not isinstance(entry.get("id"), str):
                        continue
                    identifier = entry["id"]
                    if f"remove:{identifier}" in form:
                        continue
                    updated = dict(entry)
                    updated["enabled"] = f"enabled:{identifier}" in form
                    tag = first(form, f"tag:{identifier}").strip()
                    if tag:
                        updated["tag"] = tag
                    else:
                        updated.pop("tag", None)
                    interval = first(form, f"interval:{identifier}").strip()
                    if interval:
                        updated["interval"] = interval
                    else:
                        updated.pop("interval", None)
                    spec = source_spec(updated)
                    if spec is not None:
                        for key in source_keys(spec):
                            name = f"added_{key}:{identifier}"
                            if name not in form:
                                continue  # the row did not carry this field: keep what is stored
                            value = first(form, name).strip()
                            if value:
                                updated[key] = value
                            else:
                                updated.pop(key, None)
                    # Only what will actually run is judged: a disabled source is not built and not fetched, so
                    # neither a missing key nor a destination that has since become internal may stop it being
                    # disabled -- that would leave the operator unable to switch off a source they cannot edit.
                    if spec is not None and updated["enabled"]:
                        missing = [key for key in spec.required if not updated.get(key)]
                        if missing:
                            # Refused here, in words: letting the builder raise would report a bare KeyError.
                            error = f"{identifier}: {spec.kind} needs {', '.join(missing)}"
                            break
                        problem = added_source_error(updated)
                        if problem:
                            error = f"{identifier}: {problem}"
                            break
                    added.append(updated)
            if not whole and not new_source_used(form):
                error = "this form carried no source to save"
            if not error and new_source_used(form):
                candidate, problem = new_source_from_form(form)
                error = problem
                if candidate is not None:
                    if candidate["id"] in {entry.get("id") for entry in (base.get("sources") or [])}:
                        error = f"source id {candidate['id']!r} is already configured; pick another id"
                    else:
                        error = added_source_error(candidate)
                    if not error:
                        added.append(candidate)
            if error:
                return refuse_sources(request, form, error)
            if added:
                overlay["sources_added"] = added
            else:
                overlay.pop("sources_added", None)
            return commit_overlay(request, overlay, refuse=lambda message: refuse_sources(request, form, message))

    @app.post("/config/sources/opml", dependencies=[Depends(require_csrf)])
    def import_opml(request: Request):
        """Add every feed a pasted OPML document names as an ``rss`` source.

        The destination check a single add performs is run on every feed *before* anything is written, so one
        unusable feed refuses the batch rather than half-importing it. A feed whose URL is already configured,
        or that appears twice in the document, is skipped and counted. Only the URL and the type are stored:
        the catalogue's id derivation reads the URL host, and an OPML title is a label, not a watch tag.

        The document is someone else's text, so it is judged before it is trusted and before the settings lock
        is taken: at most :data:`OPML_FEED_LIMIT` feeds, and none whose url carries a ``$`` -- an imported
        ``${NAME}`` would read a secret out of the environment on the strength of a pasted file. Each distinct
        feed URL is then resolved at most once, outside the lock (the check is per URL, so two feeds on one host
        are two lookups): a lookup answers at the resolver's pace, and holding the lock for the length of a
        hundred of them would stall every other settings save.
        """
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        form = form_body(request)
        back = "<p><a href='/config'>Back to configuration</a></p>"

        def not_added(notice: str, tone: str = "critical"):
            return page(
                "Not added",
                _notice(notice, tone) + back,
                active="/config",
                actions=sign_out_form(request),
                status_code=400,
            )

        try:
            importable = feeds.parse_opml(first(form, "opml").encode("utf-8"))
        except feeds.FeedError as exc:
            return not_added(f"The OPML document could not be read: {esc(str(exc))}")
        if not importable:
            return not_added("The OPML document contains no feed, so nothing was added.", "warning")
        if len(importable) > OPML_FEED_LIMIT:
            return not_added(
                f"The OPML document names {len(importable)} feeds; one import takes at most {OPML_FEED_LIMIT}. "
                "Split it and import the parts one after another; nothing was added."
            )
        for position, (_title, xml_url, _html_url) in enumerate(importable, start=1):
            if "$" in xml_url:
                # By position, never by url: the url is the document's text, and may be the reference itself.
                return not_added(
                    f"Feed {position} of the OPML document has a '$' in its url. An imported document may not use "
                    "a ${NAME} reference, because one sends a secret from the environment to the host it names: "
                    "write that source in the YAML, or spell a literal '$' as %24. Nothing was added."
                )
        verdicts = {
            url: added_source_error({"type": "rss", "url": url})
            for url in dict.fromkeys(xml_url for _title, xml_url, _html_url in importable)
        }
        with SETTINGS_LOCK:
            overlay, _ = saved_overlay()
            base, _ = form_document(overlay)
            stale = stale_form(request, form, base)
            if stale is not None:
                return stale
            values = list(secret_values(runtime.cfg))
            # Expanded so a configured ``url: ${FEED_URL}`` is recognised as the same feed the document names.
            configured = {
                expand_text(entry.get("url")).strip()
                for entry in saved_source_entries(overlay)
                if isinstance(entry.get("url"), str)
            }
            taken = effective_plugin_ids(overlay)
            seen: set[str] = set()
            candidates: list[dict] = []
            skipped: list[str] = []
            for title, xml_url, _html_url in importable:
                # A second occurrence in one document is the same subscription, not a second source; the same
                # URL already configured must not gain a suffixed id and be polled twice. A feed that is
                # skipped is never judged: a duplicate of a source already running is not a new destination.
                if xml_url in seen or xml_url in configured:
                    skipped.append(
                        pipeline.redact(title, values).strip() if title else redacted_origin(xml_url, values)
                    )
                    continue
                seen.add(xml_url)
                entry = {"id": derive_source_id(xml_url, "rss", taken), "type": "rss", "url": xml_url}
                problem = verdicts[xml_url]
                if problem:
                    return not_added(f"{esc(redacted_origin(xml_url, values))}: {esc(problem)}; nothing was added.")
                taken.add(entry["id"])
                candidates.append(entry)
            report = f"added {len(candidates)}, skipped {len(skipped)}"
            report += " — already configured: " + (", ".join(dict.fromkeys(esc(item) for item in skipped)) or "none")
            notice = _notice(report + ".", "ok" if candidates else "warning")
            if not candidates:
                return page(
                    "Sources imported",
                    notice + back,
                    active="/config",
                    actions=sign_out_form(request),
                )
            overlay["sources_added"] = [
                entry for entry in (overlay.get("sources_added") or []) if isinstance(entry, dict)
            ] + candidates
            return commit_overlay(request, overlay, notice=notice)

    @app.post("/config/sources/probe", dependencies=[Depends(require_csrf)])
    def probe_config_source(request: Request):
        """Probe one source from the configuration form: a configured row, or the fields of a new one."""
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        return probe_result(request, form_body(request), active="/config")

    @app.post("/sources/probe", dependencies=[Depends(require_csrf)])
    def probe_configured_source(request: Request):
        """Probe one configured source from the sources page; it reads the source and writes nothing."""
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        return probe_result(request, form_body(request), active="/sources")

    lookup_places = threading.BoundedSemaphore(TYPED_URL_LOOKUPS)

    def typed_url_problem(url: str) -> str:
        """Why a typed url may not be stored, or "" when its host has only public addresses now.

        A send does not judge the address again, so a host that no lookup answers for is refused too.
        """
        found: list[str] = []

        def looked_up(host: str) -> list[str]:
            found.extend(resolve(host))
            return found

        if private_destination(url, looked_up):
            return (
                "the url leads to a private or local address, and a typed url may not. Use a ${NAME} reference for a "
                "server on your own network; its other credentials can be typed."
            )
        return "" if found else "the host of the url has no address now, so the url was not stored. Try again later."

    @app.post("/config/notifiers", dependencies=[Depends(require_csrf)])
    def save_notifiers_form(request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        form = form_body(request)
        typed = _typed_credentials(form)
        no_typing = typed_secret_refusal(request)
        # Before anything judges the form: whatever goes wrong below, the log does not get what was typed.
        if typed and runtime._redactor is not None:
            runtime._redactor.add_recent(typed)
        try:
            # Outside the lock: a lookup answers at the resolver's pace. A url that is refused anyway is not looked up.
            local = {}
            spec = NOTIFIER_SPECS.get(first(form, "new:type"))
            # Only the fields where the page takes a typed url: any other name would buy a lookup for nothing.
            typing = spec and "url" in spec.secret_keys and "$" not in first(form, "new:id")
            fields = {notifier_reference_field(spec, "url")} if typing else set()
            saved = form_document(saved_overlay()[0])[0].get("notifiers") or []
            panel = panel_notifier_ids(saved)
            for entry in saved:
                identifier = entry.get("id") if isinstance(entry, dict) else None
                if isinstance(identifier, str) and identifier in panel and "$" not in identifier:
                    spec = notifier_spec(entry)
                    if spec is not None and "url" in spec.secret_keys:
                        fields.add(f"field:{identifier}:url")
            urls = set()
            for name in fields.intersection(form) if not no_typing else ():
                with contextlib.suppress(ConfigError):
                    urls.add(secrets_store.clean_value("url", "url", first(form, name)))

            def look_up() -> None:
                try:
                    for url in urls:
                        # A url without an answer is refused below; the text of an exception could hold it.
                        with contextlib.suppress(Exception):
                            local[url] = typed_url_problem(url)
                finally:
                    lookup_places.release()

            if urls and lookup_places.acquire(blocking=False):
                lookups = threading.Thread(target=look_up, daemon=True)
                try:
                    lookups.start()
                except BaseException:
                    lookup_places.release()
                    raise
                lookups.join(TYPED_URL_LOOKUP_SECONDS)
            with SETTINGS_LOCK:
                overlay, revision = saved_overlay()
                base, _ = form_document(overlay)
                stale = stale_form(request, form, base)
                if stale is not None:
                    return stale
                return _save_notifiers(request, overlay, base, form, no_typing, local)
        except Exception as exc:
            if not typed:
                raise
            # The server logs an unhandled exception with its text, through a logger the redaction does not cover.
            # The place it was raised says what to look at and holds no value.
            where = traceback.extract_tb(exc.__traceback__)[-1]
            LOG.error("saving notifiers failed: %s in %s line %s", type(exc).__name__, where.name, where.lineno)
        return page(
            "Save failed",
            "<p>The save failed with an internal error, and the log names the place. Open "
            "<a href='/config'>the configuration page</a> to see what is stored before you try again; a credential "
            "has to be typed again.</p>",
            active="/config",
            actions=sign_out_form(request),
            status_code=500,
        )

    def notifier_test_page(request: Request, body: str, *, status_code: int = 200, headers=None):
        return page(
            "Test message",
            f"{body}<p><a href='/config#notifiers'>Back to the notifiers</a></p>",
            active="/config",
            actions=sign_out_form(request),
            status_code=status_code,
            headers=headers,
        )

    def running_notifier(request: Request, form: dict[str, list[str]]):
        """The notifier a test button named as it runs now, and the page refusing when it cannot be tested.

        The button submits a raw id, as ``/config`` renders it, which is looked up in the saved document. What
        sends is the notifier in the live snapshot under the id that entry expands to, and only when it was built
        from the very entry the row shows: one that is disabled, was saved after the last reload or has been edited
        since is not the notifier the row describes, and a test is refused rather than sent through anything but
        what the row says. The notifier, the entry it was built from and the configuration come from one snapshot,
        so the confirmation and the send cannot describe one notifier and use another.
        """
        identifier = first(form, "id").strip()
        document, _ = form_document(saved_overlay()[0])
        entry = next(
            (
                item
                for item in document.get("notifiers") or []
                if isinstance(item, dict) and item.get("id") == identifier
            ),
            None,
        )
        if entry is None:
            notice = _notice(f"No configured notifier has id {safe_text(identifier)}.", "critical")
            return None, notifier_test_page(request, notice, status_code=404)
        cfg, running = running_notifiers()
        found = None if not enabled_flag(entry, runtime.environment) else running.get(effective_id(entry))
        if found is None:
            notice = _notice(
                f"{safe_text(identifier)} is not running: it is disabled, or it was saved after the last reload. "
                "Nothing was sent.",
                "warning",
            )
            return None, notifier_test_page(request, notice, status_code=409)
        if not runs_as_saved(entry, running, runtime.stored_secrets()):
            notice = _notice(
                f"{safe_text(identifier)} is not running as saved: the notifier that runs now was built from an entry "
                "that has been edited or saved since the last reload. Reload the configuration, then test it. "
                "Nothing was sent.",
                "warning",
            )
            return None, notifier_test_page(request, notice, status_code=409)
        notifier, live = found
        if isinstance(notifier, UnavailableNotifier):
            notice = _notice(
                f"{safe_text(identifier)}: secret missing: {esc(notifier.reason)}. Nothing was sent.", "critical"
            )
            return None, notifier_test_page(request, notice, status_code=409)
        return RunningNotifier(entry["id"], notifier, live, cfg, confirmation_binding(live, cfg.language)), None

    @app.post("/config/notifiers/test", dependencies=[Depends(require_csrf)])
    def ask_notifier_test(request: Request):
        """Show what a test would send and through which notifier. Nothing is sent: the person confirms here."""
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        running, refusal = running_notifier(request, form_body(request))
        if refusal is not None:
            return refusal
        message = delivery_test_entry(running.cfg.language)
        return page(
            "Send a test message",
            f"<h2>{safe_text(running.id)} <span class='muted'>{safe_text(running.live.get('type', ''))}</span></h2>"
            "<p>This sends one real message through the notifier that is running now, to the destination it is "
            "configured with. It uses the saved and applied configuration, never unsaved edits, and stores "
            "nothing.</p>"
            f"<pre>{esc(message['title'])}\n{esc(message['body'])}</pre>"
            f'<form method="post" action="/config/notifiers/test/confirm">{csrf_field(request)}'
            f"<input type='hidden' name='id' value='{esc(running.id)}'>"
            f"<input type='hidden' name='live' value='{esc(running.binding)}'>"
            "<button class='btn btn-primary'>Send the test message</button> "
            "<a class='btn btn-quiet' href='/config#notifiers'>Cancel</a></form>",
            active="/config",
            actions=sign_out_form(request),
        )

    @app.post("/config/notifiers/test/confirm", dependencies=[Depends(require_csrf)])
    def send_notifier_test(request: Request):
        """Send one test message through a running notifier and show what the destination answered; store nothing.

        The confirmation form says which notifier it was shown for, and only a form that carries the binding of the
        notifier running now is sent: a form for another one, one that lost the field and a request that never came
        from the confirmation page are refused before anything is counted or sent.
        """
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        form = form_body(request)
        running, refusal = running_notifier(request, form)
        if refusal is not None:
            return refusal
        # A missing field reads as empty and fails the comparison. It runs on bytes, like the form token's: a field is
        # attacker-supplied and a non-ASCII str is a TypeError.
        if not hmac.compare_digest(first(form, "live").encode("utf-8", "surrogatepass"), running.binding.encode()):
            notice = _notice(
                f"{safe_text(running.id)} changed after this confirmation was shown, so it is not the notifier you "
                "confirmed. Nothing was sent; ask for the test again to confirm the notifier that is running now.",
                "warning",
            )
            return notifier_test_page(request, notice, status_code=409)
        with test_throttle_lock:
            wait = test_throttle.refusal(running.notifier.id)
            if wait is None:
                # Counted before the send: one that raises or hangs may still have reached the destination.
                test_throttle.failed(running.notifier.id)
        if wait is not None:
            notice = _notice(
                f"{safe_text(running.id)} takes at most {TEST_SEND_MAX} test messages in "
                f"{TEST_SEND_WINDOW_SECONDS} seconds. Nothing was sent; try again in {wait} seconds.",
                "warning",
            )
            return notifier_test_page(request, notice, status_code=429, headers={"Retry-After": str(wait)})
        try:
            status = running.notifier.send(delivery_test_entry(running.cfg.language), http)
        except Exception as exc:  # an unreachable destination is the answer, not a traceback
            LOG.warning("test message through %s raised %s", log_safe(running.notifier.id), type(exc).__name__)
            detail = pipeline.redact(f"{type(exc).__name__}: {exc}", secret_values(running.cfg))
            return notifier_test_page(request, _notice(f"Not delivered: {esc(detail)}", "critical"))
        LOG.info("test message sent through %s: status %s", log_safe(running.notifier.id), status)
        if 200 <= status < 300:
            notice = _notice(f"Accepted: the destination answered {esc(status)}.", "ok")
        elif status == 0:
            notice = _notice("Not delivered: the destination did not answer.", "critical")
        else:
            notice = _notice(f"Not delivered: the destination answered {esc(status)}.", "critical")
        return notifier_test_page(request, f"<h2>{safe_text(running.id)}</h2>{notice}")

    def refuse_notifier(request: Request, form: dict[str, list[str]], message: str):
        """The configuration page again, with the notifier form as it was submitted and the reason it was refused.

        A typed credential is not part of what is given back, so the page says that it has to be typed again. A whole
        reference is: some rows have a reference field even when others take a typed value, and an empty one clears it.
        """
        draft = {name: value for name, value in form_draft(form).items() if not _credential_field(name)}
        entered = {name: first(form, name).strip() for name in form if _credential_field(name)}
        draft.update((name, value) for name, value in entered.items() if is_reference(value))
        if any(entered.values()) and not typed_secret_refusal(request):
            message = f"{sentence(message)} A credential field that is empty again has to be filled in again."
        return render_config(request, draft=draft, draft_section="notifiers", problem=message, status_code=400)

    def notifier_users(base: dict, identifier: str) -> list[str]:
        """The routing rules that name this notifier, as the routes form numbers them, and the default selection."""

        used = expand_text(identifier)

        def selects(selection: object) -> bool:
            return isinstance(selection, list) and any(expand_text(value) == used for value in selection)

        routes = base.get("routes")
        users = [
            f"routing rule {index}"
            for index, route in enumerate(routes if isinstance(routes, list) else [], start=1)
            if isinstance(route, dict) and selects(route.get("notifiers"))
        ]
        return [*users, "the default notifiers"] if selects(base.get("default")) else users

    def _save_notifiers(
        request: Request, overlay: dict, base: dict, form: dict, no_typing: str, local: Mapping[str, str]
    ):
        """``local`` says of each typed url why its address may not be used, or "" when it may."""
        entries = []
        panel = panel_notifier_ids(base.get("notifiers"))
        records = runtime.stored_secrets().records
        entered: dict[str, dict[str, str]] = {}

        def set_credential(entry: dict, key: str, value: str) -> None:
            """A whole reference stays one; anything else is a typed value, whose place the marker takes."""
            if is_reference(value) and value != STORED_SECRET_MARKER:
                entry[key] = value
            else:
                entry[key] = STORED_SECRET_MARKER
                entered.setdefault(entry["id"], {})[key] = value

        for entry in base.get("notifiers") or []:
            if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
                continue
            identifier = entry["id"]
            if f"remove:{identifier}" in form:
                if identifier not in panel:
                    return refuse_notifier(request, form, f"{identifier} is defined in the YAML file; remove it there.")
                users = notifier_users(base, identifier)
                if users:
                    return refuse_notifier(
                        request,
                        form,
                        f"{identifier} is used by {' and '.join(users)}; change the routes first, then remove it.",
                    )
                continue  # the save drops its stored credentials with it
            updated = dict(entry)
            # headers stay in the YAML (the overlay may not store a mapping that can carry a credential) and
            # are carried over by id when the overlay is merged.
            updated.pop("headers", None)
            for key in NOTIFIER_SECRET_KEYS:
                if key in updated and not (isinstance(updated[key], str) and is_reference(updated[key])):
                    updated.pop(key, None)
            updated["enabled"] = f"enabled:{identifier}" in form
            spec = notifier_spec(entry)
            if spec is not None:
                # Only a key the row rendered is the form's to set or clear; any other key stays as written.
                for key in notifier_form_keys(spec):
                    value = first(form, f"field:{identifier}:{key}").strip()
                    if isinstance(entry.get(key), list):
                        parts = [part.strip() for part in value.split(",") if part.strip()]
                        if parts:
                            updated[key] = parts
                        else:
                            updated.pop(key, None)
                    elif value:
                        updated[key] = value
                    else:
                        updated.pop(key, None)
                for key in spec.secret_keys if identifier in panel else ():
                    value = first(form, f"field:{identifier}:{key}").strip()
                    if f"remove-secret:{identifier}:{key}" in form:
                        if value:
                            return refuse_notifier(
                                request, form, f"{identifier}: either enter {key} or remove it, not both."
                            )
                        updated.pop(key, None)
                    elif value:
                        set_credential(updated, key, value)
                    elif (
                        (no_typing or "$" in identifier)  # a composed id takes references only, wherever it is saved
                        and key in notifier_row_references(spec)
                        and entry.get(key) != STORED_SECRET_MARKER
                        and f"typed:{identifier}:{key}" not in form  # drawn while typing was allowed: empty means keep
                    ):
                        updated.pop(key, None)  # the reference field shows what is set, so an empty one clears it
                marked = stored_secret_keys(updated)
                if (
                    marked
                    and identifier not in entered
                    and secrets_store.destination_changed(entry, updated, records.get(identifier))
                ):
                    # With a value entered, ``updated_records`` asks for the ones that are lacking.
                    return refuse_notifier(
                        request,
                        form,
                        f"{identifier}: the destination changed, so enter {', '.join(marked)} again in the same save. "
                        "A stored credential is sent only to the destination it was entered for."
                        + (f" {no_typing}" if no_typing else ""),
                    )
                for key in notifier_row_references(spec) if identifier not in panel else ():
                    value = first(form, f"field:{identifier}:{key}").strip()
                    if value:
                        updated[key] = value
                    else:
                        # An empty field stores no key: the merge carries a YAML secret over by id, so this form
                        # cannot strip a credential the file owns, exactly as it cannot delete a YAML header.
                        updated.pop(key, None)
                # A credential the YAML owns is not copied into the overlay, so the entry still has it.
                owned = () if identifier in panel else spec.secret_keys
                missing = [k for k in spec.required if k not in updated and not (k in owned and k in entry)]
                missing = missing if updated["enabled"] else []
                if missing:
                    return refuse_notifier(request, form, f"{identifier} ({spec.kind}) needs {', '.join(missing)}.")
                # Judge what the loader will see: the merge carries a YAML credential dropped above back in.
                merged = {**{key: entry[key] for key in owned if key in entry}, **updated}
                credentials = ("token", "username", "password")
                # The loader does not build a disabled entry, so one this save leaves as it was is not judged.
                if spec.kind == "ntfy" and (
                    updated["enabled"] or any(merged.get(key) != entry.get(key) for key in credentials)
                ):
                    has_token, has_username, has_password = (
                        merged.get(key) is not None
                        and (bool(merged[key].strip()) if isinstance(merged[key], str) else True)
                        for key in credentials
                    )
                    if has_token and (has_username or has_password):
                        return refuse_notifier(
                            request,
                            form,
                            f"{identifier} (ntfy): configure either token or username/password, not both.",
                        )
                    if has_username != has_password:
                        return refuse_notifier(
                            request,
                            form,
                            f"{identifier} (ntfy): username and password must both be set.",
                        )
            entries.append(updated)
        new, problem = new_notifier_from_form(form)
        if problem:
            return refuse_notifier(request, form, problem)
        if new is not None:
            for key in NOTIFIER_SPECS[new["type"]].secret_keys:
                if key in new:
                    set_credential(new, key, new[key])
            entries.append(new)
        if entered and no_typing:
            return refuse_notifier(request, form, no_typing)
        for identifier, values in entered.items():
            if "$" in identifier:
                return refuse_notifier(request, form, f"{identifier}: {COMPOSED_ID_REFUSAL}")
            kind = next(entry["type"] for entry in entries if entry["id"] == identifier)
            for key, value in values.items():
                try:
                    clean = secrets_store.clean_value(kind, key, value)
                except ConfigError as exc:
                    return refuse_notifier(request, form, f"{identifier}: {exc}")
                if key == "url" and (
                    problem := local.get(clean, "the lookup of its host did not finish. Try again later.")
                ):
                    return refuse_notifier(request, form, f"{identifier}: {problem}")
        overlay["notifiers"] = entries
        return commit_overlay(
            request, overlay, refuse=lambda message: refuse_notifier(request, form, message), secrets=entered
        )

    @app.post("/config/routes", dependencies=[Depends(require_csrf)])
    def save_routes_form(request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        form = form_body(request)
        with SETTINGS_LOCK:
            overlay, revision = saved_overlay()
            base, _ = form_document(overlay)
            stale = stale_form(request, form, base)
            if stale is not None:
                return stale
            return _save_routes(request, overlay, base, form)

    def _save_routes(request: Request, overlay: dict, base: dict, form: dict):
        """Replace the overlay's ``routes``/``default`` with the form's rows, or remove them when empty.

        An empty form means "use the YAML": the overlay keeps no routes block, so the rules written by hand
        stay in force. Everything else is written as given and judged by the one configuration validator --
        the only place where an overlay-added notifier's membership is known.
        """
        configured = base.get("routes")
        rows = max(ROUTE_FORM_ROWS, len(configured)) if isinstance(configured, list) else ROUTE_FORM_ROWS
        routes = []
        drawn = []  # every row in its place, so that a refused form keeps each row beside its stored rule
        secrets = secret_values(runtime.cfg)
        saved = overlay.get("routes")
        placeholders = set()  # the ones that stand for no value the form knows
        entered: list[tuple[int, dict, str, str]] = []  # every text the settings file does not have yet
        for index in range(1, rows + 1):
            prefix = f"route:{index}"
            match = {}
            stored = configured[index - 1] if isinstance(configured, list) and index <= len(configured) else None
            stored = stored.get("match") if isinstance(stored, dict) else None
            stored = stored if isinstance(stored, dict) else {}
            # The inputs show redacted text. An untouched one keeps a value that the settings file already has.
            for key in ("source", "product", "ids", "min_cvss", "epss_gte"):
                value = first(form, f"{prefix}:{key}").strip()
                written = str(stored.get(key, ""))
                shown = pipeline.redact(written, secrets)
                if saved is not None and value and value in (shown.strip(), written):
                    match[key] = stored[key]
                elif value:
                    entered.append((index, match, key, value))
                    if value != written and "[redacted]" in value:
                        placeholders.add((index, key))
            for key in ("source", "tag", "product", "ids"):
                value = first(form, f"{prefix}:{key}").strip()
                if value:
                    match.setdefault(key, value)
            for key in ("min_cvss", "epss_gte"):
                value = first(form, f"{prefix}:{key}").strip()
                if not value or key in match:
                    continue
                try:
                    match[key] = float(value)
                except ValueError:
                    # Stored as typed, so the validator refuses it with ``match.min_cvss must be a number`` and
                    # nothing is written, rather than the browser silently dropping the predicate.
                    match[key] = value
            kev = first(form, f"{prefix}:kev").strip()
            if kev in ("true", "false"):
                match["kev"] = kev == "true"
            elif kev:
                # Anything else is kept as typed so the merged validator refuses it with
                # ``routes[1]: match.kev must be true or false`` and nothing is written. Dropping it, as the
                # form used to, would silently broaden the rule to every message.
                match["kev"] = kev
            inv = [value.strip() for value in form.get(f"{prefix}:inventory", []) if value.strip()]
            if inv:
                match["inventory"] = inv
            selected = [value for value in form.get(f"{prefix}:notifiers", []) if value]
            drawn.append({"match": match, "notifiers": selected})
            if match or selected:  # an entirely empty row is not a rule
                routes.append(drawn[-1])
        default = [value for value in form.get("default", []) if value]
        if default and not routes:
            return page(
                "Not saved",
                "<p>A default selection needs at least one rule: with no rules every enabled notifier "
                "receives every message.</p><p>Add a rule, or leave the default empty to keep the YAML "
                "routing.</p>",
                active="/config",
                actions=sign_out_form(request),
                status_code=400,
            )
        if routes:
            overlay["routes"] = routes
            # Always stored with the rules: an empty default is a decision ("no fallback, so an unmatched
            # message goes to every enabled notifier"), and removing the key would restore the YAML default
            # the operator just cleared. An entirely empty form still removes both keys and keeps the YAML.
            overlay["default"] = default
        else:
            overlay.pop("routes", None)
            overlay.pop("default", None)

        def check(secrets: list[str]) -> str:
            """Refuse a credential, typed or of the YAML: the settings file must not get one, nor the page show it."""
            # Also the values from before a reload: a rotated credential that the YAML still spells out is one.
            known = RedactFilter((*secrets, *runtime._redactor.raw)).secrets
            reason = ""
            for index, match, key, value in entered:
                if (index, key) in placeholders or any(secret in value for secret in known):
                    match[key] = pipeline.redact(value, known)
                    reason = reason or (
                        f"routes[{index}]: match.{key} holds a configured secret, or [redacted] in place of one; "
                        "use another value, or change the routes in the YAML"
                    )
            return reason

        def refuse(message: str) -> HTMLResponse:
            return render_config(
                request, draft_section="routes", draft_routes=(drawn, default), problem=message, status_code=400
            )

        return commit_overlay(request, overlay, refuse=refuse, check=check)

    @app.post("/reload", dependencies=[Depends(require_csrf)])
    def reload_configuration(request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        if runtime.config_path is None:
            return page(
                "Not reloaded",
                "<p>This instance has no configuration file to reload.</p>",
                active="/config",
                actions=sign_out_form(request),
                status_code=400,
            )
        try:
            runtime.reload(blocking=False)
        except LockBusy:
            return page(
                "Reload refused",
                "<p>A pass or another reload is running, so the configuration was not reloaded; try again shortly.</p>"
                '<p><a href="/config">Back to configuration</a></p>',
                active="/config",
                actions=sign_out_form(request),
                status_code=409,
            )
        except (ConfigError, SourceError, StoreUnavailable) as exc:
            message = esc(pipeline.redact(str(exc), secret_values(runtime.cfg)))
            return page(
                "Reload refused",
                f"<p>{message}</p><p>The running configuration is unchanged.</p>",
                active="/config",
                actions=sign_out_form(request),
                status_code=400,
            )
        return RedirectResponse("/config", status_code=303)

    def render_config(
        request: Request,
        saved: int | None = None,
        add_notifier: str = "",
        add_source: str = "",
        *,
        draft: Mapping[str, str] | None = None,
        draft_section: str = "",
        draft_routes: tuple[list, list] | None = None,
        problem: str = "",
        result: str = "",
        status_code: int = 200,
    ):
        """The one configuration page: five anchored sections, each form carrying the state it was rendered from.

        ``add_notifier`` and ``add_source`` name the type whose form is open; an unknown name opens none and is
        never echoed. ``draft`` is a refused submission of the form in ``draft_section`` and ``problem`` says why
        it was refused: the page is drawn again and that form shows what was typed. When the configuration that
        this page reads is not the one that form was rendered from, the answer is the stale-form refusal instead: a
        draft beside the state of a save it never saw could overwrite that save. What it shows is only ever what
        was typed (a reference stays a reference), and a credential position gets back a whole reference or nothing.
        ``result`` is a notice already rendered, such as what a test of an unsaved source answered, shown above the
        sections.
        """
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        cfg = runtime.cfg
        try:
            saved_document = (
                load_settings_document(runtime.overlay_path)
                if runtime.overlay_path is not None
                else {"revision": 0, "settings": {}}
            )
            overlay_error = ""
        except ConfigError as exc:
            saved_document, overlay_error = {"revision": 0, "settings": {}}, esc(str(exc))
        saved_revision = int(saved_document["revision"])
        live_revision = int(runtime.overlay.get("revision", 0))
        # "Live" means this process loaded this file: the same revision and the same settings. A
        # hand-edit that kept the revision number is therefore not reported as applied.
        live_now = saved_revision == live_revision and saved_document["settings"] == runtime.overlay["settings"]
        applied = applied_settings()
        # The state marker can be older than the file (a save while a pass held the lock, then a restart), and a
        # revision number can be reused after the overlay is deleted and recreated: the timestamp is only
        # reported for the settings fingerprint the marker recorded.
        applied_now = applied.get("fingerprint") == settings_fingerprint(saved_document["settings"])
        applied_at = _when(applied.get("applied_at")) if applied_now else ""
        if saved_revision == 0 and not saved_document["settings"]:
            if live_revision:
                status = (
                    f"no overlay file; the live configuration still has revision <b>{live_revision}</b> — "
                    "press Reload to return to the YAML"
                )
            else:
                status = "no overlay saved; the YAML is the whole configuration"
        else:
            status = f"saved revision <b>{saved_revision}</b> · " + (
                "<b>live</b>" if live_now else f"NOT live (live revision <b>{live_revision}</b>)"
            )
            if applied_at:
                status += f" · last applied {esc(applied_at)}"
        # The forms edit the saved overlay, not the live snapshot: a revision saved while a pass held the lock
        # must stay visible and editable, and saving another section must not drop it.
        with SETTINGS_LOCK:
            document, form_error = form_document(dict(saved_document["settings"]))
        if problem:
            # Another process can save after the handler's own check. This compares the draft with the very read
            # the hidden form state below comes from, so the page never joins a draft with a save it did not see. A
            # save after this read is like one after the answer: the write refuses the form by its revision.
            stale = stale_form(request, form_body(request), document, saved_revision)
            if stale is not None:
                return stale
        if form_error and not overlay_error:
            overlay_error = form_error
        sources = document.get("sources")
        sources = sources if isinstance(sources, list) else []
        notifiers = document.get("notifiers")
        notifiers = notifiers if isinstance(notifiers, list) else []
        routes = document.get("routes")
        routes = routes if isinstance(routes, list) else []
        defaults = document.get("default")
        defaults = defaults if isinstance(defaults, list) else []
        if draft_routes is not None:
            routes, defaults = draft_routes
        added_ids = added_source_ids(dict(saved_document["settings"]))
        # Compared as the loader will see them: routing matches expanded values, and so does the warning.
        # Built-in Adobe Commerce bulletins permanently own ADOBE_SOURCE_ID, so routes stay recognised across reloads.
        configured_source_ids = {
            effective_id(entry) for entry in sources if isinstance(entry, dict) and isinstance(entry.get("id"), str)
        } | {core.ADOBE_SOURCE_ID}
        route_warnings = []
        for index, route in enumerate(routes, start=1):
            match = route.get("match") if isinstance(route, dict) else None
            written = match.get("source") if isinstance(match, dict) else None
            identifier = expand_text(written)
            if identifier and identifier not in configured_source_ids:
                # A rule for a source nobody configured can never fire. Staging a rule before its source is
                # legitimate, so this is reported rather than refused -- unlike an unknown tag, which no
                # configuration could ever match.
                route_warnings.append(
                    # The comparison needs the expanded value; the message shows what was written, which is a
                    # reference as often as a name -- and a reference is never a credential.
                    f"<li>Rule {index} matches source <code>{safe_text(written)}</code>, which no configured source "
                    "has: it stays inert until that source exists.</li>"
                )
        route_notice = _notice(f"<ul>{''.join(route_warnings)}</ul>", "warning") if route_warnings else ""
        banner = ""
        if saved is not None:
            if live_now and saved == live_revision:
                banner += _notice(f"Revision {esc(saved)} saved and live.", "ok")
            else:
                banner += _notice(
                    f"Revision {esc(saved)} saved but not live yet (live revision {esc(live_revision)}); "
                    "press Reload once the running pass finishes.",
                    "warning",
                )
        if overlay_error:
            banner += _notice(f"The overlay cannot be read: {overlay_error}", "critical")
        stored = runtime.stored_secrets()
        if stored.damaged:
            banner += _notice(
                f"{esc(stored.problem)}. Stored secrets are treated as missing, and no credential can be stored. Move "
                "that file away, then enter the credentials again.",
                "critical",
            )
        if problem:
            banner += _notice(
                f"Not saved: {esc(sentence(problem))} Nothing was written and the live configuration is unchanged. "
                f"<a href='#{esc(draft_section)}'>Go to the form</a>.",
                "critical",
            )
        banner += result
        status_tone = "ok" if live_now and saved_revision else ("warning" if saved_revision else "neutral")
        poll_text = document.get("poll_interval")
        # What the *saved* document means, not what the process is running: a save that landed while a pass
        # held the lock is not live yet, and rendering the live value would make the form resubmit it.
        poll_text = poll_text if isinstance(poll_text, str) else "15m"
        raw_thresholds = document.get("thresholds")
        raw_thresholds = raw_thresholds if isinstance(raw_thresholds, dict) else {}

        def threshold_text(key: str) -> str:
            """The block as written, round-trip safe: a ${NAME} reference stays one, a number keeps every digit.

            ``str`` of a float is what parses back to the same value -- a ``:g`` format would round
            ``7.500001`` to ``7.5`` and saving another field would silently change this one. A key neither file
            sets is the validator's default, never the live snapshot: a save that is not live yet must not look
            as though it were.
            """
            return esc(raw_thresholds.get(key, getattr(DEFAULT_THRESHOLDS, key)))

        def source_threshold_text(entry: dict, key: str) -> str:
            """A source's own number as written, or the empty string when that key follows the global block.

            An empty field is what "no override for this key" looks like: rendering the inherited value would
            make the browser resubmit it on the next save and silently turn an inheritance into an override,
            freezing the source at numbers the global block may no longer have.
            """
            block = entry.get("thresholds")
            return esc(block[key]) if isinstance(block, dict) and key in block else ""

        source_threshold_rows = "".join(
            f"<tr><td><b>{esc(entry['id'])}</b>"
            f"{" <span class='muted'>(disabled)</span>" if not enabled_flag(entry, runtime.environment) else ''}</td>"
            + "".join(
                f"<td><input type='text' size='5' name='source_threshold:{esc(entry['id'])}:{key}' "
                f"value='{source_threshold_text(entry, key)}' placeholder='{threshold_text(key)}' "
                f"aria-label='{esc(key)} for source {esc(entry['id'])}'></td>"
                for key in THRESHOLD_KEYS
            )
            + "</tr>"
            for entry in sources
            if isinstance(entry, dict) and isinstance(entry.get("id"), str)
        )
        yaml_document, yaml_error = form_document({})

        def choice_value(key: str, raw: object) -> str:
            """A configured rule value as the radios spell it; empty when it is none of them.

            Nothing else is returned, so a reference that expands to something unexpected is never rendered.
            """
            if isinstance(raw, str):
                raw = expand_text(raw)
            if key == "include_login_required":
                try:
                    return "true" if _bool_option(raw, key) else "false"
                except ConfigError:
                    return ""
            values = next(choices for name, _, choices in _RULE_CHOICES if name == key)
            return raw if isinstance(raw, str) and raw in dict(values) else ""

        def rule_fieldset(key: str, legend: str, choices: tuple, live: str, in_force: str) -> str:
            stored = saved_document["settings"]
            selected = choice_value(key, stored[key]) if key in stored else ""
            if key in runtime.overlay["settings"]:
                origin = "set in this panel"
            elif key in runtime.document:
                origin = "from config.yml"
            else:
                origin = "the default"
            default = {"include_login_required": False, "level_rule": LEVEL_RULES[0], "warnings": WARNINGS[0]}[key]
            beneath = "" if yaml_error else choice_value(key, yaml_document.get(key, default))
            unstated = "" if key in yaml_document else " (the default)"
            rows = [("", "Use the YAML value" + (f": {beneath}{unstated}" if beneath else ""), "")]
            rows += [(value, value, sentence) for value, sentence in choices]
            radios = "".join(
                f"<label class='choice'><input type='radio' name='{key}' value='{value}'"
                f"{' checked' if value == selected else ''}><span><b>{esc(title)}</b>"
                f"{'. ' + esc(sentence) if sentence else ''}</span></label>"
                for value, title, sentence in rows
            )
            if key == "warnings":
                minutes = runtime.cfg.warnings_at
                radios += (
                    "<p class='muted small'>The time of the daily summary is "
                    f"{minutes // 60:02d}:{minutes % 60:02d} local time (<code>warnings_at</code> in config.yml).</p>"
                )
            return (
                f"<fieldset><legend>{esc(legend)}</legend>"
                f"<p class='muted small'>{live}: <b>{esc(in_force)}</b> ({origin}).</p>{radios}</fieldset>"
            )

        rule = runtime.cfg.thresholds
        in_force = {
            "level_rule": ("Level rule in force", rule.level_rule),
            "include_login_required": ("Login setting in force", "true" if rule.include_login_required else "false"),
            "warnings": ("Warnings in force", runtime.cfg.warnings),
        }
        rule_fieldsets = "".join(
            rule_fieldset(key, legend, choices, *in_force[key]) for key, legend, choices in _RULE_CHOICES
        )
        if rule.level_rule == "takeover":
            rule_text = (
                "A CVE is <b>critical</b> when it is in KEV, when the vendor or the CVE record clearly says that it is "
                "exploited, when CISA records active exploitation or rates it "
                "automatable with total impact, or when a CVSS vector with a score of "
                f"{core.TAKEOVER_CVSS} or more says that it can be attacked over the network with no login and no user "
                "action, with a high impact on confidentiality or integrity. That bar is fixed. The first two numbers "
                "decide only together: a CVSS at or above the first with an EPSS score at or above the second is "
                "critical too. A completely measured CVE is recorded and watched but never sent when no vector "
                "states a high impact on confidentiality or integrity, CISA does not rate its technical impact total, "
                "and either every vector could be read or the score is below the third number."
            )
            if rule.include_login_required:
                rule_text += (
                    " <code>include_login_required</code> is on: the same attack with a login is critical from a score "
                    f"of {core.LOGIN_CVSS}."
                )
        else:
            rule_text = (
                "A CVE is <b>critical</b> when it is in KEV, when CISA records active "
                "exploitation, or when its CVSS is at or above the first number with a remote, unauthenticated, "
                "no-interaction vector, or an EPSS score at or above the second. A completely measured CVE below the "
                "third is recorded and watched but never sent."
            )
        source_threshold_table = (
            "<div class='scroll'><table><tr><th scope='col'>Source</th>"
            "<th scope='col'>Critical at CVSS</th><th scope='col'>Critical at EPSS</th>"
            f"<th scope='col'>Suppress below CVSS</th></tr>{source_threshold_rows}</table></div>"
            if source_threshold_rows
            else "<p class='muted small'>No source is configured, so no source can override the block.</p>"
        )

        hidden = document.get("hidden_source_hosts")
        hidden_text = "\n".join(str(host) for host in hidden) if isinstance(hidden, list) else ""
        raw_digest = document.get("digest", False)
        # Expanded the way the loader will read it: an unchecked box for a `${NAME}` reference that expands to
        # true would silently turn the digest off on the next save of this form.
        digest_text = (
            expand_text(raw_digest) if isinstance(raw_digest, str) else ("true" if raw_digest is True else "false")
        )
        digest_checked = " checked" if digest_text.strip().lower() in {"1", "true", "yes", "on"} else ""
        raw_quiet_hours = document.get("quiet_hours", "")
        quiet_hours_text = raw_quiet_hours if isinstance(raw_quiet_hours, str) else ""
        running = running_notifiers()[1] if runtime.config_path is not None else None
        draft_notifiers = draft if draft_section == "notifiers" else None
        if draft_notifiers is not None:
            add_notifier = draft_notifiers.get("new:type", add_notifier)
        draft_sources = draft if draft_section == "sources" else None
        if draft_sources is not None:
            add_source = draft_sources.get("new:type", add_source)
        # The rows come from the draft only when the refused form rendered rows, so an absent row is not read as an
        # unticked one.
        row_draft = (
            draft_sources
            if draft_sources is not None and any(name.startswith(SOURCE_ROW_FIELD_PREFIXES) for name in draft_sources)
            else None
        )
        chosen_source = SOURCE_SPECS.get(add_source)
        new_source = (
            new_source_form(chosen_source, draft_sources, prefix=prefix)
            if chosen_source is not None
            else "<h3>New source</h3><p class='muted small'>Choose a type in the table above: its form opens "
            "here with only the keys that type reads.</p>"
        )
        test_new_source = (
            "<button class='btn' type='submit' formaction='/config/sources/probe'>Test the new source</button>"
            if chosen_source is not None
            else ""
        )
        no_typing = typed_secret_refusal(request)
        secrets_note = (
            esc(no_typing)
            if no_typing
            else "A notifier added on this page can keep its credentials here: type the value itself instead of a "
            "reference. It is never shown again. An empty field keeps what is stored, and after an error you type the "
            "value again. The values are in <code>secrets.json</code> on the data volume. <b>The file is not "
            "encrypted, and backups of the data volume contain it.</b> ${NAME_FILE} is stronger, because it keeps the "
            "value off the volume. A typed url has to be https and public. A new destination (server, port, TLS, user "
            "name or room) needs the credentials again in the same save."
        )
        chosen = NOTIFIER_SPECS.get(add_notifier)
        new_notifier = (
            new_notifier_form(chosen, draft_notifiers, typed=not no_typing)
            if chosen is not None
            else "<h3>New notifier</h3><p class='muted small'>Choose a type in the table above: its form opens "
            "here with only the keys that type reads.</p>"
        )
        jump = (
            "<p class='muted small'>Jump to: "
            + " · ".join(
                f"<a href='#{anchor}'>{label}</a>"
                for anchor, label in (
                    ("settings", "Settings"),
                    ("thresholds", "Risk thresholds"),
                    ("sources", "Sources"),
                    ("notifiers", "Notifiers"),
                    ("routes", "Routes"),
                )
            )
            + "</p>"
        )
        csrf = csrf_field(request)
        fingerprint = form_fingerprint(document)
        # What this form was rendered from: the revision is the cross-process guarantee, the fingerprint the
        # broader check (a YAML edit or a deleted overlay moves no revision). Both travel on every form below.
        form_state = (
            f"<input type='hidden' name='revision' value='{saved_revision}'>"
            f"<input type='hidden' name='fingerprint' value='{fingerprint}'>"
        )
        try:
            scope_name = watchlist.display_path(cfg.watchlist_path, cfg.state_path)
            scope_link = f"<a href='/watchlist'><code>{esc(scope_name)}</code></a>"
        except SourceError as exc:
            # The document cannot even be inspected. Naming why is better than failing the whole page: every other
            # setting here still has to be editable, and the message is the one /watchlist and a pass would show.
            scope_link = f"<a href='/watchlist'>unavailable</a> ({esc(exc)})"
        model_error = f" Last error since the start: {esc(decide.last_error)}." if decide.last_error else ""
        body = (
            f"<div class='strip'><p class='muted small'>Live poll interval <b>{cfg.poll_interval_seconds}s</b> · "
            f"state <code>{esc(cfg.state_path)}</code> · scope {scope_link}"
            f" · decision model <b>{esc(decide.describe(cfg.decision_model))}</b> (set in config.yml only)."
            f"{model_error if cfg.decision_model else ''}</p>"
            f'<form method="post" action="/reload">{csrf}<button class="btn">Reload configuration</button></form>'
            "</div>"
            f"<p class='notice notice-{status_tone}'>Settings overlay: {status}</p>{banner}{jump}"
            "<h2 id='settings'><span class='sec-num'>01</span>Settings</h2>"
            f'<form method="post" action="/config/settings">{csrf}{form_state}'
            "<div class='fields'>"
            "<label class='poll'>Poll interval"
            f"<input type='text' name='poll_interval' value='{esc(poll_text)}'></label>"
            "<label>Hidden source hosts (one per line)"
            f"<textarea name='hidden_source_hosts' rows='3'>{esc(hidden_text)}</textarea></label>"
            "<label class='check'><input type='checkbox' name='digest' value='1'"
            f"{digest_checked}> One digest per pass</label>"
            "<label>Quiet hours (local time)"
            f"<input type='text' name='quiet_hours' value='{esc(quiet_hours_text)}' "
            "placeholder='22:00-07:00'></label>"
            "</div>"
            "<p class='muted small'>Poll interval: 15m, 30s or 12h. A digest sends one message per routing "
            "group, capped so every channel accepts it. Quiet hours hold non-critical messages until the window "
            "ends and never hold a critical one; an empty field means off.</p>"
            "<button class='btn btn-primary'>Save settings</button></form>"
            "<h2 id='thresholds'><span class='sec-num'>02</span>Risk thresholds</h2>"
            f'<form method="post" action="/config/thresholds">{csrf}{form_state}'
            "<div class='fields'>"
            "<label>Critical at CVSS"
            f"<input type='text' name='threshold:critical_cvss' size='5' value='{threshold_text('critical_cvss')}'>"
            "</label>"
            "<label>Critical at EPSS"
            f"<input type='text' name='threshold:critical_epss' size='5' value='{threshold_text('critical_epss')}'>"
            "</label>"
            "<label>Suppress below CVSS"
            "<input type='text' name='threshold:suppress_below_cvss' size='5' "
            f"value='{threshold_text('suppress_below_cvss')}'></label>"
            "</div>"
            f"{rule_fieldsets}"
            f"<p class='muted small'>{rule_text} An empty field uses the YAML value. A change applies "
            "to the next pass and sends nothing by itself: what is already watched is re-baselined instead of "
            "sending the backlog out.</p>"
            "<h3>Per-source overrides</h3>"
            f"{source_threshold_table}"
            "<p class='muted small'>A source may raise or lower the bar for its own items: it states only the "
            "numbers that differ, and an empty field follows the block above (shown greyed). Clearing every "
            "field removes the override. A block written in the YAML is shown here too and is edited on the same "
            "terms: the form cannot delete a number the file owns, but it can override it.</p>"
            "<button class='btn btn-primary'>Save thresholds</button> "
            "<a class='btn btn-quiet' href='/thresholds'>Preview a decision</a></form>"
            "<h2 id='sources'><span class='sec-num'>03</span>Sources</h2>"
            "<p class='muted small'>A source defined in the YAML keeps its keys there: this page edits its enable "
            "flag, its watch tag and its poll interval, and can test it. A source added here is stored whole in "
            "the settings overlay, so it needs no edit to a read-only config mount. The watch tag scopes a "
            "changedetection.io poll and is ignored by the other kinds. An interval of 30m thins this source's "
            "polling; an empty field uses the global poll interval, or two hours for an nvd_recent source, and "
            "alerts are never delayed by it.</p>"
            "<p class='muted small'>Every type can be added here. A <b>reference</b> key holds the name of an "
            "environment variable, written ${NAME} or ${NAME_FILE}, never the secret itself, and the variable has "
            "to be listed under <code>overlay_references</code> in the YAML file. Choose a type to open its form: "
            "it asks for that type's keys only and marks which are required.</p>"
            "<p class='muted small'>To start from the products you run, use <a href='/watchlist/products'>the product "
            "picker</a>: it adds products to the watchlist and their feeds here.</p>"
            f"{source_catalogue_table()}"
            f'<form method="post" action="/config/sources">{csrf}{form_state}'
            "<div class='scroll'><table><tr><th scope='col'>Source</th>"
            "<th scope='col' class='narrow'>Enabled</th>"
            "<th scope='col' class='tag-col'>Watch tag</th>"
            "<th scope='col' class='narrow'>Interval</th>"
            "<th scope='col'>Keys</th>"
            "<th scope='col' class='narrow'>Remove</th>"
            "<th scope='col' class='narrow'>Test</th>"
            f"</tr>{source_form_entries(sources, added_ids, row_draft)}</table></div>"
            f"{new_source}"
            f"<button class='btn btn-primary'>Save sources</button> {test_new_source}"
            "</form>"
            "<h3>Import OPML</h3>"
            f'<form method="post" action="/config/sources/opml">{csrf}{form_state}'
            "<label>Paste an OPML subscription list"
            "<textarea name='opml' rows='6'></textarea></label>"
            "<p class='muted small'>Every outline with an <code>xmlUrl</code> becomes an <code>rss</code> source. "
            "A feed already configured, or repeated in the document, is skipped and counted. A feed URL is "
            "checked exactly as a single add is, and nothing is written when the document cannot be read.</p>"
            "<button class='btn'>Add feeds from OPML</button></form>"
            "<h2 id='notifiers'><span class='sec-num'>04</span>Notifiers</h2>"
            "<p class='muted small'>Every type can be added here, and only a header has to be written in the YAML "
            "file. A <b>reference</b> key holds the name of an environment variable, written ${NAME} or "
            "${NAME_FILE}, and the variable has to be listed under "
            "<code>overlay_references</code> in the YAML file. A <b>YAML only</b> key is never written by this "
            "page. The row of a notifier the YAML defines edits its plain keys and a webhook's signing secret; its "
            "url and its other references are not edited here, and those of a notifier added here are "
            "set when the notifier is added or, where typing is possible, in its row. An smtp notifier whose "
            "password the YAML holds keeps its host, port and TLS flags from the YAML too, so a saved edit cannot "
            "send that password elsewhere. Any notifier whose YAML entry holds a credential alongside its "
            "<code>url</code> keeps that <code>url</code> from the YAML, and literal YAML secrets stay in the YAML.</p>"
            f"<p class='muted small'>{secrets_note}</p>"
            f"{notifier_catalogue_table()}"
            f'<form method="post" action="/config/notifiers">{csrf}{form_state}'
            # Enter in a field presses the first button of the form, which would be a row's test button.
            "<button class='skip' tabindex='-1' aria-hidden='true'>Save notifiers</button>"
            f"{notifier_form_entries(notifiers, running, draft_notifiers, typed=not no_typing)}"
            f"{new_notifier}"
            "<button class='btn btn-primary'>Save notifiers</button></form>"
            "<h2 id='routes'><span class='sec-num'>05</span>Routes</h2>"
            f'<form method="post" action="/config/routes">{csrf}{form_state}'
            f"{route_form_entries(routes, defaults, notifier_choices(notifiers))}"
            "<button class='btn btn-primary'>Save routes</button></form>"
            f"{route_notice}"
            "<p class='muted small'>The YAML file stays the source of every other setting; environment changes "
            "still need a restart.</p>"
        )
        return page("Configuration", body, active="/config", actions=sign_out_form(request), status_code=status_code)

    @app.get("/config", response_class=HTMLResponse)
    def config_page(request: Request, saved: int | None = None, add_notifier: str = "", add_source: str = ""):
        return render_config(request, saved, add_notifier, add_source)

    # --- the watchlist: the scope document, edited where it lives ------------------------------------------

    def watchlist_preview_form(values: Mapping[str, str]) -> str:
        """The read-only check: would the current scope keep this advisory, and which product matched it."""
        fields = "".join(
            f"<label>{esc(label)}<input type='text' name='{name}' value='{esc(values.get(name, ''))}'></label>"
            for name, label in (
                ("title", "Title"),
                ("link", "Link"),
                ("source_title", "Feed title"),
                ("summary", "Summary"),
                ("ids", "Identifiers, when a webhook declares them"),
            )
        )
        return (
            "<h2>Check an advisory</h2>"
            "<p class='muted small'>Paste an advisory's title and link to see whether the scope document keeps "
            "it, and which product matched. The fields are judged exactly as typed, because they stand in for "
            "what a pass sees after it fetches an entry; a feed normalises its own titles before that, so a "
            "copied title may differ by spacing. It checks the scope document this page shows, not edits you "
            "have not saved.</p>"
            "<form method='get' action='/watchlist'>"
            "<input type='hidden' name='preview' value='1'>"
            f"<div class='fields'>{fields}</div>"
            "<button class='btn'>Check it</button></form>"
        )

    def watchlist_preview_verdict(document: dict, values: Mapping[str, str]) -> str:
        """What the scope does with one advisory: ``core``'s own match and rule, so the answer cannot drift."""
        if not (values["title"].strip() or values["link"].strip()):
            return _notice("Give the advisory a title or a link to check.", "warning")
        from . import core  # lazy, like the other core use here: this module is imported before both

        policy = watchlist.parse_policy(document)
        item = core.Item(
            "preview",
            values["title"],
            values["link"],
            values["summary"],
            None,
            core.extract_ids(values["title"], values["summary"], values["link"], values["ids"]),  # as a source does
            source_title=values["source_title"],
        )
        matched = core.matched_products(item, policy)
        reason = core.filter_reason(item, policy)
        shown = f"<code>{esc(', '.join(matched))}</code>" if matched else "<span class='muted'>none</span>"
        configured = ", ".join(product.id for product in policy.products)
        facts = _facts(
            [
                ("Matched products", shown),
                ("Configured products", esc(configured) if configured else "<span class='muted'>none</span>"),
            ]
        )
        if reason:
            verdict = _notice(f"<b>Out of scope</b>: {esc(_SCOPE_REASONS[reason])}.", "warning")
        elif not policy.products:
            verdict = _notice(
                "<b>In scope</b>: no products are configured, so every advisory is judged (the Debian package "
                "patterns and the nginx.org keyword rule still apply).",
                "ok",
            )
        else:
            verdict = _notice(f"<b>In scope</b>: it matched {shown}.", "ok")
        return f"{verdict}{facts}"

    def watchlist_scope_page(
        request: Request,
        target: Path,
        *,
        exists: bool,
        rows: Sequence[Mapping[str, object]] | None = None,
        packages: Sequence[str] = (),
        excluded: Sequence[str] = (),
        new_row: Mapping[str, str] | None = None,
        expected: str = "",
        notices: str = "",
        extra: str = "",
    ):
        """The scope page: one form for the document, and whatever the caller renders below it.

        Shared by the read and by a refused save, so a refusal shows the rows exactly as they were submitted
        instead of the file they were edited from. ``rows=None`` is the unreadable-document answer: the strip
        and the reason, and no form, because there is nothing to edit against. ``exists`` is the caller's answer
        from :func:`watchlist.present`, so a path that cannot be inspected is decided once, where it can become a
        message, instead of inside a renderer.
        """
        strip = (
            "<div class='strip'><p class='muted small'>"
            f"Document <code>{esc(target)}</code>"
            + ("" if exists else " (not created yet)")
            + f" · {len(rows or ())} product{'s' if len(rows or ()) != 1 else ''} · read at the start of every "
            "pass, so a save applies to the next one</p>"
            "<div class='row-actions'><a class='btn' href='/watchlist/products'>Add products from the catalogue</a>"
            "<a class='btn' href='/config'>Configuration</a></div></div>"
        )
        if rows is None:
            return page("Watchlist", f"{strip}{notices}", active="/watchlist", actions=sign_out_form(request))
        try:
            state = load_state()
        except (SourceError, StoreUnavailable):
            state = None  # the scope can still be edited
        silence = _silence_notice(state, rows, excluded) if state is not None else ""
        pending = new_row or {}
        new_cells = "".join(
            f"<td><input type='text' size='{size}' name='new:{name}' value='{esc(pending.get(name, ''))}' "
            f"placeholder='{esc(hint)}' aria-label='new product {name}'></td>"
            for name, hint, size in (
                ("id", "nodejs", 16),
                ("aliases", "node.js, nodejs", _ALIASES_SIZE),
                ("domains", "nodejs.org", _DOMAINS_SIZE),
            )
        )
        body = (
            f"{strip}{notices}{silence}"
            "<h2>Products in scope</h2>"
            "<form method='post' action='/watchlist'>"
            f"{csrf_field(request)}<input type='hidden' name='fingerprint' value='{esc(expected)}'>"
            "<div class='scroll'><table><tr><th scope='col'>Product</th><th scope='col'>Aliases</th>"
            "<th scope='col'>Domains</th><th scope='col' class='narrow'>Last match</th>"
            "<th scope='col' class='narrow'>Remove</th></tr>"
            f"{_product_rows(rows, state)}<tr>{new_cells}<td></td><td class='muted small'>new</td></tr></table></div>"
            "<div class='fields'>"
            f"{_list_field('debian_packages', 'Debian source packages', packages)}"
            f"{_list_field('excluded_products', 'Excluded products', excluded)}"
            "</div>"
            "<p class='muted small'>A product matches when one of its aliases appears as a whole word in the "
            "advisory's title, summary or feed title, or when a link points at one of its domains or a "
            "subdomain. Aliases are comma-separated and may contain spaces and dots. With no products every "
            "advisory is judged, so a scope is what makes this instance quiet; an excluded product is dropped "
            "even when it also matches a product above, and a DSA title's package must match one of the package "
            "patterns. A save that changes the scope makes each source be read in full once, so nothing newly "
            f"in scope stays hidden behind a conditional request. {_WATCHLIST_HELP}</p>"
            "<button class='btn btn-primary'>Save watchlist</button></form>"
            f"{extra}"
        )
        return page("Watchlist", body, active="/watchlist", actions=sign_out_form(request))

    @app.get("/watchlist", response_class=HTMLResponse)
    def watchlist_page(request: Request, saved: str | None = None):
        """The product scope, read and edited where the document lives.

        One document, so a hand edit and this page cannot disagree, and a pass picks a save up on its next run
        because it loads the policy every pass. Its path is the YAML's ``watchlist:`` or the file beside the
        state file: ``/config`` is mounted read-only, so an installation that names no document is edited on
        the writable volume.
        """
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        cfg = runtime.cfg
        target = watchlist.editable_path(cfg.watchlist_path, cfg.state_path)
        params = request.query_params
        # As typed, not trimmed: the pass reads an advisory's own text, and the Debian rule anchors its title, so a
        # preview that tidied the input would answer for an advisory the pass would judge differently.
        values = {name: params.get(name) or "" for name in ("title", "link", "source_title", "summary", "ids")}
        notices = ""
        if saved is not None:
            notices += _notice(f"Scope <code>{esc(saved)}</code> saved. The next pass reads it.", "ok")
        try:
            # Read at the resolved name: it is the file a save creates, so the page and the pass agree on which
            # document they are talking about even when the configured name has a ``..`` the filesystem cannot walk.
            read_at, exists = watchlist.resolve_document(target)
        except SourceError as exc:
            # The path cannot even be inspected (a directory without the search bit, an I/O error). Answering
            # "absent" here would show the permissive default while the pass failed on the same path.
            notices += _notice(
                f"The scope cannot be inspected: {esc(exc)}. Nothing is judged by it and every pass fails until "
                "the path is readable; no document is created over it.",
                "critical",
            )
            return watchlist_scope_page(request, target, exists=True, notices=notices)
        if exists:
            try:
                document = watchlist.read_watchlist(read_at)
            except SourceError as exc:
                # A document that exists but does not read as a watchlist: naming it is the only honest answer,
                # and an editor over it would rewrite a file this program does not understand.
                notices += _notice(
                    f"The scope cannot be read: {esc(exc)}. Nothing is judged by it until the file is fixed, so "
                    "every pass fails; correct it by hand, or point <code>watchlist:</code> at another document.",
                    "critical",
                )
                return watchlist_scope_page(request, target, exists=exists, notices=notices)
            expected = watchlist.digest(document)
        else:
            expected = ""
            notices += _notice(
                "The configured watchlist file does not exist yet, so every pass fails until this is saved; "
                f"saving writes <code>{esc(target)}</code>."
                if cfg.watchlist_path is not None
                else "No scope is saved, so every advisory that arrives is judged. The fields below start from "
                f"the built-in default; saving writes <code>{esc(target)}</code>.",
                "warning",
            )
            try:
                document = watchlist.read_watchlist(watchlist.DEFAULT_DOCUMENT)
            except SourceError as exc:  # a packaging fault: the document shipped with the build is unreadable
                notices += _notice(
                    f"The built-in default cannot be read ({esc(exc)}), so this installation cannot show a scope. "
                    "Nothing is judged until it is fixed.",
                    "critical",
                )
                return watchlist_scope_page(request, target, exists=exists, notices=notices)
        if not exists and cfg.watchlist_path is not None:
            # A configured document that has not been created yet fails every pass, so checking an advisory
            # against the built-in default would answer for a scope the pass never applies.
            extra = _notice(
                f"There is nothing to check an advisory against: <code>{esc(target)}</code> does not exist, so "
                "every pass fails until it is saved.",
                "warning",
            )
        else:
            extra = watchlist_preview_form(values)
            if "preview" in params:
                extra += watchlist_preview_verdict(document, values)
        return watchlist_scope_page(
            request,
            target,
            exists=exists,
            rows=list(document["products"]),
            packages=document["debian_source_packages"],
            excluded=document["excluded_products"],
            new_row={},
            expected=expected,
            notices=notices,
            extra=extra,
        )

    @app.post("/watchlist", dependencies=[Depends(require_csrf)])
    def save_watchlist_form(request: Request):
        """Write the scope the form describes, unless the document or the page has moved on since.

        A refusal writes nothing and re-renders the rows as they were submitted, so a typo in one domain does
        not cost the whole edit. A save needs no reload: the pass reads the policy on every run.
        """
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        cfg = runtime.cfg
        target = watchlist.editable_path(cfg.watchlist_path, cfg.state_path)
        try:
            exists = watchlist.present(watchlist.document_path(target))
        except SourceError:
            # Uninspectable: the save below answers with the same message, and this page must not also claim the
            # document is missing.
            exists = True
        form = form_body(request)
        try:
            submitted, packages, excluded, new_row = _parse_watchlist_form(form)
        except _BadForm as exc:
            # A payload this page never emits: there is no edit to preserve, and guessing what it meant is how a
            # malformed request clears a scope instead of being refused.
            return page(
                "Not saved",
                f"<p>{esc(exc)}; reload <a href='/watchlist'>the watchlist</a> and make the change again.</p>",
                active="/watchlist",
                actions=sign_out_form(request),
                status_code=400,
            )
        expected = first(form, "fingerprint")
        # A row being removed in this same save does not collide with the new one: the id is freed first.
        duplicate = (
            any(row["id"] == new_row["id"] and not row["remove"] for row in submitted) if new_row["id"] else False
        )
        # A new row is only ignored when nothing was typed in it: aliases without an id would otherwise be saved
        # away as a success, leaving an installation that thinks it has a scope with none.
        partial = bool(any(new_row.values())) and not new_row["id"]
        notice = ""
        if partial:
            notice = _notice(
                "Not saved: the new product needs an id; the aliases and domains you typed are kept below. An id "
                "is lowercase letters, digits and hyphens, at least two characters.",
                "critical",
            )
        elif duplicate:
            # Refused before the document is built: ``parse_policy`` would call this an invalid identity,
            # which says nothing about the real mistake -- adding a product that already has a row.
            notice = _notice(
                f"A product <code>{esc(new_row['id'])}</code> already exists; edit it in its own row instead of "
                "adding it again.",
                "critical",
            )
        else:

            def build(current: dict | None) -> dict:
                """Merge the submission with the document it was rendered from, inside the save's lock."""
                base = current if current is not None else watchlist.read_watchlist(watchlist.DEFAULT_DOCUMENT)
                return _watchlist_document(submitted, packages, excluded, new_row, base)

            try:
                written = watchlist.save_watchlist(target, build, expected=expected)
            except _BadForm as exc:
                # The rows do not match the document this page was loaded from: the page rendered other rows, so
                # the submission is not an edit of it.
                return page(
                    "Not saved",
                    f"<p>{esc(exc)}; reload <a href='/watchlist'>the watchlist</a> and make the change again.</p>",
                    active="/watchlist",
                    actions=sign_out_form(request),
                    status_code=400,
                )
            except watchlist.StaleDocument:
                return page(
                    "Not saved",
                    "<p>The watchlist changed since this page was loaded. Reload "
                    "<a href='/watchlist'>the watchlist</a> and make the change again.</p>",
                    active="/watchlist",
                    actions=sign_out_form(request),
                    status_code=409,
                )
            except SourceError as exc:
                notice = _notice(f"Not saved: {esc(exc)}. {_WATCHLIST_HELP}", "critical")
            except OSError as exc:
                notice = _notice(
                    f"Not saved: <code>{esc(target)}</code> cannot be written ({esc(exc)}). Point "
                    "<code>watchlist:</code> at a file on the writable data volume, such as "
                    "<code>/data/watchlist.json</code>.",
                    "critical",
                )
            else:
                return RedirectResponse(f"/watchlist?saved={written[:8]}", status_code=303)
        return watchlist_scope_page(
            request,
            target,
            exists=exists,
            rows=submitted,
            packages=packages,
            excluded=excluded,
            new_row=new_row,
            expected=expected,
            notices=notice,
            # The page keeps its read-only check, empty: a refusal is a page, not a dead end.
            extra=watchlist_preview_form({}),
        )

    # --- the product picker: catalogue rows copied into the scope and the sources -------------------------

    def saved_scope() -> tuple[Path, dict | None]:
        """Where the scope is saved and the saved document, ``None`` when there is none yet."""
        cfg = runtime.cfg
        target = watchlist.editable_path(cfg.watchlist_path, cfg.state_path)
        read_at, exists = watchlist.resolve_document(target)
        return target, watchlist.read_watchlist(read_at) if exists else None

    def no_scope_notice() -> str:
        """Says on the dashboard that nothing narrows the advisories, until there is a product or an inventory."""
        try:
            document = saved_scope()[1]
        except SourceError:
            return ""  # every pass fails then, and the watchlist page says why
        if document is None and runtime.cfg.watchlist_path is not None:
            return ""  # the same: the configured file does not exist
        if (document and document["products"]) or inventory_view().active:
            return ""
        return _notice(
            "<strong>No products are listed and no inventory is imported.</strong> Every advisory of every source is "
            "judged. <a href='/watchlist/products'>Choose the products you run</a> to hear only about them."
        )

    def configured_feeds(overlay: dict) -> dict[str, bool]:
        """Each configured source URL and whether a source with that URL is switched on."""
        found: dict[str, bool] = {}
        for entry in saved_source_entries(overlay):
            url = expand_text(entry.get("url")).strip()
            if url:
                found[url] = found.get(url, False) or enabled_flag(entry, runtime.environment)
        return found

    def reads_debian(urls: Iterable[str]) -> bool:
        """Whether one of the source URLs is a Debian feed, so that the package patterns of the list matter."""
        hosts = [urllib.parse.urlsplit(url).hostname or "" for url in urls]
        return any(host == "debian.org" or host.endswith(".debian.org") for host in hosts)

    def product_picker_page(
        request: Request,
        audience: str = "",
        *,
        notice: str = "",
        ticked: Mapping[str, list[str]] | None = None,
        status_code: int = 200,
    ):
        """The checklist. No product or feed is ticked, except what a refused submission (``ticked``) had ticked."""
        # The page repeats the filter, so take the known value and not the text of the request.
        audience = next((key for key in products.AUDIENCES if key == audience), "")
        try:
            catalogue = products.load_catalogue()
            target, document = saved_scope()
        except SourceError as exc:
            # Offering a form here would build a list over a document this program cannot read.
            problem = _notice(
                f"Products cannot be added: {esc(exc)}. Nothing was saved. See <a href='/watchlist'>the watchlist</a>.",
                "critical",
            )
            return page(
                "Add products",
                problem,
                active="/watchlist",
                actions=sign_out_form(request),
                status_code=status_code,
            )
        overlay, revision = saved_overlay()
        base, _ = form_document(overlay)
        configured = configured_feeds(overlay)
        scope = document or {"products": [], "excluded_products": []}
        present = {row["id"] for row in scope["products"]}
        excluded_ids = {name.casefold() for name in scope["excluded_products"]}
        chosen = ticked or {}
        # A Debian source reads every package. Only the reader knows whether that is wanted or left over from a save
        # that stopped before the watchlist was written; without a saved list nobody has chosen it yet.
        every_package = document is None or "*" in document["debian_source_packages"]
        can_narrow = every_package and reads_debian(configured) and present <= {p.id for p in catalogue.products}
        narrow = "narrow" in chosen if ticked is not None else document is None
        # A listed product whose Debian advisories the list drops: a save that stopped before the watchlist was
        # written, or a Debian source that came with another product.
        dropped = {
            product.id: ", ".join(products.missing_packages(product, document["debian_source_packages"]))
            for product in catalogue.products
            if document is not None and product.id in present - excluded_ids and reads_debian(configured)
        }

        def box(name: str, value: str, label: str) -> str:
            checked = " checked" if value in chosen.get(name, ()) else ""
            return (
                f"<label class='check'><input type='checkbox' name='{name}' "
                f"value='{esc(value)}'{checked}> {label}</label>"
            )

        def feed_line(feed: products.Feed, offer: str, packages: str = "") -> str:
            shown = f"<span class='mono small'>{esc(feed.url)}</span>"
            if not feed.security_only:
                shown += " " + _badge("release news, noisy", "warning")
            if feed.url in configured:
                state = _badge("already a source", "ok") if configured[feed.url] else _badge("source is off", "warning")
                if packages and offer and reads_debian([feed.url]):
                    return offer.format(f"{shown} {state} add its Debian packages to your list: {esc(packages)}")
                return f"<p>{shown} {state}</p>"
            return offer.format(shown) if offer else f"<p>{shown}</p>"

        rows = []
        for product in catalogue.products:
            if audience and audience not in product.audiences:
                continue
            excluded = product.id in excluded_ids
            if excluded:
                name = f"<b>{esc(product.name)}</b> {_badge('excluded in your list', 'warning')}"
            elif product.id in present:
                name = f"<b>{esc(product.name)}</b> {_badge('in your list', 'ok')}"
            else:
                name = box("product", product.id, f"<b>{esc(product.name)}</b>")
            cells = []
            for feed in product.feeds:
                if excluded:
                    offer = ""
                elif feed.security_only and product.id not in present:
                    offer = "<p>{} <span class='muted small'>added with the product</span></p>"
                else:
                    offer = box("feed", f"{product.id} {feed.url}", "{}")
                cells.append(feed_line(feed, offer, dropped.get(product.id, "")))
            if not product.feeds:
                cells.append("<p class='muted'>no feed of its own; found only through a broad source</p>")
            elif not any(feed.security_only for feed in product.feeds):
                cells.append("<p class='muted'>no security feed of its own; use its release news or a broad source</p>")
            audiences = ", ".join(products.AUDIENCES[key] for key in product.audiences)
            rows.append(
                f"<tr><td>{name}<br><code>{esc(product.id)}</code></td><td>{esc(audiences)}</td>"
                f"<td>{''.join(cells)}</td></tr>"
            )
        options = "".join(
            f"<option value='{esc(key)}'{' selected' if key == audience else ''}>{esc(label)}</option>"
            for key, label in {"": "All", **products.AUDIENCES}.items()
        )
        narrows = (
            ""
            if present
            else _notice(
                (
                    "The configured watchlist does not exist, so every pass fails and nothing is judged. <b>Saving one "
                    "product creates it</b>: an advisory that matches no listed product is then dropped."
                    if document is None and runtime.cfg.watchlist_path is not None
                    else "Your product list is empty now, so no advisory is dropped for its product; the exclusions "
                    "and Debian packages on <a href='/watchlist'>the watchlist</a> apply all the same. <b>Saving one "
                    "product narrows the scope</b>: an advisory that matches no listed product is then dropped, also "
                    "from the sources you already have."
                )
                + (
                    ""
                    if document is not None
                    else " You already have a Debian source: the box above the button says which of its advisories "
                    "you keep."
                    if reads_debian(configured)
                    else " Debian advisories are kept only for the packages of the products you tick, if those "
                    "products have any."
                ),
                "warning",
            )
        )
        if present and "*" in scope["debian_source_packages"]:
            narrows = _notice(
                "Your list accepts <b>every Debian package</b> (<code>*</code>). "
                + (
                    "Tick the box above the button to keep only the packages of your products."
                    if can_narrow
                    else "This page does not change that. To narrow it, edit the packages on "
                    "<a href='/watchlist'>the watchlist</a>."
                    if reads_debian(configured)
                    else "You have no Debian source yet, so it has no effect. When you add the first one here, the "
                    "pattern stays, because your list has a product that is not in this catalogue. Replace it on "
                    "<a href='/watchlist'>the watchlist</a> with the packages you run."
                    if present - {product.id for product in catalogue.products}
                    else "You have no Debian source yet, so it has no effect. When you add the first one here, the "
                    "pattern gives way to the packages of your products."
                ),
                "warning",
            )
        see_all = " Choose the audience All to see every row." if audience else ""
        lacking = [
            product.name
            for product in catalogue.products
            if product.id in present - excluded_ids
            and any(feed.security_only and feed.url not in configured for feed in product.feeds)
        ]
        if lacking:
            narrows += _notice(
                f"In your list, but a security feed of theirs is not among your sources: {esc(', '.join(lacking))}. "
                f"Tick the feed below to add it.{see_all}",
                "warning",
            )
        unread = [product.name for product in catalogue.products if dropped.get(product.id)]
        if unread:
            narrows += _notice(
                "In your list, but the list drops the Debian advisories about their packages: "
                f"{esc(', '.join(unread))}. Tick the Debian feed below to add the packages.{see_all}",
                "warning",
            )
        broad = feed_line(catalogue.broad_feed, box("broad", "1", "{}"))
        body = (
            f"<div class='strip'><p class='muted small'>Document <code>{esc(target)}</code> · "
            f"{len(present)} products in your list</p><a class='btn' href='/watchlist'>Watchlist</a></div>"
            f"{notice}{narrows}"
            "<p>Tick the products you run. A product is added to your watchlist together with its security feeds. "
            "Feeds marked <b>release news, noisy</b> are not only about security and are added only when you tick "
            "them. After saving, the rows and the sources are yours: a later version of this program does not change "
            "them.</p>"
            "<form class='toolbar' method='get' action='/watchlist/products'>"
            f"<label>Audience<select name='audience'>{options}</select></label>"
            "<div class='toolbar-actions'><button class='btn'>Filter</button></div></form>"
            "<p class='muted small'>Save before you change the audience: the filter loads the page again and "
            "clears the ticks.</p>"
            f"<form method='post' action='/watchlist/products'>{csrf_field(request)}"
            f"<input type='hidden' name='audience' value='{esc(audience)}'>"
            f"<input type='hidden' name='scope' value='{esc(watchlist.digest(document) if document else '')}'>"
            f"<input type='hidden' name='revision' value='{revision}'>"
            f"<input type='hidden' name='fingerprint' value='{form_fingerprint(base)}'>"
            "<div class='scroll'><table><tr><th scope='col'>Product</th><th scope='col'>Audience</th>"
            f"<th scope='col'>Feeds</th></tr>{''.join(rows)}</table></div>"
            f"<h2>Broad source</h2>{broad}"
            "<p class='muted small'>The GitHub advisory feed covers packages from npm, PyPI, Composer and other "
            "ecosystems. Its limit: it is one large list without a product filter, so your watchlist does the "
            "filtering, and it does not cover appliances or advisories that a project publishes only on its own "
            "pages. It needs at least one product in your list.</p>"
            "<p class='muted small'>Adobe's own Magento and Adobe Commerce bulletins are a built-in reader, not a "
            "feed: set <code>adobe_commerce: true</code> in the YAML file.</p>"
            + (
                "<p><label class='check'><input type='checkbox' name='narrow' value='1'"
                f"{' checked' if narrow else ''}> Keep Debian advisories only for the packages of my products, "
                "not for every package</label></p>"
                if can_narrow
                else ""
            )
            + "<button class='btn btn-primary'>Add to my list</button></form>"
        )
        return page("Add products", body, active="/watchlist", actions=sign_out_form(request), status_code=status_code)

    @app.get("/watchlist/products", response_class=HTMLResponse)
    def product_picker(
        request: Request, audience: str = "", products_added: int = -1, sources_added: int = 0, narrowed: int = 0
    ):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        notice = ""
        if products_added >= 0:
            notice = _notice(
                f"Saved. Products added: {products_added}. Sources added: {sources_added}. "
                "<a href='/config'>Configuration</a> says whether the new sources are live yet.",
                "ok",
            )
        if narrowed:
            notice += _notice(
                "Debian advisories are now kept only for the packages listed on <a href='/watchlist'>the "
                "watchlist</a>. Add the packages of any other product you run.",
                "warning",
            )
        return product_picker_page(request, audience, notice=notice)

    @app.post("/watchlist/products", dependencies=[Depends(require_csrf)])
    def save_product_picks(request: Request):
        """Add the feeds of the ticked products to the sources, then the products to the scope.

        The two documents are not one transaction. Everything that can refuse is asked before the first write, and
        the scope is last: a product in the list without its feeds would look covered and bring no alert, while an
        interrupted save leaves it unticked here. The new sources go live only after the scope is written, because
        without a scope they would judge everything they carry.
        """
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        form = form_body(request)

        def refuse(message: str, status_code: int = 400):
            return product_picker_page(
                request,
                first(form, "audience"),
                notice=_notice(f"Nothing was saved: {message}", "critical"),
                ticked=form,
                status_code=status_code,
            )

        def changed():
            return page(
                "Not saved",
                "<p>The watchlist or the configuration changed since this page was loaded. Nothing was saved. Open "
                "<a href='/watchlist/products'>the product picker</a> again and repeat the change.</p>",
                active="/watchlist",
                actions=sign_out_form(request),
                status_code=409,
            )

        try:
            revision = submitted_revision(form)
        except ValueError:
            revision = None
        if revision is None:
            return refuse("this form carries no overlay revision that can be checked; reload the page.")
        try:
            catalogue = products.load_catalogue()
        except SourceError as exc:
            return refuse(esc(exc))
        by_id = {product.id: product for product in catalogue.products}
        picked = set(form.get("product", ()))
        ticked = [tuple(value.partition(" ")[::2]) for value in form.get("feed", ())]
        offered = {(product.id, feed.url) for product in catalogue.products for feed in product.feeds}
        if picked - set(by_id) or set(ticked) - offered:
            return refuse("the form names a product or a feed that this page does not offer.")
        wanted = [feed.url for key in by_id if key in picked for feed in by_id[key].feeds if feed.security_only]
        wanted += [url for _, url in ticked]
        if "broad" in form:
            wanted.append(catalogue.broad_feed.url)
        wanted = list(dict.fromkeys(wanted))
        # Outside the lock: each check is a DNS lookup, which answers at the resolver's pace.
        problems = {url: added_source_error({"type": "rss", "url": url}) for url in wanted}

        with SETTINGS_LOCK:
            overlay, saved_revision = saved_overlay()
            base, _ = form_document(overlay)
            try:
                target, document = saved_scope()
            except SourceError as exc:
                return refuse(esc(exc))
            expected = first(form, "scope")
            if (
                revision != saved_revision
                or first(form, "fingerprint") != form_fingerprint(base)
                or expected != (watchlist.digest(document) if document else "")
            ):
                return changed()
            # The reload after the save would follow the file: the products would go to the old list and stay unread.
            if any(base.get(key) != runtime.document.get(key) for key in ("watchlist", "state_path")):
                return refuse(
                    "the configuration file names another place for the watchlist, and that change is not live yet. "
                    "Restart the program, then open this page again."
                )
            present = {row["id"] for row in document["products"]} if document else set()
            touched = {key for key in by_id if key in picked or any(key == name for name, _ in ticked)}
            orphans = sorted(touched - picked - present)  # like ``excluded``, ids of the catalogue
            if orphans:
                return refuse(f"tick the product as well as its feed: {esc(', '.join(orphans))}.")
            excluded = sorted(touched & {name.casefold() for name in document["excluded_products"]}) if document else []
            if excluded:
                return refuse(f"your watchlist excludes {esc(', '.join(excluded))}; remove the exclusion first.")
            if not (picked or present):
                return refuse("tick at least one product. A source without a product list would judge everything.")
            configured = configured_feeds(overlay)
            new_feeds = [url for url in wanted if url not in configured]
            scope = products.extend_scope(
                document,
                [by_id[key] for key in by_id if key in touched],
                listed=[by_id[key] for key in by_id if key in present],
                narrow_packages="narrow" in form if reads_debian(configured) else reads_debian(new_feeds),
            )
            if "narrow" in form and "*" in scope["debian_source_packages"]:
                return refuse(
                    "the box for the Debian packages has no effect, because no product in your list has a Debian "
                    "package. Clear the box to keep every Debian advisory, or tick a product that has one."
                )
            narrowed = (
                document is not None
                and "*" in document["debian_source_packages"]
                and "*" not in scope["debian_source_packages"]
            )
            if not new_feeds and scope == document:
                return refuse("nothing new was ticked.")
            for url in new_feeds:
                if problems[url]:
                    return refuse(f"{esc(url)}: {esc(problems[url])}.")
            if new_feeds and (runtime.config_path is None or runtime.overlay_path is None):
                return refuse("this instance has no configuration file, so it cannot store a source.")

            added = len(picked - present)
            sources_saved = False

            def sources_failed(reason: str, status_code: int = 400):
                return page(
                    "Not saved",
                    _notice(f"The sources could not be saved: {esc(reason)}. Nothing was changed.", "critical")
                    + "<p>Open <a href='/watchlist/products'>the product picker</a> again to repeat it.</p>",
                    active="/watchlist",
                    actions=sign_out_form(request),
                    status_code=status_code,
                )

            def save_sources() -> None:
                nonlocal sources_saved
                if not new_feeds:
                    return
                taken = effective_plugin_ids(overlay)
                entries = [entry for entry in (overlay.get("sources_added") or []) if isinstance(entry, dict)]
                for url in new_feeds:
                    entry = {"id": derive_source_id(url, "rss", taken), "type": "rss", "url": url}
                    taken.add(entry["id"])
                    entries.append(entry)
                overlay["sources_added"] = entries
                result = commit_overlay(request, overlay, refuse=sources_failed, apply=False)
                if result.status_code == 409:
                    result = sources_failed("the configuration changed since this page was loaded", 409)
                if result.status_code != 303:
                    raise _SourcesRefused(result)
                sources_saved = True

            try:
                # Also when only sources change: they are judged by the list, so it must still be the one shown.
                watchlist.save_watchlist(target, lambda _current: scope, expected=expected, before_write=save_sources)
            except _SourcesRefused as exc:
                return exc.response
            except watchlist.StaleDocument:
                return changed()
            except SourceError as exc:
                return refuse(
                    f"the watchlist was refused: {esc(exc)}. Tick fewer products, or remove rows on "
                    "<a href='/watchlist'>the watchlist</a>."
                )
            except OSError as exc:
                reason = (
                    f"<code>{esc(target)}</code> cannot be written ({esc(exc)}). Point <code>watchlist:</code> at a "
                    "file on the writable data volume."
                )
                if not sources_saved:
                    return refuse(reason)
                return page(
                    "Products not saved",
                    _notice(f"The new sources were saved, but <b>the products were not</b>: {reason}", "critical")
                    + "<p>Your watchlist is as it was. Open <a href='/watchlist/products'>the product picker</a> "
                    "again and tick the products again. If a Debian source was added, look at the box above the "
                    "button too.</p>",
                    active="/watchlist",
                    actions=sign_out_form(request),
                    status_code=500,
                )
            finally:
                if sources_saved:
                    apply_overlay(saved_revision + 1, list(secret_values(runtime.cfg)))
        return RedirectResponse(
            f"/watchlist/products?products_added={added}&sources_added={len(new_feeds)}"
            + ("&narrowed=1" if narrowed else ""),
            status_code=303,
        )

    #: The preview's numeric fields and the range each accepts, so a hand-written URL cannot raise a 500.
    PREVIEW_RANGES = {"cvss": (0.0, 10.0), "epss": (0.0, 1.0)}

    @app.get("/thresholds", response_class=HTMLResponse)
    def threshold_preview(request: Request):
        """What one advisory would be judged as, and where it would go, under the thresholds in force.

        A read: it renders the numbers the running configuration loaded -- the previewed source's own block when
        it has one, and the global block otherwise -- and calls the same ``core.level_of`` and
        ``routing.select`` the pass calls, so the answer cannot drift from the decision it describes. Nothing is
        written and no state is read, so the link can be shared and repeated.

        ``kind=escalation`` previews the later message ``core.reevaluate`` queues for a watched CVE instead. That
        message is routed with no source and no product, so it is selected with an entry that has neither, and
        the page lists the rules that name one because they never apply to it. Whether the daily pass sends the
        escalation at all depends on state this page does not read, and the page says so.
        """
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        from . import core, routing  # lazy, like the other core use here: this module is imported before both

        cfg = runtime.cfg

        def number(name: str) -> float | None:
            raw = (request.query_params.get(name) or "").strip()
            if not raw:
                return None
            low, high = PREVIEW_RANGES[name]
            try:
                value = float(raw)
            except ValueError:
                raise HTTPException(status_code=400, detail=f"{name} must be a number") from None
            if not math.isfinite(value) or not low <= value <= high:
                raise HTTPException(status_code=400, detail=f"{name} must be between {low:g} and {high:g}")
            return value

        cvss = number("cvss")
        epss = number("epss")
        kev_choice = (request.query_params.get("kev") or "").strip()
        if kev_choice not in ("", "yes", "unknown"):
            raise HTTPException(status_code=400, detail="kev must be empty, yes or unknown")
        inventory_choice = (request.query_params.get("inventory") or "").strip()
        if inventory_choice not in ("", *applicability.STATUSES):
            raise HTTPException(status_code=400, detail="inventory must be empty, applies, not_affected or unknown")
        ssvc = (request.query_params.get("ssvc") or "").strip()
        if ssvc not in ("", "active"):
            raise HTTPException(status_code=400, detail="ssvc must be empty or active")
        automatable = (request.query_params.get("automatable") or "").strip()
        if automatable not in ("", "yes", "no"):
            raise HTTPException(status_code=400, detail="automatable must be empty, yes or no")
        impact = (request.query_params.get("impact") or "").strip()
        if impact not in ("", "partial", "total"):
            raise HTTPException(status_code=400, detail="impact must be empty, partial or total")
        lookup_failed = request.query_params.get("lookup_failed") == "1"
        kind = (request.query_params.get("kind") or "").strip()
        if kind not in ("", "escalation"):
            raise HTTPException(status_code=400, detail="kind must be empty or escalation")
        escalation = kind == "escalation"
        remote = request.query_params.get("remote") == "1"
        vector = (request.query_params.get("vector") or "").strip()
        source = (request.query_params.get("source") or "").strip()
        product = (request.query_params.get("product") or "").strip()
        # A rule can match on the advisory's identifiers, so they are an input of the routing answer, not a
        # constant: a preview that invented one would predict a destination the real message never reaches.
        ids_text = (request.query_params.get("ids") or "").strip()
        identifiers = [part for part in re.split(r"[,\s]+", ids_text) if part]

        def choice(value: str, label: str, current: str) -> str:
            return f"<option value='{esc(value)}'{' selected' if value == current else ''}>{esc(label)}</option>"

        configured = [str(entry.get("id", "")) for entry in cfg.sources if isinstance(entry, dict)]
        source_options = choice("", "(none)", source) + "".join(
            choice(identifier, identifier, source) for identifier in configured
        )
        if source and source not in configured:
            # A shared link can outlive the source it names. Keep the value, marked, so the routing answer stays
            # true to what was asked instead of silently previewing a message from no source at all.
            source_options += choice(source, f"{source} (not configured)", source)
        result = ""
        # The source decides which rules judge the item, exactly as the pass does: its own block if it states
        # one, the global block for a source that does not or an id this configuration does not define.
        thresholds = cfg.thresholds_for(source)
        takeover = thresholds.level_rule == "takeover"
        # An escalation is about one CVE, the one its watch entry is keyed by, and names no other identifier.
        escalated = sorted({identifier.upper() for identifier in identifiers if core.CVE_RE.fullmatch(identifier)})
        one_cve = not identifiers or {identifier.upper() for identifier in identifiers} == set(escalated[:1])
        if "preview" in request.query_params and not escalation and not one_cve:
            # A pass reads the record of each GHSA and vendor id, and ``core.judge`` rates every CVE by its own numbers.
            # One typed set of numbers cannot stand for them, so the page gives no level instead of a wrong one.
            result = "<h2>Result</h2>" + _notice(
                "The level and the route cannot be predicted for these ids. The page looks nothing up, and the numbers "
                "above are those of one CVE: an advisory-level score is not a CVE measurement. A pass reads the "
                "records of the other ids, rates every CVE and every advisory without one, and the highest level "
                "decides. Give exactly one CVE id, or no id.",
                "warning",
            )
        elif "preview" in request.query_params:
            facts = core.CveFacts(cvss, ssvc or None, epss, None, not lookup_failed, remote_unauth=remote)
            if takeover:
                # The typed score and vector are the one provider statement; without a vector it is an unreadable one.
                stated = cvss is not None or vector
                points = {"Automatable": automatable, "Technical Impact": impact}
                evidence = {
                    "cvss": [["preview", "", cvss, vector]] if stated else [],
                    "ssvc": {point: value for point, value in points.items() if value},
                }
                facts = replace(facts, evidence=evidence)
            # An escalation never comes from an unread catalogue alone (``core.reevaluate``).
            kev_known = kev_choice != "unknown" or (takeover and escalation)
            level, reason = core.level_of(facts, kev_choice == "yes", kev_known, thresholds=thresholds)
            detail = core.level_detail(facts, kev_known, thresholds=thresholds)
            line = core.metrics_line(cvss, epss, None, ssvc or None, kev_choice == "yes")
            if lookup_failed:  # as the pass marks a CVE it could not measure completely
                line = core.messages.text(core.DEFAULT_LANGUAGE, "judge.unscored", line=line, count=1)
            # ``core.reevaluate`` queues an escalation for a CVE that now judges critical, or warning with a measured
            # score at or above the floor or a high impact. For any other facts it records the verdict and sends
            # nothing.
            rises = level == "warning" and core.warning_is_news(facts, thresholds)
            panel = cfg.warnings != "immediately"
            # A failed lookup changes nothing for a watched CVE unless the facts already decide it.
            rises = rises and not lookup_failed
            escalates = level == "critical" or (rises and not panel)
            # Without a CVE id and without a score nothing can raise the advisory later, so the panel does not keep it.
            measurable = bool(escalated) or cvss is not None
            kept = panel and level == "warning" and not escalation and measurable
            fate = "recorded in the panel and no message is sent" if kept else "sent as a warning"
            # As ``core.queue_summary`` judges it: an unread catalogue alone does not list a CVE.
            listed = kept and cfg.warnings == "daily"
            listed = listed and core.level_of(facts, False, True, thresholds=thresholds)[0] != "suppressed"
            if listed:
                fate = "recorded in the panel and listed in the next daily summary"
            decisions = {
                "kev": "the CVE is in the CISA KEV catalog: exploitation observed in the wild.",
                "ssvc": "CISA records active exploitation (SSVC).",
                "remote": f"CVSS is at or above {thresholds.critical_cvss} with a remote, unauthenticated, "
                "no-interaction vector.",
                "epss": f"CVSS is at or above {thresholds.critical_cvss} and EPSS is at or above "
                f"{thresholds.critical_epss}.",
                "takeover": "the vector says that it can be attacked over the network with no login and no user "
                "action, with a high impact on confidentiality or integrity, and the score is at or above "
                f"{core.TAKEOVER_CVSS}.",
                "login": "the vector says that anyone with a login can attack it over the network, with a high impact "
                f"on confidentiality or integrity, and the score is at or above {core.LOGIN_CVSS}.",
            }
            if reason == "takeover" and automatable == "yes" and impact == "total":
                decisions["takeover"] = "CISA rates it automatable with total impact (SSVC)."
            if reason in decisions:
                why = decisions[reason]
            elif level == "critical":
                why = f"the advisory's own severity is at or above {thresholds.critical_cvss} and no vector was read."
            elif takeover:
                if escalation:
                    outcome = (
                        "but a CVE whose first message recorded it as suppressed is escalated as a warning"
                        if escalates
                        else "but a CVE whose first message recorded it as suppressed is recorded in the panel, and no "
                        "escalation is queued"
                        if rises
                        else "so no escalation is queued"
                    )
                elif level == "suppressed":
                    outcome = "so it is recorded and watched and no message is sent"
                else:
                    outcome = f"so it is {fate}"
                why = f"no critical rule matches ({detail}), {outcome}."
            elif escalation and lookup_failed:
                why = (
                    "no CVE, score or exploitation signal reaches the critical rules, and a lookup failed, so no "
                    "escalation is queued."
                )
            elif escalation and rises and panel:
                why = (
                    "no CVE, score or exploitation signal reaches the critical rules, but the score is at or above "
                    "the suppression floor, so a CVE whose first message recorded it as suppressed is recorded in "
                    "the panel and no escalation is queued."
                )
            elif escalation and not escalates:
                why = (
                    "no CVE, score or exploitation signal reaches the critical rules, and the score is unknown or "
                    "below the suppression floor."
                )
            elif escalation:
                why = (
                    "no CVE, score or exploitation signal reaches the critical rules, but the score is at or above "
                    "the suppression floor, so a CVE whose first message recorded it as suppressed is escalated as "
                    "a warning."
                )
            elif level == "suppressed":
                why = (
                    "no CVE, score or exploitation signal reaches the critical rules, and the item is below the "
                    "suppression floor, so it is recorded and watched and no message is sent."
                )
            elif lookup_failed:
                why = (
                    "no CVE, score or exploitation signal reaches the critical rules, and a lookup failed, so the "
                    f"item cannot be suppressed and is {fate}."
                )
            elif cvss is None:
                # Suppression needs a measured score: without one the item is unknown, not low.
                why = (
                    "no CVE, score or exploitation signal reaches the critical rules, and no score is known, so "
                    f"the severity is unknown and the item is {fate}."
                )
            elif kev_choice == "unknown":
                why = (
                    "no CVE, score or exploitation signal reaches the critical rules, and the KEV catalog is "
                    f"unknown, so the item cannot be suppressed and is {fate}."
                )
            else:
                why = (
                    "no CVE, score or exploitation signal reaches the critical rules, and the item is at or above "
                    f"the suppression floor, so it is {fate}."
                )
            tone = {"critical": "critical", "warning": "warning", "suppressed": "ok"}[level]
            label = {"critical": "Critical", "warning": "Warning", "suppressed": "Suppressed"}[level]
            if escalation and not escalates:
                tone, label = "ok", "No escalation"
                destination = "<p class='muted'>No escalation is queued for these facts, so nothing is routed.</p>"
            elif escalation and len(escalated) != 1:
                destination = _notice(
                    "An escalation is about exactly one CVE and names no other identifier: give that CVE's id "
                    "above to see where it would go.",
                    "warning",
                )
            elif level == "suppressed" or kept:
                # Nothing is sent, so naming a route would describe a message that never exists.
                destination = (
                    "<p class='muted'>No message of its own is sent. The summary is routed by its tag alone.</p>"
                    if listed
                    else "<p class='muted'>No message is sent, so nothing is routed.</p>"
                )
            else:

                def rules_matching(*keys: str) -> list[str]:
                    return [
                        str(position)
                        for position, route in enumerate(cfg.routes, start=1)
                        if isinstance(route, dict)
                        and isinstance(route.get("match"), dict)
                        and any(key in route["match"] for key in keys)
                    ]

                # A numeric predicate and a KEV rule are satisfied only through the CVE the message names: the
                # classifier fills its scores from the CVEs it judged, so an alias-free advisory carries none
                # however high its own OSV severity is. Attributing the typed numbers to a GHSA would predict a
                # rule the real message never reaches, so the page asks for the CVE id instead of inventing one.
                cve_identifiers = [identifier for identifier in identifiers if core.CVE_RE.fullmatch(identifier)]
                numeric_rules = rules_matching("min_cvss", "epss_gte")
                kev_rules = rules_matching("kev")
                unpredictable = []
                if rules_matching("ids") and not identifiers:
                    unpredictable.append(
                        "Rule "
                        + ", ".join(rules_matching("ids"))
                        + " matches on identifiers, so the destination cannot be predicted without them. Add the "
                        "advisory's ids above."
                    )
                if numeric_rules and not cve_identifiers:
                    unpredictable.append(
                        "Rule "
                        + ", ".join(numeric_rules)
                        + " matches on a numeric predicate, which is satisfied only through the CVE the message "
                        "names, and no CVE id was given: the destination cannot be predicted. Add the advisory's "
                        "CVE id above; an advisory-level score is not a CVE measurement."
                    )
                if kev_rules and not cve_identifiers:
                    unpredictable.append(
                        "Rule "
                        + ", ".join(kev_rules)
                        + " matches on KEV membership, which is satisfied only through the CVE the message names, "
                        "and no CVE id was given: the destination cannot be predicted. Add the advisory's CVE id "
                        "above."
                    )
                elif kev_rules and kev_choice == "unknown":
                    unpredictable.append(
                        "Rule "
                        + ", ".join(kev_rules)
                        + " matches on KEV membership, which the catalogue cannot tell here, so the destination "
                        "cannot be predicted. Say whether the CVE is in KEV above."
                    )
                if not inventory_choice and (inv_rules := rules_matching("inventory")):
                    unpredictable.append(
                        f"Rule {', '.join(inv_rules)} matches on inventory evidence, which was not given above, "
                        "so the destination cannot be predicted. Choose an inventory verdict above."
                    )
                if unpredictable:
                    destination = _notice(" ".join(unpredictable), "warning")
                else:
                    if escalation:
                        # The entry ``core.reevaluate`` queues: its one CVE with that CVE's measured numbers and KEV
                        # membership, and no ``source_id`` or ``products``, so a rule naming either cannot match.
                        [cve] = escalated
                        message = {
                            "tag": level,
                            "ids": [cve],
                            "scores": {cve: cvss},
                            "epss": {cve: epss},
                            "kev": None if kev_choice == "unknown" else kev_choice == "yes",
                        }
                    else:
                        message = {
                            "tag": level,
                            "source_id": source,
                            "products": [product] if product else [],
                            "ids": identifiers,
                            # Only a CVE id is scored: with none, the message has no per-CVE measurement, as the
                            # classifier's own entry would have none.
                            "scores": {identifier: cvss for identifier in cve_identifiers} if cvss is not None else {},
                            "epss": {identifier: epss for identifier in cve_identifiers} if epss is not None else {},
                            # The typed answer stands for the CVE it is given for; a message naming no CVE names
                            # none in the catalog when the catalog was read, and an unknown one was not measured.
                            "kev": None
                            if kev_choice == "unknown"
                            else (kev_choice == "yes" if cve_identifiers else False),
                        }
                    if inventory_choice:
                        message["inventory"] = inventory_choice
                    selected, where = routing.select(
                        message,
                        cfg.routes,
                        cfg.default_notifiers,
                        [str(entry.get("id", "")) for entry in cfg.notifiers],
                    )
                    destination = (
                        f"<p>Routing: <b>{esc(where)}</b> · "
                        + (f"notifiers <b>{esc(', '.join(selected))}</b>" if selected else "no notifier")
                        + "</p>"
                    )
                    if not selected:
                        destination += _notice(
                            "No rule names a notifier for this message and the configuration has no default: the "
                            "pass would fail on it rather than drop it.",
                            "warning",
                        )
                    if escalation:
                        # Name each rule the missing source and product skip, so a rule the operator wrote is not
                        # mistaken for one that fires, and the fallback that won when no rule matched.
                        named: dict[str, list[str]] = {}
                        for key in ("source", "product"):
                            for position in rules_matching(key):
                                named.setdefault(position, []).append(key)
                        skipped = [f"rule {n} ({' and '.join(named[n])})" for n in sorted(named, key=int)]
                        explanation = []
                        if skipped:
                            explanation.append(
                                "Skipped, because an escalation carries no source and no product: "
                                + ", ".join(skipped)
                                + "."
                            )
                        if where == "default":
                            explanation.append("No rule matches this escalation, so the default notifiers win.")
                        elif where == "all":
                            explanation.append(
                                "No rule matches this escalation and no default is set, so every enabled notifier "
                                "gets it."
                                if cfg.routes
                                else "No routes are configured, so every enabled notifier gets it."
                            )
                        if explanation:
                            destination += f"<p class='muted small'>{esc(' '.join(explanation))}</p>"
                        destination += (
                            "<p class='muted small'>Whether the daily pass sends this escalation depends on what its "
                            "first message told (its level and its score), which a preview does not read. If it is "
                            "sent, this is where it goes.</p>"
                        )
            result = (
                "<h2>Result</h2>"
                f"<p>{_badge(label, tone)} {esc(why)}</p>"
                f"<p class='muted small'>Measured: <code>{esc(line)}</code></p>" + destination
            )
        if takeover:
            attack = (
                f"<label>CVSS vector<input type='text' name='vector' size='44' value='{esc(vector)}' "
                "placeholder='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'></label>"
                f"<label>SSVC Automatable<select name='automatable'>{choice('', 'not given', automatable)}"
                f"{choice('yes', 'yes', automatable)}{choice('no', 'no', automatable)}</select></label>"
                f"<label>SSVC Technical Impact<select name='impact'>{choice('', 'not given', impact)}"
                f"{choice('partial', 'partial', impact)}{choice('total', 'total', impact)}</select></label>"
            )
            assumed = (
                "<p class='muted small'>The preview judges one vector and assumes that no other provider gave one. A "
                "real CVE is judged by all of them.</p>"
            )
            if remote:
                assumed += _notice(
                    "The takeover rule does not read the <code>remote=1</code> of this link. Give the CVSS vector.",
                    "warning",
                )
        else:
            attack = (
                "<label class='check'><input type='checkbox' name='remote' value='1'"
                f"{' checked' if remote else ''}> remote, unauthenticated, no interaction</label>"
            )
            assumed = ""
        form = (
            "<form method='get' action='/thresholds'>"
            "<div class='fields'>"
            f"<label>CVSS<input type='text' name='cvss' size='4' value='{esc('' if cvss is None else cvss)}'></label>"
            f"<label>EPSS<input type='text' name='epss' size='4' value='{esc('' if epss is None else epss)}'></label>"
            f"<label>KEV<select name='kev'>{choice('', 'not in KEV', kev_choice)}"
            f"{choice('yes', 'in KEV', kev_choice)}{choice('unknown', 'catalog unknown', kev_choice)}</select></label>"
            f"<label>SSVC<select name='ssvc'>{choice('', 'none', ssvc)}{choice('active', 'active', ssvc)}"
            f"</select></label>{attack}"
            "<label class='check'><input type='checkbox' name='lookup_failed' value='1'"
            f"{' checked' if lookup_failed else ''}> a lookup failed</label>"
            f"</div>{assumed}"
            "<div class='fields'>"
            f"<label>Message kind<select name='kind'>{choice('', 'New advisory', kind)}"
            f"{choice('escalation', 'Escalation', kind)}</select></label>"
            f"<label>Source<select name='source'>{source_options}</select></label>"
            f"<label>Product id<input type='text' name='product' value='{esc(product)}'></label>"
            f"<label>Advisory ids<input type='text' name='ids' value='{esc(ids_text)}' "
            "placeholder='CVE-2026-1234 GHSA-abcd-...'></label>"
            f"<label>Inventory<select name='inventory'>{choice('', '(not specified)', inventory_choice)}"
            + "".join(choice(status, status, inventory_choice) for status in applicability.STATUSES)
            + "</select></label>"
            "</div>"
            "<p class='muted small'>An escalation is the later message about one CVE whose score or exploitation "
            "status rose. It carries no source and no product, so a rule that names either never matches it: "
            "Source then only picks the thresholds that judge the CVE, Product id is ignored, and Advisory ids "
            "must give the CVE.</p>"
            "<button class='btn btn-primary' name='preview' value='1'>Preview</button>"
            " <a class='btn btn-quiet' href='/config'>Change the thresholds</a>"
            "</form>"
        )
        thresholds_now = (
            f"critical at CVSS <b>{thresholds.critical_cvss}</b> or EPSS "
            f"<b>{thresholds.critical_epss}</b>, suppressed below CVSS "
            f"<b>{thresholds.suppress_below_cvss}</b>"
        )
        if takeover:
            thresholds_now = (
                "level rule <b>takeover</b>, critical for a remote takeover vector at CVSS "
                f"<b>{core.TAKEOVER_CVSS}</b>, "
                + (
                    f"for one that needs a login at CVSS <b>{core.LOGIN_CVSS}</b>, "
                    if thresholds.include_login_required
                    else ""
                )
                + f"or at CVSS <b>{thresholds.critical_cvss}</b> with EPSS <b>{thresholds.critical_epss}</b>, "
                "suppressed when no vector states a high impact on confidentiality or integrity, or below CVSS "
                f"<b>{thresholds.suppress_below_cvss}</b> without one"
            )
        # Naming the source's own block matters: the same advisory is critical under one and a warning under the
        # other, so a preview that did not say which numbers it used would be true only by accident.
        scope = (
            f"the live thresholds for <b>{esc(source)}</b>, which overrides the global block"
            if source and thresholds != cfg.thresholds
            else "the live thresholds"
        )
        body = (
            "<p class='muted'>What one advisory would be classified as, and where the message would go, under "
            f"{scope}: {thresholds_now}; warnings: <b>{esc(cfg.warnings)}</b>. Nothing is delivered and nothing is "
            "written.</p>"
            f"{form}{result}"
        )
        return page("Threshold preview", body, active="/config", actions=sign_out_form(request))

    @app.get("/sources", response_class=HTMLResponse)
    def sources_page(request: Request):
        """What this instance monitors and whether each source answers, plus the built-in catalogue.

        The state column is the state's own record of the last fetch. Run history says a pass finished, not that a
        feed answered, so one broken source needs its own line here -- and its own metric for a scraper.
        """
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        csrf = csrf_field(request)
        wanted = (request.query_params.get("state") or "").strip()
        now = int(clock())
        state_error = False
        try:
            stored_state = load_state()
        except (SourceError, StoreUnavailable):
            stored_state = {}
            state_error = True
        stored_health = stored_state.get("source_health")
        health = stored_health if isinstance(stored_health, dict) else {}
        accepted = stored_state.get("accepted_gaps")
        accepted = accepted if isinstance(accepted, dict) else {}
        added_ids = added_source_ids(saved_overlay()[0])
        rows = []
        for source in runtime.cfg.sources:
            identifier = str(source.get("id", ""))
            record = health.get(identifier)
            record = record if isinstance(record, dict) else {}
            kind = str(source.get("type", ""))
            origin = redacted_origin(source.get("url", ""), secret_values(runtime.cfg))
            badge = f" {_badge('added', 'neutral')}" if identifier in added_ids else ""
            # The same read the dashboard counts with: a filter and the number that led here cannot disagree.
            state = _source_health_state(record, runtime.cfg.source_intervals.get(identifier), now)
            if wanted == "unhealthy" and state in ("ok", "off"):
                continue
            if wanted and wanted != "unhealthy" and state != wanted:
                continue
            tone = {
                "never": "<span class='muted small'>not polled yet</span>",
                "failing": _badge("failing", "critical"),
                "stale": _badge("stale", "warning"),
                "off": _badge("off", "neutral"),
                "ok": _badge("ok", "ok"),
            }[state]
            if accepted.get(identifier):
                tone += f"<br><span class='muted small'>gap accepted {esc(_when(accepted[identifier]))} UTC</span>"
            error = pipeline.redact(str(record.get("error") or ""), secret_values(runtime.cfg))
            # 0 is the state's "never", not midnight 1970: a source that has not succeeded must say so.
            attempt = _when(record.get("at")) if record.get("at") else "never"
            success = _when(record.get("ok_at")) if record.get("ok_at") else "never"
            # A gap error names the way out, so it is shown whole, with the button under it. A later failure replaces
            # that error but not the gap, so the cell then says why the button is there.
            gap = pipeline.in_window_gap(stored_state, identifier)
            gap_error = error.startswith(pipeline.GAP_ERROR_PREFIX)
            error_cell = (esc(error) if gap_error else _short(error, 90)) if error else ""
            if gap:
                if not gap_error:
                    error_cell += "<br><span class='muted small'>still in a window gap</span>"
                error_cell += (
                    f"<form method='post' action='/sources/accept-gap'>{csrf}"
                    f"<input type='hidden' name='id' value='{esc(identifier)}'>"
                    "<button class='btn btn-danger'>Accept gap</button></form>"
                )
            rows.append(
                f"<tr><td><b>{esc(identifier)}</b>{badge}<br>"
                f"<span class='muted small'>{esc(kind)}{' · ' + esc(origin) if origin else ''}</span></td>"
                f"<td>{tone}</td>"
                f"<td class='mono nowrap'>{esc(attempt)}</td>"
                f"<td class='mono nowrap'>{esc(success)}</td>"
                f"<td class='num'>{esc(str(_number(record.get('items'))))}</td>"
                f"<td>{error_cell}</td>"
                f"<td><form method='post' action='/sources/probe'>{csrf}"
                f"<input type='hidden' name='id' value='{esc(identifier)}'>"
                f"<button class='btn'>Test</button></form></td></tr>"
            )
        configured = (
            "<div class='scroll'><table><tr><th scope='col'>Source</th><th scope='col'>State</th>"
            "<th scope='col'>Last attempt</th><th scope='col'>Last success</th>"
            "<th scope='col' class='narrow'>Items</th><th scope='col'>Last error</th>"
            f"<th scope='col' class='narrow'>Test</th></tr>{''.join(rows)}</table></div>"
            if rows
            else (
                _empty("No source matches this state.", "<a href='/sources'>Clear the filter</a>")
                if wanted
                else _empty("No source is enabled.", "Add one on the configuration page.")
            )
        )

        def state_option(value: str) -> str:
            selected = " selected" if value == wanted else ""
            return f"<option value='{esc(value)}'{selected}>{esc(value or 'any')}</option>"

        filter_form = (
            "<form class='toolbar' method='get' action='/sources'>"
            "<label>State<select name='state'>"
            + "".join(state_option(value) for value in ("", "ok", "failing", "stale", "off", "never", "unhealthy"))
            + "</select></label>"
            "<div class='toolbar-actions'><button class='btn btn-primary'>Filter</button>"
            "<a class='btn btn-quiet' href='/sources'>Reset</a></div></form>"
        )
        catalogue_rows = []
        for spec in SOURCE_SPECS.values():
            example = yaml.safe_dump(spec.example, sort_keys=False)
            catalogue_rows.append(
                f"<tr><td><b>{esc(spec.kind)}</b></td><td>{esc(spec.summary)}</td>"
                f"<td>{esc(', '.join(spec.required) or '(none)')}</td>"
                f"<td>{esc(', '.join(spec.optional) or '(none)')}</td>"
                f"<td><pre>{esc(example)}</pre></td><td><code>{esc(spec.docs_anchor)}</code></td></tr>"
            )
        state_notice = (
            _notice("State store is unavailable; source health could not be loaded.", "warning") if state_error else ""
        )
        body = (
            f"{state_notice}<div class='strip'><p class='muted small'>Every enabled source, when it last answered, "
            "and the error "
            "it reported when it did not. A probe reads the source now and delivers nothing. A source is stale "
            "when its last success is older than two fetch intervals: nothing is polling it.</p>"
            "<div class='row-actions'><a class='btn' href='/config'>Add or edit a source</a>"
            "<a class='btn' href='/watchlist'>Set the product scope</a></div></div>"
            f"{filter_form}<h2>Configured sources</h2>{configured}"
            "<h2>Built-in types</h2>"
            "<p class='muted'>Every built-in source type, its keys and an example. Required keys have no default.</p>"
            "<div class='scroll'><table><tr><th scope='col'>Kind</th><th scope='col'>Summary</th>"
            "<th scope='col'>Required</th><th scope='col'>Optional</th><th scope='col'>Example</th>"
            f"<th scope='col'>Docs</th></tr>{''.join(catalogue_rows)}</table></div>"
            "<p class='muted small'>The same probe from a shell: "
            "<code>advisory-radar sources test &lt;id&gt;</code>.</p>"
            # The notice, word for word, that NVD asks users of its API to display (docs/sources.md).
            "<p class='muted small'>This product uses the NVD API but is not endorsed or certified by the NVD.</p>"
        )
        return page("Sources", body, active="/sources", actions=sign_out_form(request))

    def gap_refusal(request: Request, message: str, status_code: int):
        return page(
            "Not changed",
            f"<p>{esc(message)}</p><p><a href='/sources'>Back to the sources</a></p>",
            active="/sources",
            actions=sign_out_form(request),
            status_code=status_code,
        )

    def gap_source(request: Request) -> tuple[str, object]:
        """The source id the form names, and the refusal to answer when no configured source has it."""
        identifier = first(form_body(request), "id")
        if identifier in runtime.cfg.declared_source_ids:
            return identifier, None
        return identifier, gap_refusal(request, "No configured source has this id, so nothing was changed.", 404)

    @app.post("/sources/accept-gap", dependencies=[Depends(require_csrf)])
    def accept_gap_preview(request: Request):
        """Say what accepting the gap does, and change nothing: the form on that page confirms it."""
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        identifier, refusal = gap_source(request)
        if refusal is not None:
            return refusal
        if not pipeline.in_window_gap(load_state(), identifier):
            return gap_refusal(request, "This source is not in a window gap, so nothing was changed.", 409)
        body = (
            _notice(
                f"Entries of <b>{esc(identifier)}</b> that left its window unread are lost. The next pass reads "
                "the current window and classifies what it has not seen.",
                "critical",
            )
            + '<div class="bulk">'
            + f"<form method='post' action='/sources/accept-gap/confirm'>{csrf_field(request)}"
            + f"<input type='hidden' name='id' value='{esc(identifier)}'>"
            + "<button class='btn btn-danger'>Accept the loss</button></form>"
            + "<a class='btn' href='/sources'>Cancel</a></div>"
        )
        return page("Accept window gap", body, active="/sources", actions=sign_out_form(request))

    @app.post("/sources/accept-gap/confirm", dependencies=[Depends(require_csrf)])
    def accept_gap_confirm(request: Request):
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        identifier, refusal = gap_source(request)
        if refusal is not None:
            return refusal
        store = runtime.cfg.store()
        try:
            with store.lock(blocking=False):
                accepted = pipeline.accept_gap(store, identifier, int(clock()))
        except LockBusy:
            return gap_refusal(request, "A pass holds the state lock, so nothing was changed. Try again shortly.", 409)
        if not accepted:
            return gap_refusal(request, "This source is not in a window gap, so nothing was changed.", 409)
        return RedirectResponse("/sources", status_code=303)

    @app.get("/runs", response_class=HTMLResponse)
    def runs_page(request: Request):
        """The pass history, filtered by exit code and day range. No pager: the writer keeps only 200 runs."""
        if not require_auth(request):
            return RedirectResponse("/login", status_code=303)
        runs = load_state().get("runs")
        runs = runs if isinstance(runs, list) else []
        filters = {key: (request.query_params.get(key) or "").strip() for key in ("code", "since", "until")}
        since = _day_start(filters["since"], "since") if filters["since"] else None
        until = _day_start(filters["until"], "until") + 86400 if filters["until"] else None
        code = None
        if filters["code"]:
            try:
                code = int(filters["code"])
            except ValueError:
                raise HTTPException(status_code=400, detail="code must be an integer exit code") from None
        shown = []
        for run in reversed(runs):
            if not isinstance(run, dict):
                continue
            if code is not None and _number(run.get("code"), -1) != code:
                continue
            at = _number(run.get("at"), 0)
            if since is not None and at < since:
                continue
            if until is not None and at >= until:
                continue
            shown.append(run)

        def run_row(run: dict) -> str:
            code_text, code_tone = _exit_code(run.get("code"))
            left_by_budget = _budget_deferred(run)
            # An incomplete pass keeps its own exit code (usually 0); the budget's outcome is shown beside it.
            incomplete = (
                ""
                if left_by_budget is None
                else f" {_badge('incomplete', 'warning')} <span class='muted small'>{left_by_budget} deferred</span>"
            )
            return (
                f"<tr><td class='nowrap'>{esc(_when(run.get('at')))}</td>"
                f"<td class='num'>{esc(run.get('sent', 0))}</td>"
                f"<td class='num'>{esc(run.get('parked', 0))}</td>"
                f"<td class='num'>{esc(run.get('pending', 0))}</td>"
                f"<td>{_badge(code_text, code_tone)}{incomplete}</td></tr>"
            )

        rows = "".join(run_row(run) for run in shown)
        filter_form = (
            "<form class='toolbar' method='get' action='/runs'>"
            f"<label>Exit code<input type='text' name='code' size='3' value='{esc(filters['code'])}'></label>"
            f"<label>Since<input type='date' name='since' value='{esc(filters['since'])}'></label>"
            f"<label>Until<input type='date' name='until' value='{esc(filters['until'])}'></label>"
            "<div class='toolbar-actions'><button class='btn btn-primary'>Filter</button>"
            "<a class='btn btn-quiet' href='/runs'>Reset</a></div></form>"
        )
        if shown:
            table = (
                "<div class='scroll'><table class='compact'><tr><th scope='col'>At (UTC)</th>"
                "<th scope='col' class='num'>Sent</th><th scope='col' class='num'>Parked</th>"
                "<th scope='col' class='num'>Pending</th><th scope='col'>Exit</th></tr>"
                f"{rows}</table></div>"
            )
        elif any(filters.values()):
            table = _empty("No pass matches these filters.", "<a href='/runs'>Clear the filters</a>")
        else:
            table = _empty("No pass has been recorded yet: the first run fills this list.")
        body = (
            filter_form
            + "<p class='muted small'>The writer keeps only the last 200 passes in the state, so this page has no "
            "pagination: older rows are not stored.</p>" + table
        )
        return page("Runs", body, active="/runs", actions=sign_out_form(request))

    @app.get("/healthz", response_class=PlainTextResponse)
    def healthz():
        """Liveness only: this process answers HTTP. Pass freshness belongs to /readyz."""
        return PlainTextResponse("ok")

    @app.get("/readyz", response_class=PlainTextResponse)
    def readyz():
        """Readiness: the state is readable and a pass finished recently enough.

        503 makes a dead scheduler visible to a container probe or an uptime monitor; /healthz keeps answering
        while the process is alive, which is the only thing a liveness probe may ask. An unreadable state is
        also not ready: every page and the pass itself depend on it.
        """
        state, failure = probe_state()
        if state is None:
            # The probe is unauthenticated: the reason stays in the log, as /metrics does, because the error text
            # can carry the state path or a store detail that an anonymous caller has no use for.
            LOG.warning("readyz: state unreadable: %s", failure)
            return PlainTextResponse("not ready: the state document cannot be read", status_code=503)
        ok, reason = readiness(runtime.cfg, state, int(clock()))
        return PlainTextResponse(reason, status_code=200 if ok else 503)

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics():
        state, failure = probe_state()
        if state is None:
            # The documented alert is `advisory_radar_ready == 0`, and a failed scrape produces no sample at all:
            # an unreadable state must still answer, with the one thing it can honestly report. Nothing else is
            # fabricated, because without the state every other number is unknown rather than zero.
            LOG.warning("metrics: state unreadable: %s", failure)
            return PlainTextResponse(
                "# HELP advisory_radar_ready 1 when the last pass is recent enough and the state is readable\n"
                "# TYPE advisory_radar_ready gauge\nadvisory_radar_ready 0\n"
                "# HELP advisory_radar_state_readable 1 when the state document could be read\n"
                "# TYPE advisory_radar_state_readable gauge\nadvisory_radar_state_readable 0\n"
            )
        raw_runs = state.get("runs")
        runs = raw_runs if isinstance(raw_runs, list) else []
        last = runs[-1] if runs and isinstance(runs[-1], dict) else {}
        now = int(clock())
        ok, _ = readiness(runtime.cfg, state, now)
        coverage = enrichment.coverage(state.get("watch"), now)
        gauges = [
            ("pending", "Pending messages awaiting delivery", "gauge", _length(state.get("pending"))),
            (
                "pending_oldest_age_seconds",
                "Seconds the oldest pending message not held by quiet hours has waited (0 when none is sendable)",
                "gauge",
                _pending_oldest_age(state.get("pending"), now, runtime.cfg.quiet_hours),
            ),
            ("parked", "Parked messages awaiting an operator decision", "gauge", _length(state.get("parked"))),
            ("seen_total", "Advisory identities ever seen", "counter", _length(state.get("seen"))),
            ("watch_total", "CVEs under daily re-evaluation", "gauge", _length(state.get("watch"))),
            ("runs_retained", "Passes retained in the state (the last 200)", "gauge", len(runs)),
            # 0 means "no pass yet", which is also why ready is 0; both are honest about a fresh instance.
            (
                "last_pass_timestamp_seconds",
                "When the last pass finished (epoch seconds)",
                "gauge",
                _number(last.get("finished_at")) or _number(last.get("at")),
            ),
            ("last_pass_exit", "Exit code of the last pass", "gauge", last_pass_code(state)),
            ("last_pass_sent", "Messages delivered by the last pass", "gauge", _number(last.get("sent"))),
            ("last_pass_parked", "Messages parked by the last pass", "gauge", _number(last.get("parked"))),
            ("last_pass_pending", "Messages left pending by the last pass", "gauge", _number(last.get("pending"))),
            (
                "last_pass_incomplete",
                "1 when the last pass ran out of its time budget and left work for the next pass",
                "gauge",
                int(_budget_deferred(last) is not None),
            ),
            (
                "last_pass_deferred",
                "Units of work the last pass's time budget left for the next pass",
                "gauge",
                _budget_deferred(last) or 0,
            ),
            (
                "enrichment_oldest_age_seconds",
                "Seconds the longest-waiting CVE with outstanding enrichment has waited (0 when none is outstanding)",
                "gauge",
                coverage.oldest_age or 0,
            ),
            ("state_readable", "1 when the state document could be read", "gauge", 1),
            ("ready", "1 when the last pass is recent enough and the state is readable", "gauge", int(ok)),
        ]
        lines: list[str] = []
        for name, help_text, kind, value in gauges:
            lines.append(f"# HELP advisory_radar_{name} {help_text}")
            lines.append(f"# TYPE advisory_radar_{name} {kind}")
            lines.append(f"advisory_radar_{name} {value}")
        # Watched CVEs by how their enrichment stands. The label values are the fixed ``enrichment.STATES``, so the
        # set is bounded, and every state has a sample, 0 included: a dashboard can tell "none waiting" from "unknown".
        lines.append("# HELP advisory_radar_enrichment_cves Watched CVEs by how their enrichment stands")
        lines.append("# TYPE advisory_radar_enrichment_cves gauge")
        for name, count in zip(
            enrichment.STATES, (coverage.measured, coverage.kev_only, coverage.deferred, coverage.failed), strict=True
        ):
            lines.append(f'advisory_radar_enrichment_cves{{state="{name}"}} {count}')
        # Per-source health, labelled by the configured source id. That id is a *name*: the validator refuses a
        # whole ``${NAME}`` reference in one, so a label cannot carry a credential, and a composed id
        # (``tenant-${X}``) is a naming choice its author publishes in routes and logs as well. The charset is
        # ``[A-Za-z0-9._-]+``, so a value never needs escaping, and the label set is bounded by the configuration
        # rather than by anything a feed says. A source nobody has polled yet has no sample: absent is honest
        # there, where 0 would claim it failed. The same goes for one that is off.
        raw_health = state.get("source_health")
        health = raw_health if isinstance(raw_health, dict) else {}
        configured = [str(source.get("id", "")) for source in runtime.cfg.sources]
        for name, help_text, key in (
            ("source_up", "1 when this source's last fetch succeeded", "ok"),
            ("source_last_success_timestamp_seconds", "When this source last answered (epoch seconds)", "ok_at"),
            ("source_items", "Entries in this source's last window", "items"),
        ):
            samples = []
            for identifier in configured:
                record = health.get(identifier)
                if not isinstance(record, dict) or record.get("off") is True:
                    continue
                value = int(bool(record.get(key))) if key == "ok" else _number(record.get(key))
                samples.append(f'advisory_radar_{name}{{source="{identifier}"}} {value}')
            if samples:
                lines.append(f"# HELP advisory_radar_{name} {help_text}")
                lines.append(f"# TYPE advisory_radar_{name} gauge")
                lines.extend(samples)
        return PlainTextResponse("\n".join(lines) + "\n")

    #: Webhook inbox bounds: an unauthenticated or abusive caller must not be able to grow the state without
    #: limit, and the body is read bounded rather than trusted to be small.
    WEBHOOK_BODY_LIMIT = 64 * 1024
    WEBHOOK_INBOX_LIMIT = 500

    @app.post("/webhooks/{source_id}")
    async def webhook_intake(source_id: str, request: Request):
        """Inbound webhook (generic JSON or changedetection.io native payload).

        Fails closed: ingestion is disabled unless ``ADVISORY_RADAR_WEBHOOK_SECRET`` (or its ``_FILE`` form) is
        set *and* ``source_id`` names a configured webhook source. The request must carry
        ``Authorization: Bearer <secret>``.

        The state transaction runs in a worker thread: a file lock, a read and an fsync write must never block
        the event loop the scheduler and /healthz share, and the lock is taken non-blockingly so a running pass
        answers 503 rather than stalling the request.
        """
        from starlette.concurrency import run_in_threadpool

        from . import core as _core
        from .sources import (
            WebhookIdsUnsupported,
            WebhookPayloadRefused,
            WebhookTextNotEncodable,
            webhook_item_from_payload,
        )

        if not webhook_secret:
            return JSONResponse({"error": "webhook ingestion is not configured"}, status_code=404)
        provided = request.headers.get("authorization", "")
        if not hmac.compare_digest(provided.encode(), f"Bearer {webhook_secret}".encode()):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if source_id not in webhook_source_ids():
            return JSONResponse({"error": "webhook ingestion is not configured"}, status_code=404)
        try:
            body = await _body(request, WEBHOOK_BODY_LIMIT)
        except BodyTooLarge:
            return JSONResponse({"error": "payload too large"}, status_code=413)
        text = json_text(body) if body else "null"
        if text is None:
            return JSONResponse({"error": "payload is not JSON"}, status_code=400)
        try:
            payload = json.loads(text)
        except RecursionError:
            # A few thousand nested arrays defeat some decoders with a tiny body; that is a refused request,
            # not a server fault. An interpreter that accepts the depth refuses it with the object check below.
            return JSONResponse({"error": "payload is nested too deeply"}, status_code=400)
        except ValueError:
            return JSONResponse({"error": "payload is not JSON"}, status_code=400)
        if _nested_too_deeply(payload):
            # One interpreter-independent contract for a hostile nesting depth: 3.13's decoder refuses the body
            # before this check, an interpreter that accepts it refuses it here, and both answer the same literal.
            return JSONResponse({"error": "payload is nested too deeply"}, status_code=400)
        if not isinstance(payload, dict):
            # The documented contract is a JSON object: a list, string, number or null is a refused request, not
            # a mapped object missing its title.
            return JSONResponse({"error": "payload must be a JSON object"}, status_code=400)
        try:
            entry = webhook_item_from_payload(payload)
        except RecursionError:
            # Defence in depth: a mapping or representation that recurses is still a refused request, not a 500.
            return JSONResponse({"error": "payload is nested too deeply"}, status_code=400)
        except WebhookIdsUnsupported:
            # A fixed contract message, never exception text: the response is built from literals only.
            return JSONResponse({"error": "ids must be a list of CVE, GHSA or PSA identifier strings"}, status_code=400)
        except WebhookTextNotEncodable:
            return JSONResponse({"error": "payload text is not valid Unicode"}, status_code=400)
        except WebhookPayloadRefused:
            # A named refusal the intake does not know by name is still a client error, never a 500 or a leak.
            return JSONResponse({"error": "payload is not acceptable"}, status_code=400)
        if entry is None:
            return JSONResponse({"error": "payload has no title"}, status_code=422)

        store = runtime.cfg.store()

        def enqueue() -> None:
            with store.lock(blocking=False):
                state = store.load() or _core.new_state()
                inbox = state.setdefault("webhook_inbox", {}).setdefault(source_id, [])
                # A full inbox refuses the new entry rather than dropping an accepted one: an acknowledged
                # advisory must never be discarded unprocessed.
                if len(inbox) >= WEBHOOK_INBOX_LIMIT:
                    raise InboxFull
                inbox.append(entry)
                store.save(state)

        try:
            await run_in_threadpool(enqueue)
        except LockBusy:
            return JSONResponse({"error": "busy, retry"}, status_code=503, headers={"Retry-After": "30"})
        except InboxFull:
            return JSONResponse(
                {"error": "inbox full, retry after the next pass"}, status_code=429, headers={"Retry-After": "60"}
            )
        # ``JSONResponse`` encodes with ``ensure_ascii=False``, so a guid that is not a Unicode scalar value
        # failed to encode after the entry was already persisted: the sender got a 500 for an accepted request.
        # Escaping it the way /api/state does preserves the value and answers 2xx.
        return Response(json.dumps({"queued": entry["guid"]}, ensure_ascii=True), media_type="application/json")

    @app.get("/api/state")
    def api_state(request: Request):
        if not require_auth(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        # ``ensure_ascii`` escapes a legacy identity that is not a Unicode scalar value instead of failing to
        # encode the whole response, so one bad record in state cannot take the endpoint down. The values are
        # preserved, only their JSON spelling changes.
        return Response(json.dumps(load_state(), ensure_ascii=True), media_type="application/json")

    return app
