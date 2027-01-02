"""Core pipeline of advisory-radar: feed items -> CVE facts -> verdict -> rendered message -> delivery state.

Ported from a proven single-purpose worker and generalised: sources and
notifiers are plugins (plugins.py / sources.py / notifiers.py), configuration
comes from config.py, secrets come from the environment (never a credential
file baked into the image). The correctness rules are carried over unchanged:

* atomic state writes; an item enters ``pending`` before delivery and leaves it
  only after every notifier answered 2xx, so an unreachable channel keeps it;
* a message that fails MAX_DELIVERY_ATTEMPTS times, or whose first attempt is
  older than PARK_AFTER, is parked, never discarded on its own;
* a full export window that shares no entry with the previous one is a window
  gap and fails the pass (items may have been missed);
* an item older than BACKLOG_AGE at first sight is history, never alerted, unless its source could not be
  read when it appeared (see ``classify_new``);
* watched CVEs are re-scored once a day and escalated at most once per level;
* a failed lookup never suppresses and never promotes an item;
* vendor text is Markdown-neutralised before rendering; secrets are redacted
  from logs by a second-line filter.
"""

from __future__ import annotations

import contextlib
import datetime
import fnmatch
import hashlib
import hmac
import itertools
import json
import logging
import math
import re
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Collection, Container, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from . import adobe, delivery, enrichment, messages, routing, stated
from .config import ADOBE_SOURCE_ID, Thresholds
from .feeds import FeedExport
from .feeds import parse_feed as parse_greader
from .http import MESSAGE_LIMIT, Http, header, inert, log_safe, parse_json
from .messages import DEFAULT_LANGUAGE
from .state import SourceError
from .storage import Store, StoreUnavailable
from .watchlist import Policy, Product

LOG = logging.getLogger("advisory_radar")

STATE_SCHEMA = "advisory-radar-state.v1"
DEFAULT_STATE = Path("data/state.json")

HTTP_TIMEOUT = 30
CVE_ORG_URL = "https://cveawg.mitre.org/api/cve/"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?"
NVD_URL = NVD_API_URL + "cveId="
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
OSV_URL = "https://api.osv.dev/v1/vulns/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEBIAN_TRACKER_URL = "https://security-tracker.debian.org/tracker/"
#: A tracker page for one DSA is about 2 kB; a response above this is not one.
MAX_TRACKER_BYTES = 1024 * 1024
#: ``<major>.php`` is appended; the major comes from a php.net release title (see ``php_release``) or from
#: ``PHP_CHANGELOG_MAJORS``, never from other feed text.
PHP_CHANGELOG_URL = "https://www.php.net/ChangeLog-"
#: The majors whose ChangeLog is searched for a release date (``php_announcement``). A constant, so that no feed text
#: chooses the URL.
PHP_CHANGELOG_MAJORS = ("8",)
#: The PHP 8 ChangeLog was 726 kB on 2026-10-21 and grows by a few kB per release; a response above this is not one.
MAX_CHANGELOG_BYTES = 4 * 1024 * 1024
#: The slug of a nodejs.org vulnerability post is appended (see ``nodejs_slug``); the slug comes from a feed link that
#: matched ``NODEJS_PATH_RE``, never the link as given.
NODEJS_VULN_URL = "https://nodejs.org/en/blog/vulnerability/"
#: A security release page was 289 kB on 2026-10-22 (most of it a duplicate copy of the post for the page's scripts);
#: a response above this is not one.
MAX_NODEJS_PAGE_BYTES = 2 * 1024 * 1024
#: ``urllib_http`` buffers at most this many bytes plus one, so that no response exhausts the worker's memory. It
#: is no smaller than any source's own cap, the largest being the MSRC document's (``msrc_products.MAX_BODY_BYTES``):
#: a longer body arrives as ``MAX_RESPONSE_BYTES + 1`` bytes and that source's own check rejects it, as it does a
#: shorter one that is still too long.
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
#: NVD admits 5 requests per 30 s without a key; the worker waits this long before every call.
NVD_PACE_SECONDS = 6.0
#: With a free API key NVD admits 50 requests per 30 s, so the same wait would waste nine tenths of the budget.
NVD_KEY_PACE_SECONDS = 0.6

DAY = 86400
CACHE_TTL = DAY
REEVAL_INTERVAL = DAY
REEVAL_WINDOW = 14 * DAY
#: A KEV addition is reported for a CVE seen at any earlier time (``sweep_kev``) until it is this old.
KEV_SWEEP_DAYS = 30
#: Messages one pass may queue for such additions; the others stay candidates for the next pass. Below DELIVERY_CAP,
#: so that a batch of additions leaves new items room to be classified.
KEV_SWEEP_PER_PASS = 3
SEED_WINDOW = DAY
#: An item older than this at first sight is recorded as ``backlog``, not alerted (see ``classify_new``).
BACKLOG_AGE = 7 * DAY
#: An item published after the source's last successful read, less this slack, appeared while the source could
#: not be read. Age alone then says nothing about whether it is history (see ``_is_history``).
BACKLOG_OUTAGE_SLACK = DAY
DELIVERY_CAP = 5
#: A pending message that fails this many attempts, or whose first attempt is older than PARK_AFTER, is parked.
#: A notifier may answer 4xx when one of its own legs fails while others already posted. This cap is therefore
#: also the bound on duplicate posts of one message: at most MAX_DELIVERY_ATTEMPTS per notifier, then it waits
#: for the operator.
MAX_DELIVERY_ATTEMPTS = 3
PARK_AFTER = 3600
#: The parked list is bounded; when full, a failing message stays pending (see ``_park``), never discarded. The
#: messages that wait in ``pending`` for a place in it are bounded by the same number: at that count
#: ``classify_new`` queues nothing more, so a channel that stays broken cannot grow the queue without limit.
MAX_PARKED = 50
#: Bounds the lookups of one pass; unclassified items stay unseen and are picked up on the next pass.
MAX_CLASSIFY = 15
MAX_REEVAL = 10
#: One advisory can name 50-150 CVEs (a Debian kernel DSA, a GitLab patch release). Only the first few are
#: looked up in CVE.org/NVD; the rest are unscored, so the item can never be suppressed. KEV is a local set and
#: stays complete; EPSS is one cheap batch call per EPSS_BATCH ids.
MAX_ITEM_CVE_LOOKUPS = 10
#: OSV lookups one item may spend. A feed item naming hundreds of GHSAs must not hold the pass (and the
#: state lock) for hours; the rest stay unmeasured, so the item can be a warning but never suppressed.
MAX_ITEM_GHSA_LOOKUPS = 5
#: CVEs one classification call may send to EPSS. An item naming a hundred thousand ids must not turn
#: into a thousand sequential requests while the pass holds the state lock.
MAX_EPSS_IDS = 200
EPSS_BATCH = 100
#: The identifiers one log line names.
MAX_SHOWN_IDS = 10
#: The most characters a message about an advisory may have, title included (``_fit``).
MESSAGE_CHARS = 400
#: Hosts whose links are never shown in a message (config ``hidden_source_hosts``).
HIDDEN_SOURCE_HOSTS: frozenset[str] = frozenset()
#: NVD answers one CVE per call at NVD_PACE_SECONDS each; this bounds one pass (classify and re-evaluate
#: share it) well inside TimeoutStartSec. A CVE that needs NVD after the budget is spent is retried later.
MAX_NVD_CALLS = 10
#: Enrichment pages (a DSA's tracker page, a php.net ChangeLog, a nodejs.org post) fetched in one pass; all spend this
#: one budget. An item past the budget is left unseen, like an item past MAX_CLASSIFY, and is read on the next pass:
#: delivery waits at most a few passes and nothing is classified unknown meanwhile. Running out of budget is not a
#: fault.
MAX_TRACKER_FETCHES = 10
#: A DSA, PHP or Node.js release item whose enrichment page fails stays unseen and is retried every pass for this long
#: after its first failure (``state["enrich_retry"]``); then it is sent once as unknown severity with the
#: ``note.enrich_failed`` line.
ENRICH_RETRY_SECONDS = 2 * 3600
#: A Node.js security release post whose fetched page names no CVE waits this long, counted from the first such page
#: (``state["enrich_pending"]``, apart from the ``enrich_retry`` clock so that a later page fault cannot shorten it),
#: before it is sent as unknown severity: Node.js may publish the post a little before it fills in the CVE list.
NODEJS_PENDING_SECONDS = 24 * 3600
#: A vendor-neutral approximation of OSV's `database_specific.severity` label: the upper edge of the
#: CVSS v3 band. Used only when OSV is the sole source of a score; a CVSS vector is not computed.
OSV_SEVERITY_SCORE = {"LOW": 3.9, "MODERATE": 6.9, "HIGH": 8.9, "CRITICAL": 9.0}

#: The provider text one CVE may keep in the state (``cve_org_evidence``). A record names a handful of vectors, each at
#: most about 230 characters; the caps only stop a hostile record from growing the state.
MAX_EVIDENCE_ROWS = 16
MAX_EVIDENCE_TEXT = 300
#: How long the state keeps why an advisory was not sent (``state["unsent"]``). ``seen`` is never pruned, so the text
#: lives beside it and leaves; the identifier and its outcome stay.
UNSENT_KEEP = 90 * DAY
MAX_UNSENT_TITLE = 120
MAX_UNSENT_LINK = 300
#: The distinct CVSS vectors one note keeps.
MAX_UNSENT_VECTORS = 5
#: The newest notes kept, whatever their age: the first read of many long feeds must not multiply the state document.
MAX_UNSENT = 5000
#: The CVEs of the newest notes and messages whose measured evidence stays in the cache after their watch ended, so
#: that a late KEV message can say what was measured. Evidence is much larger than a note, hence the lower number.
MAX_HELD_EVIDENCE = 500
#: The newest GHSA records that stay with each of those CVEs: any number of advisories can name one CVE.
MAX_HELD_GHSAS = 5

#: The bars of the ``takeover`` rule (``critical_reason``). Constants, not settings: ``critical_cvss`` moves only the
#: EPSS rule and the ``cvss`` rule.
TAKEOVER_CVSS = 8.0
LOGIN_CVSS = 9.0

RANK = {"suppressed": 0, "warning": 1, "critical": 2}


def _rank(level: object) -> int:
    """The escalation precedence of a stored level; a damaged or unknown value ranks below every real one."""
    return RANK.get(level, 0) if isinstance(level, str) else 0


#: The English level words, keyed by the tags a message can carry (``routing.SEVERITY_TAGS`` is pinned to the keys).
#: The tag sent to notifiers (``critical``, ``warning``) and the levels kept in state stay English in every
#: language. What a message shows is the word ``messages`` holds for the language the configuration picks.
LEVEL_LABEL = {tag: messages.text(DEFAULT_LANGUAGE, f"level.{tag}") for tag in ("critical", "warning")}
#: Detail pages fetched (and messages queued) for new bulletins in one pass; the rest stay unseen for the next.
MAX_ADOBE_NEW = 5
#: A new bulletin whose detail page cannot be read waits this long (retried every pass) for it before its message goes
#: out without details. The page carries the "critical CVE needing no login" fact that raises the decision line.
ADOBE_DETAIL_RETRY_SECONDS = 2 * 3600

#: The canonical packaged watchlist preserves the legacy sender's package scope.
NGINX_KEYWORDS = ("cve-", "security", "vulnerab")
#: What a GitLab patch release without security fixes says of itself.
GITLAB_NO_SECURITY_FIXES = "not include any security fixes"

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
CWE_RE = re.compile(r"CWE-[0-9]{1,6}")
GHSA_RE = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", re.IGNORECASE)
PSA_RE = re.compile(r"PSA-\d{4}-\d{5}-\d+", re.IGNORECASE)
#: ASCII digits only: ``\d`` would admit other scripts' digits into the tracker URL.
DSA_ID = r"DSA-[0-9]+(?:-[0-9]+)?"
DSA_ID_RE = re.compile(DSA_ID)
#: Group 1 is the advisory id, group 2 the source package. Only the title is trusted to name the id.
DSA_RE = re.compile(rf"^({DSA_ID})\s+(\S+)")
#: A Proxmox forum advisory has no title of its own, so its feed title is the whole post:
#: ``Subject: PSA-…: <subject> Advisory date: … Packages: … Details: …``.
POST_SUBJECT_RE = re.compile(r"^Subject:\s*(PSA-\d{4}-\d{5}-\d+:.+?)\s+(Advisory date:.*)$", re.IGNORECASE)
#: php.net's release feed: ``PHP 8.4.26 released!``. ASCII digits only, as for ``DSA_ID``: the major goes into a URL.
PHP_VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"
PHP_VERSION_RE = re.compile(PHP_VERSION)
PHP_RELEASE_RE = re.compile(rf"^PHP ({PHP_VERSION}) [Rr]eleased")
#: php.net's combined news entry for a security release names no version: ``Critical PHP Security Release``.
#: Title only.
PHP_SECURITY_TITLE_RE = re.compile(r"\bsecurity release\b", re.IGNORECASE)
#: The only link hosts whose release titles are trusted to name a PHP version.
PHP_HOSTS = frozenset({"php.net", "www.php.net"})
#: The only link host trusted to name a Node.js vulnerability post, and the only path shape (group 1 is the slug). The
#: whole path must match, so a longer path or a traversal never qualifies.
NODEJS_HOST = "nodejs.org"
NODEJS_SLUG = r"[a-z0-9-]+"
NODEJS_SLUG_RE = re.compile(NODEJS_SLUG)
NODEJS_PATH_RE = re.compile(rf"/en/blog/vulnerability/({NODEJS_SLUG})/?")
#: The opening sentence of a release post: ``Updates are now available for the 26.x, 24.x Node.js release lines``.
_NODEJS_LINES_RE = re.compile(r"Updates are now available for the (.{1,100}?) Node\.js release lines")
_NODEJS_LINE_RE = re.compile(r"\b[0-9]{1,3}\.x\b")
#: One ``<section class="version" id="8.4.26">…</section>`` of a ChangeLog page, and the release date inside it.
_PHP_SECTION_RE = re.compile(
    rf"""<section\s+class=["']version["']\s+id=["']({PHP_VERSION})["']\s*>(.*?)</section>""", re.DOTALL
)
_PHP_DATE_RE = re.compile(r"""<time\s+class=["']releasedate["']\s+datetime=["']([0-9]{4}-[0-9]{2}-[0-9]{2})["']""")


# --------------------------------------------------------------------------
# Feed items

# Feed items


@dataclass(frozen=True)
class Item:
    guid: str
    title: str
    link: str
    summary: str
    published: int | None
    #: CVE, GHSA and PSA ids named in the title, summary and link, normalised, then the DSA id the title names.
    explicit: tuple[str, ...]
    #: The feed the entry came from (``origin.title``, ``origin.htmlUrl``). Never the feed URL: it can be private.
    source_title: str = ""
    source_url: str = ""
    #: ``title`` and ``summary`` always hold words, in English, for matching and for the web UI. When the service
    #: wrote those words itself and not the publisher, these name the ``messages`` key of each and the fields
    #: it takes, so a notification writes them in the configured language (see ``item_headline``). Publisher text
    #: has no key and is never translated. A tuple of pairs, because an item is frozen.
    title_key: str = ""
    summary_key: str = ""
    text_fields: tuple[tuple[str, str], ...] = ()
    #: Products are matched on the title alone: the summary, link and source of a KEV row name other products.
    title_only: bool = False
    #: When set, products are matched on these names alone, one per line; a space, a hyphen and an underscore are alike.
    names: str = ""


def _normalise_id(match: str) -> str:
    return "GHSA-" + match[5:].lower() if match.upper().startswith("GHSA-") else match.upper()


def extract_ids(*texts: str) -> tuple[str, ...]:
    found: dict[str, None] = {}
    for text in texts:
        for pattern in (CVE_RE, GHSA_RE, PSA_RE):
            for match in pattern.findall(text):
                found[_normalise_id(match)] = None
    return tuple(found)


def _host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:  # a malformed feed link must never stop a pass
        return ""


def dsa_id(title: str) -> str | None:
    """The Debian advisory id a title starts with (``DSA-6558-1 curl - security update``), else None."""
    match = DSA_RE.match(title)
    return match.group(1) if match else None


def php_release(title: str, link: str) -> str | None:
    """The version a php.net release item announces (``PHP 8.4.26 released!``), else None.

    Only the title names the version, and only an item whose link is on ``PHP_HOSTS`` counts; the summary and the
    link path are never read for it.
    """
    match = PHP_RELEASE_RE.match(title)
    return match.group(1) if match and _host(link) in PHP_HOSTS else None


def php_announcement(title: str, link: str) -> bool:
    """Whether a php.net item announces a security release without a version (``Critical PHP Security Release``).

    Only the title is read, and only an item whose link is on ``PHP_HOSTS`` counts. A title naming a version is a
    ``php_release`` or another item, not this one.
    """
    return (
        _host(link) in PHP_HOSTS
        and PHP_SECURITY_TITLE_RE.search(title) is not None
        and PHP_VERSION_RE.search(title) is None
    )


def nodejs_slug(link: str) -> str | None:
    """The slug of the nodejs.org vulnerability post an item links to (``october-2026-security-releases``).

    The link host must be exactly ``nodejs.org`` and its whole path ``/en/blog/vulnerability/<slug>``. The title is
    not read: the path already says the post is about a vulnerability. The query, the fragment and the scheme are
    ignored, and the page is fetched from ``NODEJS_VULN_URL`` plus the slug, never from the link.
    """
    try:
        parts = urllib.parse.urlsplit(link)
    except ValueError:  # a malformed link is simply not a nodejs.org post
        return None
    match = NODEJS_PATH_RE.fullmatch(parts.path) if (parts.hostname or "").lower() == NODEJS_HOST else None
    return match.group(1) if match else None


def _items(export: FeedExport) -> list[Item]:
    items = []
    for entry in export.items:
        explicit = extract_ids(entry.title, entry.summary, entry.link)
        dsa = dsa_id(entry.title)
        items.append(
            Item(
                entry.guid,
                entry.title,
                entry.link,
                entry.summary,
                entry.published,
                (*explicit, dsa) if dsa and dsa not in explicit else explicit,
                entry.source_title,
                entry.source_url,
            )
        )
    return items


def parse_feed(body: bytes) -> list[Item]:
    return _items(parse_greader(body))


def headline(title: str, summary: str) -> tuple[str, str]:
    """(heading, excerpt): a whole post used as the title becomes its subject, and the excerpt never repeats it."""
    match = POST_SUBJECT_RE.match(title)
    if match:
        body = POST_SUBJECT_RE.match(summary)
        return match.group(1), body.group(2) if body else summary
    if summary.startswith(title):
        return title, summary[len(title) :].strip()
    return title, summary


def item_headline(item: Item, language: str) -> tuple[str, str]:
    """``headline`` of an item, with the words the service wrote itself taken from the catalogue in ``language``.

    The keys are resolved first because ``headline`` drops a summary that starts with the title, and it must
    compare the words a reader will see. An item with no key is publisher text and passes through unchanged.
    """
    fields = dict(item.text_fields)
    title = messages.text(language, item.title_key, **fields) if item.title_key else item.title
    summary = messages.text(language, item.summary_key, **fields) if item.summary_key else item.summary
    return headline(title, summary)


def _matches_product(text: str, host: str, product, *, loose: bool = False) -> bool:
    """A product matches when the link is on one of its domains or its name appears in the text.

    ``loose`` treats a space, a hyphen and an underscore inside a name as the same character.
    """
    if host and any(host == domain or host.endswith("." + domain) for domain in product.domains):
        return True
    lowered = text.lower()
    for alias in (product.id, *product.aliases):
        name = re.escape(alias.lower())
        if loose:
            name = "[ _-]+".join(re.escape(part) for part in re.split("[ _-]+", alias.lower()))
        if re.search(rf"(?<![a-z0-9]){name}(?![a-z0-9])", lowered):
            return True
    return False


def _scope_of(item: Item) -> tuple[str, str, bool]:
    """The link host and the text that a product, wanted or excluded, is matched against, and whether loosely."""
    if names := getattr(item, "names", ""):  # a parsed ``FeedEntry`` is filtered too and has neither field
        return "", names, True
    if getattr(item, "title_only", False):
        return "", item.title, False
    text = f"{item.title} {item.summary} {item.source_title}"
    if match := DSA_RE.match(item.title):
        text += f" {match.group(2)} - security update"  # one form for aliases: some feeds write the title with "--"
    return _host(item.link), text, False


def matched_products(item: Item, policy: Policy) -> tuple[str, ...]:
    """The ids of the configured watchlist products this item matches, sorted.

    The one implementation of a product match: ``passes_filter`` uses it for scope, and ``classify_new``
    records the result on the queued message so routing can match on it later.
    """
    host, text, loose = _scope_of(item)
    return tuple(
        sorted(product.id for product in policy.products if _matches_product(text, host, product, loose=loose))
    )


def track_products(state: dict, policy: Policy, now: int) -> bool:
    """Keep the match times to the products of the list; True when the list has a product not tracked before.

    ``product_matches`` maps a product to the date of the newest item that matched it, and ``product_since`` to the
    first pass that had it in the list: without that a missing match says nothing. A value that is no past epoch is
    dropped, as a product that left the list is.
    """
    listed = {product.id for product in policy.products}
    for key in ("product_matches", "product_since"):
        stored = state.pop(key, None)
        if listed:
            state[key] = {
                name: at
                for name, at in (stored.items() if isinstance(stored, dict) else ())
                if name in listed and type(at) is int and 0 < at <= now
            }
    if not listed:
        return False
    new = listed - state["product_since"].keys()
    state["product_since"].update(dict.fromkeys(new, now))
    return bool(new)


def record_matches(state: dict, products: Collection[str], published: int | None, now: int, *, new: bool) -> None:
    """Note an item that matched ``products``; ``track_products`` ran before.

    An item without a date counts as ``now`` when it is ``new``, or when nothing matched the product before: a feed
    repeats its entries on every read.
    """
    matches = state["product_matches"] if products else {}
    for product in products:
        last = matches.get(product, 0)
        if published is not None:
            matches[product] = max(last, min(published, now))
        elif new or not last:
            matches[product] = now


def _names_excluded(text: str, host: str, policy: Policy, *, loose: bool = False) -> bool:
    by_id = {product.id: product for product in policy.products}
    # An exclusion may name a product the scope does not define.
    excluded = (by_id.get(name) or Product(name, (), (), False) for name in policy.excluded_products)
    return any(_matches_product(text, host, product, loose=loose) for product in excluded)


def filter_reason(item: Item, policy: Policy, matched: tuple[str, ...] | None = None) -> str:
    """Why this item is outside the configured scope, or ``""`` when it is inside it.

    An excluded product is dropped first, even without a product list. Debian publishes every package, so
    ``debian_source_packages`` decides Debian DSA items (on ``lists.debian.org`` or starting with ``DSA-``)
    before ``products`` is checked; malformed DSA titles and unlisted packages return ``"debian-package"``.
    A configured watchlist is a scope, not a label: any other item that matches no configured product is
    dropped, and nginx.org mixes news with security notes. The one implementation of the decision, so the
    page that explains a scope cannot disagree with the pass that applies it. ``matched`` is the result of
    ``matched_products`` when the caller already has it.
    """
    host, text, loose = _scope_of(item)
    if _names_excluded(text, host, policy, loose=loose):
        return "excluded-product"
    if host == "lists.debian.org" or item.title.startswith("DSA-"):
        match = DSA_RE.match(item.title)
        if not match:
            return "debian-package"
        package = match.group(2).lower()
        if not any(fnmatch.fnmatchcase(package, pattern) for pattern in policy.debian_source_packages):
            return "debian-package"
        return ""
    if policy.products and not (matched_products(item, policy) if matched is None else matched):
        return "no-product-match"
    # An identifier makes a post an advisory, also one that only a structured field names.
    if host == "nginx.org" or host.endswith(".nginx.org"):
        text = f"{item.title} {item.summary}".lower()
        if not item.explicit and not any(keyword in text for keyword in NGINX_KEYWORDS):
            return "nginx-keyword"
        return ""
    if host == "docs.gitlab.com":  # its feed lists every patch release
        text = f"{item.title} {item.summary}".lower()
        # What the vendor says of the release counts more than a CVE of an earlier one that the post mentions.
        if GITLAB_NO_SECURITY_FIXES in text or not (
            item.explicit or any(keyword in text for keyword in NGINX_KEYWORDS)
        ):
            return "gitlab-no-security-fix"
    return ""


def passes_filter(item: Item, policy: Policy, matched: tuple[str, ...] | None = None) -> bool:
    """Whether the item is inside the configured scope; the decision itself is :func:`filter_reason`."""
    return filter_reason(item, policy, matched) == ""


# --------------------------------------------------------------------------
# Severity facts


@dataclass(frozen=True)
class CveFacts:
    cvss: float | None
    ssvc: str | None
    epss: float | None
    percentile: float | None
    #: Every lookup this CVE needed answered. An incomplete record is unknown, never LOW.
    complete: bool
    #: Not looked up in CVE.org/NVD because its item named more CVEs than MAX_ITEM_CVE_LOOKUPS.
    skipped: bool = False
    #: The metric that gave ``cvss`` has a vector with ``AV:N``, ``PR:N`` and ``UI:N`` (see ``remote_unauth``).
    remote_unauth: bool = False
    #: A request for this CVE began and the pass budget ended the lookup. The EPSS request names every CVE of a call, so
    #: one that spends the budget counts for each of them. It is no failure of a provider, but unlike a lookup that
    #: never began it spent the budget, so a caller that orders its work must give it a turn.
    interrupted: bool = False
    #: What the providers said, before it was reduced to the fields above (see ``cve_org_evidence``). The
    #: ``takeover`` rule reads it. ``None`` when nothing was looked up, or an earlier release cached the facts.
    evidence: dict | None = None
    #: The CVSS rows of the OSV advisories on record that alias the CVE: one more provider beside ``evidence``.
    advisory_rows: tuple = ()
    #: The words of the CVE record or the vendor's item that this CVE is exploited, when they count for the level.
    stated: dict | None = None


@dataclass(frozen=True)
class OsvFacts:
    cves: tuple[str, ...]
    cvss: float | None
    complete: bool
    #: OSV keeps serving a withdrawn record. The lifecycle is retained, but that record is not evidence of a
    #: current severity: it carries no ``cvss`` and makes no completeness claim.
    withdrawn: bool = False
    #: The CVSS rows and CWE ids of the record, as in ``CveFacts.evidence``.
    evidence: dict | None = None


@dataclass(frozen=True)
class PhpRelease:
    """What php.net's ChangeLog section for one release names (see ``Intel.php_cves``)."""

    #: Newest first (year, then number, descending), so MAX_ITEM_CVE_LOOKUPS drops the old references.
    cves: tuple[str, ...]
    #: In page order; the item uses them only when the section names no CVE.
    ghsas: tuple[str, ...]
    #: Every version released the same day whose section names a CVE or GHSA, newest first.
    versions: tuple[str, ...]


@dataclass(frozen=True)
class NodejsRelease:
    """What a nodejs.org security release post names (see ``Intel.nodejs_page``)."""

    #: Newest first (year, then number, descending), so MAX_ITEM_CVE_LOOKUPS drops the old references.
    cves: tuple[str, ...]
    #: The release lines the opening sentence names (``26.x``), in page order; empty when it is not found.
    lines: tuple[str, ...]


def remote_unauth(vector: object) -> bool:
    """True for a CVSS v3.x or v4.0 vector string holding the tokens ``AV:N``, ``PR:N`` and ``UI:N``.

    The vector is split on ``/`` and compared token by token, so ``AV:N`` never matches inside another token. A v2
    vector has no ``PR`` or ``UI`` token and never qualifies.
    """
    return isinstance(vector, str) and {"AV:N", "PR:N", "UI:N"} <= set(vector.split("/"))


#: The metric tokens that say High (v2: Complete) confidentiality or integrity. Each name means this in every CVSS
#: version that has it, so one set serves them all.
_HIGH_IMPACT = frozenset({"C:H", "I:H", "VC:H", "VI:H", "SC:H", "SI:H", "C:C", "I:C"})
_HIGH_AVAILABILITY = frozenset({"A:H", "VA:H", "SA:H"})
#: Who can attack: the three metrics that must hold exactly these values.
_TAKEOVER_REACH = frozenset({"AV:N", "PR:N", "UI:N"})
_LOGIN_REACH = frozenset({"AV:N", "PR:L", "UI:N"})
_V3_BASE = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"}
_V4_BASE = {"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA"} | dict.fromkeys(
    ("VC", "VI", "VA", "SC", "SI", "SA"), "HLN"
)
#: The mandatory metrics, with their values, of each vector that can prove that an impact is not High.
_BASE_METRICS = {"CVSS:3.0": _V3_BASE, "CVSS:3.1": _V3_BASE, "CVSS:4.0": _V4_BASE}


@dataclass(frozen=True)
class _Vector:
    """One provider's CVSS row, read by exact metric tokens."""

    score: float | None
    tokens: frozenset[str]
    #: The whole v3.x or v4.0 vector was understood. Only then does a token it lacks say anything: a truncated,
    #: contradictory or v2 vector never proves a low impact.
    readable: bool

    @property
    def high(self) -> bool:
        return not self.tokens.isdisjoint(_HIGH_IMPACT)

    @property
    def reach(self) -> frozenset[str]:
        """Its attack vector, privilege and interaction tokens; empty unless it states each of the three once."""
        found = [token for token in self.tokens if token.partition(":")[0] in ("AV", "PR", "UI")]
        clear = sorted(token.partition(":")[0] for token in found) == ["AV", "PR", "UI"]
        return frozenset(found if clear else ())


def _total_impact(facts: CveFacts) -> bool:
    """Whether CISA rates the technical impact total: an attacker gets control, whatever the vectors say."""
    ssvc = facts.evidence.get("ssvc") if isinstance(facts.evidence, dict) else None
    return isinstance(ssvc, dict) and ssvc.get("Technical Impact") == "total"


def _readable(vector: str) -> bool:
    version, *tokens = vector.split("/")
    base = _BASE_METRICS.get(version)
    metrics = dict(token.split(":") for token in tokens if re.fullmatch(r"[A-Z]{1,3}:[A-Za-z]{1,6}", token))
    return (
        base is not None
        and len(metrics) == len(tokens)  # no metric twice, and nothing that is not one
        and all(name in metrics and metrics[name] in tuple(values) for name, values in base.items())
    )


def _cvss_rows(evidence: Mapping) -> list:
    """The stored CVSS rows. The state is JSON a person can edit: a damaged list is one unreadable row, not none."""
    rows = evidence.get("cvss", [])
    return rows if isinstance(rows, list) else [None]


def _with_advisories(cache: Mapping, facts: dict[str, CveFacts]) -> dict[str, CveFacts]:
    """``facts`` with ``advisory_rows`` filled from the OSV records in the cache."""
    for entry in cache.values():
        held = entry.get("evidence")
        for cve in _stored_list(entry.get("cves")) if isinstance(held, dict) else ():
            if cve in facts:
                fact = facts[cve]
                facts[cve] = replace(fact, advisory_rows=(*fact.advisory_rows, *_cvss_rows(held)))
    return facts


def _vectors(facts: CveFacts) -> list[_Vector] | None:
    """The CVSS rows on record for a CVE; None when an earlier release stored the facts without them."""
    if not isinstance(facts.evidence, dict):
        return None
    found = []
    for row in (*_cvss_rows(facts.evidence), *facts.advisory_rows):
        _, _, score, text = row if isinstance(row, list) and len(row) == 4 else (None, None, None, None)
        text = text if isinstance(text, str) else ""
        score = _bounded(score, 0.0, 10.0)
        found.append(_Vector(facts.cvss if score is None else score, frozenset(text.split("/")), _readable(text)))
    if len(found) >= MAX_EVIDENCE_ROWS:  # The list was cut there, so what it does not say is unknown.
        found.append(_Vector(None, frozenset(), False))
    return found


def _best(scores: Sequence[tuple[float, bool]]) -> tuple[float | None, bool]:
    """(highest score, whether any metric giving that score is remote and unauthenticated)."""
    if not scores:
        return None, False
    top = max(score for score, _ in scores)
    return top, any(remote for score, remote in scores if score == top)


#: The CVSS members of a CVE.org metric and the version each one holds.
_CVSS_KEYS = {"cvssV4_0": "4.0", "cvssV3_1": "3.1", "cvssV3_0": "3.0", "cvssV2_0": "2.0"}


def _scores(metrics: object) -> tuple[list[tuple[float, bool]], bool]:
    """(usable scores, whether a supported metric was present but unreadable).

    A malformed supported metric means the severity was not fully measured: the caller must treat the facts as
    incomplete, or a readable LOW beside an unreadable CRITICAL would authorize a suppression.
    """
    found: list[tuple[float, bool]] = []
    malformed = False
    for metric in metrics if isinstance(metrics, list) else []:
        for key in _CVSS_KEYS:
            if not isinstance(metric, dict) or key not in metric:
                continue
            data = metric.get(key)
            if not isinstance(data, dict):
                malformed = True
                continue
            score = _bounded(data.get("baseScore"), 0.0, 10.0)
            if score is None:
                malformed = True
            else:
                found.append((score, remote_unauth(data.get("vectorString"))))
    return found, malformed


#: The SSVC decision points kept, with the values each may take.
_SSVC_POINTS = {
    "Exploitation": {"none", "poc", "active"},
    "Automatable": {"yes", "no"},
    "Technical Impact": {"partial", "total"},
}


def _dicts(value: object) -> list[dict]:
    """The objects of a provider's list; anything else in it, or another type, is skipped."""
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _ssvc(metrics: object, point: str) -> str | None:
    """The first usable value of one SSVC decision point; None (not measured) when no metric gives one."""
    for metric in _dicts(metrics):
        other = metric.get("other")
        if not isinstance(other, dict) or other.get("type") != "ssvc":
            continue
        content = other.get("content")
        for option in _dicts(content.get("options") if isinstance(content, dict) else None):
            value = option.get(point)
            if isinstance(value, str) and value.lower() in _SSVC_POINTS[point]:
                return value.lower()
    return None


def _evidence_text(value: object) -> str:
    return _cap(value, MAX_EVIDENCE_TEXT) if isinstance(value, str) else ""


def _cvss_row(provider: str, version: object, data: Mapping) -> list:
    """``[provider, CVSS version, base score or None, vector]``: one provider's own statement, never reconciled."""
    known = version if isinstance(version, str) and version in _CVSS_KEYS.values() else ""
    return [provider, known, _bounded(data.get("baseScore"), 0.0, 10.0), _evidence_text(data.get("vectorString"))]


def _distinct(rows: Iterable[list]) -> list[list]:
    """The rows without exact repeats. Rows that disagree in any field all stay."""
    kept: list[list] = []
    for row in rows:
        if row not in kept and len(kept) < MAX_EVIDENCE_ROWS:
            kept.append(row)
    return kept


def _cwes(values: object) -> list[str]:
    found = [value for value in values if isinstance(value, str)] if isinstance(values, list) else []
    return list(dict.fromkeys(value for value in found if CWE_RE.fullmatch(value)))[:MAX_EVIDENCE_ROWS]


def _affected_text(affected: object) -> str:
    """The affected ranges a CNA lists, as ``<product> <first> before <fixed>``; empty when it lists none.

    A last ``…`` says that more is affected: the versions that a product does not list are too.
    """
    parts = []
    for product in _dicts(affected):
        for version in _dicts(product.get("versions")):
            if version.get("status") != "affected":
                continue
            words = [product.get("product"), version.get("version")]
            for key, word in (("lessThan", "before"), ("lessThanOrEqual", "up to")):
                if isinstance(version.get(key), str):
                    words += [word, version[key]]
            parts.append(" ".join(word for word in words if isinstance(word, str)))
    if parts and any(product.get("defaultStatus") == "affected" for product in _dicts(affected)):
        parts.append("…")
    return _evidence_text("; ".join(dict.fromkeys(parts)))


#: A version as a person writes one; a commit hash or a wildcard is none.
_PLAIN_VERSION_RE = re.compile(r"v?[0-9]{1,9}(?:\.[0-9A-Za-z]+)*(?:[-+~][0-9A-Za-z.+~-]+)?")
MAX_FIXED_VERSION = 24


def _fixed_version(affected: object) -> str:
    """The first version that is not affected, only when the CNA states it: one affected range, ended by ``lessThan``.

    Several ranges have several ends, and no one version answers for all of them. A bound below the start of its range
    is a mistake in the record, and one whose status the record calls unknown is not a fix.
    """
    products = _dicts(affected)
    ranges = [row for product in products for row in _dicts(product.get("versions")) if row.get("status") == "affected"]
    if len(ranges) != 1 or any(product.get("defaultStatus") == "affected" for product in products):
        return ""
    [only] = ranges
    end = only.get("lessThan")
    if not isinstance(end, str) or "lessThanOrEqual" in only or "changes" in only or only.get("versionType") == "git":
        return ""
    start, bound = _numbers(only.get("version")), _numbers(end)
    if start and bound and start > bound:
        return ""
    clean = {
        row.get("version")
        for product in products
        for row in _dicts(product.get("versions"))
        if row.get("status") == "unaffected" and isinstance(row.get("version"), str)
    }
    if end not in clean and any(product.get("defaultStatus") == "unknown" for product in products):
        return ""
    return end if len(end) <= MAX_FIXED_VERSION and _PLAIN_VERSION_RE.fullmatch(end) else ""


def _numbers(version: object) -> tuple[int, ...]:
    """The leading numbers of a version, enough to see that one is below another."""
    match = re.match(r"v?([0-9]{1,9}(?:\.[0-9]{1,9})*)", version) if isinstance(version, str) else None
    return tuple(int(part) for part in match.group(1).split(".")) if match else ()


def _stated_fix(facts: Iterable[CveFacts]) -> tuple[str, ...] | None:
    """The fixed version that the records of these CVEs state; None when they do not all state the same one."""
    stated = set()
    for fact in facts:
        fixed = fact.evidence.get("fixed") if isinstance(fact.evidence, dict) else None
        stated.add(fixed if isinstance(fixed, str) else "")
    if len(stated) > 1:
        return None
    return tuple(fixed for fixed in stated if fixed)


def _containers(document: Mapping) -> list[tuple[str, dict]]:
    """The CVE.org containers whose measurements count: the CNA's, then each CISA-ADP one."""
    containers = document.get("containers")
    containers = containers if isinstance(containers, dict) else {}
    cna = containers.get("cna")
    found = [("CNA", cna)] if isinstance(cna, dict) else []
    for adp in _dicts(containers.get("adp")):
        provider = adp.get("providerMetadata")
        if isinstance(provider, dict) and provider.get("shortName") == "CISA-ADP":
            found.append(("CISA-ADP", adp))
    return found


def cve_org_evidence(document: Mapping) -> dict:
    """What a CVE.org record says about severity, kept next to the one score ``cve_org_facts`` takes from it.

    ``cvss`` holds one ``_cvss_row`` per vector, ``ssvc`` the decision points CISA gave (a missing one is unknown),
    ``cwe`` the weakness ids and ``affected`` the CNA's version text. ``fixed`` is there only when ``_fixed_version``
    has one.
    """
    rows: list[list] = []
    cwes: list[object] = []
    ssvc: dict[str, str] = {}
    affected = fixed = ""
    for name, container in _containers(document):
        for metric in _dicts(container.get("metrics")):
            rows += [
                _cvss_row(name, version, metric[key])
                for key, version in _CVSS_KEYS.items()
                if isinstance(metric.get(key), dict)
            ]
        for problem in _dicts(container.get("problemTypes")):
            cwes += [text.get("cweId") for text in _dicts(problem.get("descriptions"))]
        if name == "CNA":
            affected = _affected_text(container.get("affected"))
            fixed = _fixed_version(container.get("affected"))
            continue
        for point in _SSVC_POINTS:
            if value := _ssvc(container.get("metrics"), point):
                ssvc.setdefault(point, value)
    evidence = {"cvss": _distinct(rows), "ssvc": ssvc, "cwe": _cwes(cwes), "affected": affected}
    return {**evidence, "fixed": fixed} if fixed else evidence


def _description(document: Mapping) -> str:
    """The first English description that the CNA wrote; empty when it wrote none."""
    texts = (row for name, held in _containers(document) if name == "CNA" for row in _dicts(held.get("descriptions")))
    english = (row.get("value") for row in texts if str(row.get("lang")).lower().startswith("en"))
    return next((text for text in english if isinstance(text, str) and text.strip()), "")


def nvd_evidence(document: Mapping) -> tuple[list[list], list[str]]:
    """(the CVSS rows, the CWE ids) of an NVD response. A score NVD only passes on is marked ``NVD (secondary)``."""
    records = _dicts(document.get("vulnerabilities"))
    cve = records[0].get("cve") if records else None
    cve = cve if isinstance(cve, dict) else {}
    metrics = cve.get("metrics")
    rows = [
        _cvss_row("NVD" if entry.get("type") == "Primary" else "NVD (secondary)", data.get("version"), data)
        for entries in (metrics.values() if isinstance(metrics, dict) else ())
        for entry in _dicts(entries)
        if isinstance(data := entry.get("cvssData"), dict)
    ]
    weaknesses = [text for weakness in _dicts(cve.get("weaknesses")) for text in _dicts(weakness.get("description"))]
    return rows, _cwes([text.get("value") for text in weaknesses])


def cve_org_facts(document: dict) -> tuple[float | None, str | None, bool, bool]:
    """(CVSS, SSVC exploitation, whether the chosen score is remote and unauthenticated, any metric malformed).

    The CNA score wins; CISA-ADP supplies one only when the CNA gave none.
    """
    scores: dict[str, list[tuple[float, bool]]] = {"CNA": [], "CISA-ADP": []}
    ssvc = None
    malformed = False
    for name, container in _containers(document):
        found, unreadable = _scores(container.get("metrics"))
        scores[name] += found
        malformed = malformed or unreadable
        if name == "CISA-ADP":
            ssvc = ssvc or _ssvc(container.get("metrics"), "Exploitation")
    cvss, remote = _best(scores["CNA"] or scores["CISA-ADP"])
    return cvss, ssvc, remote, malformed


def parse_nvd(document: dict) -> float | None:
    """The NVD Primary score, or any score when NVD names no Primary."""
    return nvd_facts(document)[0]


def _nvd_record_matches(document: dict, cve: str) -> bool:
    """The response must describe the requested CVE: an unrelated record would be false evidence."""
    vulnerabilities = document.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or not vulnerabilities:
        return False
    for entry in vulnerabilities:
        record = entry.get("cve") if isinstance(entry, dict) else None
        if not isinstance(record, dict):
            return False
        identifier = record.get("id")
        if not isinstance(identifier, str) or identifier.upper() != cve.upper():
            return False
    return True


def nvd_facts(document: dict) -> tuple[float | None, bool, bool]:
    """``parse_nvd`` plus whether that score is remote/unauthenticated (same source) and whether a supported
    metric was present but unreadable: a partially readable metrics list is not a measurement."""
    vulnerabilities = document.get("vulnerabilities")
    first = vulnerabilities[0] if isinstance(vulnerabilities, list) and vulnerabilities else None
    cve = first.get("cve") if isinstance(first, dict) else None
    metrics = cve.get("metrics") if isinstance(cve, dict) else None
    primary: list[tuple[float, bool]] = []
    other: list[tuple[float, bool]] = []
    malformed = False
    for entries in metrics.values() if isinstance(metrics, dict) else []:
        for entry in entries if isinstance(entries, list) else []:
            data = entry.get("cvssData") if isinstance(entry, dict) else None
            if not isinstance(data, dict):
                malformed = True
                continue
            score = _bounded(data.get("baseScore"), 0.0, 10.0)
            if score is None:
                malformed = True
                continue
            (primary if entry.get("type") == "Primary" else other).append(
                (score, remote_unauth(data.get("vectorString")))
            )
    score, remote = _best(primary or other)
    return score, remote, malformed


def _number(value: object) -> float | None:
    """A finite float, or None: ``NaN``/``Infinity`` from a feed must never reach a decision or a render."""
    if isinstance(value, bool):
        return None
    try:
        number = float(value) if isinstance(value, (int, float, str)) else None
    except (ValueError, OverflowError):
        return None
    return number if number is not None and math.isfinite(number) else None


def _bounded(value: object, low: float, high: float) -> float | None:
    number = _number(value)
    return number if number is not None and low <= number <= high else None


def _cve_age(cve: str) -> tuple[int, int]:
    """(year, number) for ordering; a suffix too long to be an integer is treated as number 0.

    ``CVE_RE`` accepts any number of digits, and ``int()`` refuses absurd lengths: sorting untrusted ids must
    not raise inside classification.
    """
    _, year, number = cve.split("-")
    return int(year), int(number) if len(number) <= 18 else 0


def parse_nodejs_page(text: str) -> NodejsRelease:
    """The CVE ids (newest first) and release lines of a nodejs.org security release post.

    Page text is untrusted: every id is re-read with the module's own pattern, and a release line is kept only as
    ASCII ``N.x`` from the opening sentence.
    """
    cves = sorted({_normalise_id(found) for found in CVE_RE.findall(text)}, key=_cve_age, reverse=True)
    opening = _NODEJS_LINES_RE.search(text)
    lines = tuple(dict.fromkeys(_NODEJS_LINE_RE.findall(opening.group(1)))) if opening else ()
    return NodejsRelease(tuple(cves), lines)


def _newest_version_first(versions: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(versions, key=lambda version: [int(part) for part in version.split(".")], reverse=True))


def parse_php_changelog(text: str) -> dict[str, tuple[str | None, tuple[str, ...], tuple[str, ...]]]:
    """Per version section of a php.net ChangeLog page: (release date, CVE ids newest first, GHSA ids in page order).

    Page text is untrusted: a version is kept only as ASCII ``X.Y.Z`` and a date only as ``YYYY-MM-DD``, and every id
    is re-read with the module's own patterns.
    """
    sections: dict[str, tuple[str | None, tuple[str, ...], tuple[str, ...]]] = {}
    for match in _PHP_SECTION_RE.finditer(text):
        version, body = match.groups()
        date = _PHP_DATE_RE.search(body)
        cves = sorted({_normalise_id(found) for found in CVE_RE.findall(body)}, key=_cve_age, reverse=True)
        ghsas = tuple(dict.fromkeys(_normalise_id(found) for found in GHSA_RE.findall(body)))
        sections.setdefault(version, (date.group(1) if date else None, tuple(cves), ghsas))
    return sections


class Intel:
    """The lookups behind a verdict, cached in the state file for 24 hours."""

    def __init__(
        self,
        http: Http,
        cache: dict[str, dict],
        clock: Callable[[], float],
        sleep: Callable[[float], None],
        *,
        nvd_key: str = "",
        remaining: Callable[[], float] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._http = http
        self._cache = cache
        self._clock = clock
        self._sleep = sleep
        #: The seconds the pass budget leaves for the current stage (``budget.BudgetedHttp.remaining``), or ``None``
        #: for no budget. A lookup the budget cannot cover is deferred rather than attempted, never failed.
        self._remaining = remaining
        #: A free NVD API key raises the limit from 5 to 50 requests per 30 s, so the pace follows the key.
        self._nvd_key = nvd_key
        self._nvd_pace = NVD_KEY_PACE_SECONDS if nvd_key else NVD_PACE_SECONDS
        self._monotonic = monotonic
        #: Anchored at construction so dry runs, interrupted passes, and back-to-back processes stay paced.
        self._last_nvd: float = self._monotonic()
        self.nvd_left = MAX_NVD_CALLS
        #: What NVD last said in this pass about the configured key: rejected (``True``), accepted (``False``), or
        #: nothing (``None``). After a rejection the pass makes no further NVD request.
        self.nvd_key_rejected: bool | None = None
        #: Enrichment pages this pass may still fetch: tracker pages (``dsa_cves``), ChangeLogs (``php_cves``) and
        #: Node.js posts (``nodejs_page``).
        self.tracker_left = MAX_TRACKER_FETCHES
        #: The ChangeLog sections read in this pass by major version, ``None`` after a fault. Never in the state file.
        self._changelogs: dict[str, dict[str, tuple[str | None, tuple[str, ...], tuple[str, ...]]] | None] = {}
        #: The Node.js posts read in this pass by slug, ``None`` after a fault. Never in the state file.
        self._nodejs: dict[str, NodejsRelease | None] = {}
        #: What each OSV record fetched in this pass says about its advisory, by advisory id: the CVE ids it aliases
        #: (``cves``) and its raw ``affected`` list. Only the pass reads it, and only to keep applicability evidence
        #: for an imported inventory; it never reaches a verdict.
        self.affected: dict[str, dict] = {}
        #: The evidence of the lookups in progress, by CVE id; it is cached only with a complete measurement.
        self._evidence: dict[str, dict] = {}
        #: The English description the CNA wrote for each CVE read in this pass, for ``decide``. Never in the state.
        self.descriptions: dict[str, str] = {}

    def out_of_time(self) -> bool:
        """Whether the pass budget is spent, so that no lookup can be made now."""
        return self._remaining is not None and self._remaining() <= 0

    def _fits(self, seconds: float) -> bool:
        """Whether ``seconds`` of waiting still end inside the pass budget."""
        return self._remaining is None or self._remaining() > seconds

    def _get(
        self, url: str, extra_headers: Mapping[str, str] | None = None, response_headers: dict[str, str] | None = None
    ) -> tuple[int, object]:
        """Status and parsed body of a JSON GET; ``response_headers``, when given, receives the answer's headers."""
        headers = {"Accept": "application/json"}
        if extra_headers:
            headers.update(extra_headers)
        status, received, body = self._http("GET", url, headers, None)
        if response_headers is not None:
            response_headers.update(received)
        return status, (parse_json(body) if status == 200 else None)

    def _fresh(self, key: str, force: bool) -> dict | None:
        entry = self._cache.get(key)
        if not force and entry is not None and self._clock() - entry["at"] < CACHE_TTL:
            return entry
        return None

    def _cve_org(self, cve: str) -> tuple[bool, float | None, str | None, bool]:
        status, document = self._get(CVE_ORG_URL + cve)
        if status == 404:
            return True, None, None, False
        if not isinstance(document, dict):
            return False, None, None, False
        metadata = document.get("cveMetadata")
        identifier = metadata.get("cveId") if isinstance(metadata, dict) else None
        if not isinstance(identifier, str) or identifier.upper() != cve.upper():
            # A missing or different identity is not evidence about the requested CVE (an error body has none).
            return False, None, None, False
        cvss, ssvc, remote, malformed = cve_org_facts(document)
        description = _description(document)
        words = stated.in_record(description, cve.upper())
        # The key says, if only with None, that this release read the text (``_news_statement``).
        self._evidence.setdefault(cve, {}).update(cve_org_evidence(document) | {"stated": words})
        self.descriptions[cve] = description
        # An unreadable supported metric means the severity was not measured in full: fail closed.
        return (not malformed, cvss, ssvc, remote)

    def _nvd_wait(self) -> float:
        """Seconds remaining before the next NVD request stays within ``_nvd_pace``."""
        elapsed = self._monotonic() - self._last_nvd
        if elapsed < 0:
            return self._nvd_pace
        return max(0.0, min(self._nvd_pace, self._nvd_pace - elapsed))

    @contextlib.contextmanager
    def _nvd_turn(self) -> Iterator[None]:
        """The pace of one NVD request, whatever it asks for: the wait before it and the time it ended."""
        wait = self._nvd_wait()
        if self._remaining is not None:
            wait = min(wait, max(0.0, self._remaining()))  # the budget ends first: the request is then refused
        if wait > 0:
            self._sleep(wait)
        try:
            yield
        finally:
            self._last_nvd = self._monotonic()

    def nvd(self, query: str) -> tuple[int, Mapping[str, str], bytes]:
        """One paced search of the NVD CVE API, for a source. It does not count towards ``MAX_NVD_CALLS``."""
        if self.nvd_key_rejected:
            raise SourceError("the NVD API was not asked: it rejected the configured nvd_api_key in this pass")
        headers = {"Accept": "application/json", **({"apiKey": self._nvd_key} if self._nvd_key else {})}
        with self._nvd_turn():
            answer = self._http("GET", NVD_API_URL + query, headers, None)
        self._judge_nvd_key(answer[0], answer[1])
        return answer

    def _judge_nvd_key(self, status: int, headers: Mapping[str, str]) -> None:
        """Record what an answer says about the configured key; a failure without one says nothing.

        NVD refuses an unknown, expired or inactive key with an empty 404 that only this header tells apart from
        "no record".
        """
        if not self._nvd_key or status not in (200, 404):
            return
        self.nvd_key_rejected = status == 404 and "apikey" in header(headers, "message").lower()
        if self.nvd_key_rejected:
            LOG.warning(
                "nvd: the configured nvd_api_key was rejected; no further NVD request in this pass, and the "
                "scores it would have given stay unmeasured"
            )

    def _nvd(self, cve: str) -> tuple[bool, float | None, bool]:
        response_headers: dict[str, str] = {}
        with self._nvd_turn():
            # Without a key this sends no header at all: NVD then applies its anonymous limit, and the pace above
            # already respects it.
            status, document = (
                self._get(NVD_URL + cve, {"apiKey": self._nvd_key}, response_headers)
                if self._nvd_key
                else self._get(NVD_URL + cve)
            )
        self._judge_nvd_key(status, response_headers)
        if self.nvd_key_rejected:
            return False, None, False
        if status == 404:
            return True, None, False
        # A 200 must carry the NVD envelope for *this* CVE: an error body, {} or another CVE's record is a
        # failed lookup, never "no score".
        if not isinstance(document, dict) or not _nvd_record_matches(document, cve):
            return False, None, False
        score, remote, malformed = nvd_facts(document)
        rows, weaknesses = nvd_evidence(document)
        held = self._evidence.setdefault(cve, {})
        held["cvss"] = _distinct([*held.get("cvss", ()), *rows])
        held["cwe"] = _cwes([*held.get("cwe", ()), *weaknesses])
        # A supported metric that could not be read means the severity was not measured in full: fail closed.
        return (not malformed, score, remote)

    def _epss(self, cves: Sequence[str]) -> dict[str, tuple[float | None, float | None]] | None:
        scores: dict[str, tuple[float | None, float | None]] = {}
        for start in range(0, len(cves), EPSS_BATCH):
            status, document = self._get(EPSS_URL + ",".join(cves[start : start + EPSS_BATCH]))
            data = document.get("data") if isinstance(document, dict) else None
            if status != 200 or not isinstance(data, list):
                return None
            requested = {cve.upper() for cve in cves[start : start + EPSS_BATCH]}
            if data and any(
                not isinstance(row, dict) or not isinstance(row.get("cve"), str) or row["cve"].upper() not in requested
                for row in data
            ):
                # A batch with an unusable row, or one describing a CVE nobody asked for, is a failed
                # measurement: accepting it would make the requested CVE look like "no score".
                return None
            for row in data:
                if row.get("epss") is None:
                    # A row for the CVE without its exploitation-probability score is malformed: "no score" is
                    # expressed by the CVE being absent from the response, never by a partial row.
                    return None
                score = _bounded(row.get("epss"), 0.0, 1.0)
                percentile = _bounded(row.get("percentile"), 0.0, 1.0)
                if (row.get("epss") is not None and score is None) or (
                    row.get("percentile") is not None and percentile is None
                ):
                    # A row that matched but carries an unusable number is a failed measurement. Caching it as
                    # "no score" would let a LOW CVSS suppress an advisory that was never really measured.
                    return None
                scores[row["cve"].upper()] = (score, percentile)
                day = row.get("date")
                if isinstance(day, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", day):
                    self._evidence.setdefault(row["cve"].upper(), {})["epss_date"] = day
        return scores

    def cves(
        self,
        cves: Sequence[str],
        *,
        force: bool = False,
        lookup_limit: int | None = None,
        deferred: set[str] | None = None,
        nvd_limit: int | None = None,
    ) -> dict[str, CveFacts]:
        """Facts per CVE. Only the first ``lookup_limit`` uncached CVEs go to CVE.org/NVD; EPSS is capped.

        ``deferred`` collects the CVEs that the pass budget or the NVD allowance kept from a measurement: those were
        not measured, so a caller that schedules the next attempt must not count them as tried. ``nvd_limit`` holds this
        call to that many NVD requests, for a caller that must leave the rest of the pass's ``MAX_NVD_CALLS`` to
        others; a CVE that needs one beyond it is deferred, like one past the cap.

        A deferred CVE whose request began and was cut by the pass budget is also marked ``interrupted`` on its
        facts: it is no failure of a provider, yet it spent the budget that the CVEs behind it needed, so a caller
        that orders the next attempt puts it behind them. The EPSS request of a call of up to ``EPSS_BATCH`` ids names
        every CVE of it, so when it spends the budget (it is cut, or answers with nothing left) each of them is
        marked; a larger call makes one request per batch and may mark a CVE whose batch never began, which no
        caller reads. One the budget ended before any request of the call, or in the lookup of another CVE, is only
        deferred.
        """
        deferred = set() if deferred is None else deferred
        nvd_calls = 0
        facts: dict[str, CveFacts] = {}
        missing: list[str] = []
        for cve in cves:
            entry = self._fresh(cve, force)
            if entry is None:
                missing.append(cve)
            else:
                # An entry written before ``remote_unauth`` existed reads False until it is looked up again.
                facts[cve] = CveFacts(
                    entry["cvss"],
                    entry["ssvc"],
                    entry["epss"],
                    entry["percentile"],
                    True,
                    remote_unauth=entry.get("remote_unauth") is True,
                    evidence=entry.get("evidence"),
                )
        if not missing:
            return _with_advisories(self._cache, facts)
        if self.out_of_time():
            # Nothing is asked once the pass budget is spent. These are deferred, not failed: a caller that
            # schedules the next attempt must not count them as tried.
            for cve in missing:
                facts[cve] = CveFacts(None, None, None, None, False)
                deferred.add(cve)
            return _with_advisories(self._cache, facts)
        self._evidence.clear()
        epss = self._epss(missing[:MAX_EPSS_IDS])
        # There was time left before that request, so a budget that is spent now was spent by it: it was cut, or it
        # answered with nothing left. It names every CVE of a call of up to EPSS_BATCH ids (the re-scores and the
        # drain ask for ten at most, and only they read the mark), so each has had its turn, though no lookup of its
        # own can begin. A CVE that finds the budget spent later, in the loop, only waits behind the lookup that
        # spent it.
        epss_spent = self.out_of_time()
        for position, cve in enumerate(missing):
            if position >= MAX_EPSS_IDS:
                # Past the budget this id was not measured at all: unknown, never suppressed.
                facts[cve] = CveFacts(None, None, None, None, False, skipped=True)
                continue
            score, percentile = (None, None) if epss is None else epss.get(cve, (None, None))
            if lookup_limit is not None and position >= lookup_limit:
                facts[cve] = CveFacts(None, None, score, percentile, False, skipped=True)
                continue
            if self.out_of_time():
                facts[cve] = CveFacts(None, None, score, percentile, False, interrupted=epss_spent)
                deferred.add(cve)
                continue
            complete, cvss, ssvc, remote = self._cve_org(cve)
            unscored = complete and cvss is None  # CVE.org answered, so only NVD can score it
            if unscored and self.nvd_key_rejected:
                # Failed, not deferred: a deferred CVE keeps its place in the re-score and drain queues, and would
                # hold back those CVE.org can score for as long as the key stays wrong.
                complete = False
            elif unscored:
                # Only the remaining pacing wait since Intel construction or the prior NVD call is spent from the
                # budget, so a lookup whose wait would end after it is deferred like one past the NVD cap.
                if self.nvd_left > 0 and (nvd_limit is None or nvd_calls < nvd_limit) and self._fits(self._nvd_wait()):
                    self.nvd_left -= 1
                    nvd_calls += 1
                    complete, cvss, remote = self._nvd(cve)
                else:
                    # No request was made: this is a deferral, not a measurement. Re-evaluation uses it to
                    # avoid advancing its daily clock on a CVE it never actually checked.
                    complete = False
                    deferred.add(cve)
            # A rejected key stays a failure when the budget also ended: the next pass gets the same answer.
            rejected = unscored and cvss is None and self.nvd_key_rejected
            interrupted = not complete and not rejected and self.out_of_time()
            if interrupted:
                deferred.add(cve)  # the budget, not the provider, ended this lookup
            complete = complete and epss is not None
            evidence = self._evidence.get(cve, {})
            facts[cve] = CveFacts(
                cvss,
                ssvc,
                score,
                percentile,
                complete,
                remote_unauth=remote,
                interrupted=interrupted,
                evidence=evidence,
            )
            if complete:
                self._cache[cve] = {
                    "at": int(self._clock()),
                    "cvss": cvss,
                    "ssvc": ssvc,
                    "epss": score,
                    "percentile": percentile,
                    "remote_unauth": remote,
                    "evidence": evidence,
                }
        return _with_advisories(self._cache, facts)

    def dsa_cves(self, dsa: str) -> tuple[str, ...] | None:
        """The CVE ids Debian's tracker lists for ``dsa``; ``None`` after any fault, which is logged.

        Debian's feed carries only the DSA id, so this is the one lookup that tells the item what it fixes. The URL
        is built from ``dsa`` alone, which must be an id taken from a feed title (never from its link or summary).
        A failed fetch spends the budget too. ``None`` leaves the item unclaimed for retry (for at most
        ``ENRICH_RETRY_SECONDS``); an empty tuple means a successful page names no CVE, so the item follows the
        unknown-severity warning route.
        """
        if not DSA_ID_RE.fullmatch(dsa):
            LOG.warning("debian tracker: %r is not a DSA id; not fetched", dsa)
            return None
        self.tracker_left -= 1
        status, _, body = self._http("GET", DEBIAN_TRACKER_URL + dsa, {"Accept": "text/html"}, None)
        if status != 200:
            LOG.warning("debian tracker: no page for %s (HTTP %s); the item is deferred for retry", dsa, status)
            return None
        if len(body) > MAX_TRACKER_BYTES:
            LOG.warning(
                "debian tracker: the page for %s exceeds %d bytes; the item is deferred for retry",
                dsa,
                MAX_TRACKER_BYTES,
            )
            return None
        cves = tuple(dict.fromkeys(_normalise_id(found) for found in CVE_RE.findall(body.decode("utf-8", "replace"))))
        if not cves:
            LOG.warning("debian tracker: the page for %s names no CVE; the item has unknown severity", dsa)
        return cves

    def changelog_read(self, version: str) -> bool:
        """Whether ``php_cves(version)`` needs no fetch: this pass already read (or failed) its ChangeLog."""
        return version.split(".")[0] in self._changelogs

    def announcement_read(self) -> bool:
        """Whether ``php_cves_on(day)`` needs no fetch: this pass already read (or failed) every ChangeLog it uses."""
        return all(major in self._changelogs for major in PHP_CHANGELOG_MAJORS)

    def _changelog(self, major: str) -> dict[str, tuple[str | None, tuple[str, ...], tuple[str, ...]]] | None:
        """The sections of php.net's ChangeLog for ``major``, fetched once per pass; ``None`` after any fault (logged).

        The fetch spends the tracker budget, a failed one too. A page above ``MAX_CHANGELOG_BYTES`` is not a ChangeLog.
        """
        if major not in self._changelogs:
            self.tracker_left -= 1
            status, _, body = self._http("GET", f"{PHP_CHANGELOG_URL}{major}.php", {"Accept": "text/html"}, None)
            if status != 200:
                LOG.warning(
                    "php changelog: no page for PHP %s (HTTP %s); the item is deferred for retry", major, status
                )
                self._changelogs[major] = None
            elif len(body) > MAX_CHANGELOG_BYTES:
                LOG.warning(
                    "php changelog: the page for PHP %s exceeds %d bytes; the item is deferred for retry",
                    major,
                    MAX_CHANGELOG_BYTES,
                )
                self._changelogs[major] = None
            else:
                self._changelogs[major] = parse_php_changelog(body.decode("utf-8", "replace"))
        return self._changelogs[major]

    def php_cves(self, version: str) -> PhpRelease | None:
        """What php.net's ChangeLog lists for release ``version``; ``None`` after any fault, which is logged.

        php.net's release feed names no CVE, so this is the lookup that tells the item what it fixes. The URL is built
        from the major of ``version`` alone, which must come from a release title (see ``php_release``). One page
        serves every branch of a major, so it is fetched once per pass and kept in memory only. A page that cannot be
        read, is oversize or has no section for ``version`` leaves the item unclaimed for retry. A section naming
        neither a CVE nor a GHSA gives an empty release.
        """
        if not PHP_VERSION_RE.fullmatch(version):
            LOG.warning("php changelog: %r is not a PHP version; not fetched", version)
            return None
        major = version.split(".")[0]
        sections = self._changelog(major)
        if sections is None:
            return None
        if version not in sections:
            LOG.warning(
                "php changelog: the page for PHP %s has no section for %s; the item is deferred for retry",
                major,
                version,
            )
            return None
        date, cves, ghsas = sections[version]
        versions = _newest_version_first(
            other
            for other, (day, *ids) in sections.items()
            if any(ids) and (other == version or (date is not None and day == date))
        )
        return PhpRelease(cves, ghsas, versions)

    def php_cves_on(self, day: str) -> PhpRelease | None:
        """What the ChangeLogs of ``PHP_CHANGELOG_MAJORS`` list for the releases dated ``day`` (``YYYY-MM-DD``).

        For a security announcement whose title names no version (see ``php_announcement``). Every section of that
        date naming a CVE or GHSA counts; the CVEs of all of them are merged, newest first. ``None`` after any fault or
        when no section has that date yet (php.net often updates the ChangeLog after the news); both are logged and
        leave the item unclaimed for retry. The URLs come from the constant, never from the item.
        """
        cves: set[str] = set()
        ghsas: dict[str, None] = {}
        versions: list[str] = []
        for major in PHP_CHANGELOG_MAJORS:
            sections = self._changelog(major)
            if sections is None:
                return None
            for version, (released, section_cves, section_ghsas) in sections.items():
                if released == day and (section_cves or section_ghsas):
                    cves.update(section_cves)
                    ghsas.update(dict.fromkeys(section_ghsas))
                    versions.append(version)
        if not versions:
            LOG.warning("php changelog: no section dated %s names a CVE or GHSA; the item is deferred for retry", day)
            return None
        return PhpRelease(
            tuple(sorted(cves, key=_cve_age, reverse=True)), tuple(ghsas), _newest_version_first(versions)
        )

    def nodejs_read(self, slug: str) -> bool:
        """Whether ``nodejs_page(slug)`` needs no fetch: this pass already read (or failed) that post."""
        return slug in self._nodejs

    def nodejs_page(self, slug: str) -> NodejsRelease | None:
        """What the nodejs.org vulnerability post ``slug`` names; ``None`` after any fault, which is logged.

        The feed carries a title and a link only, so this is the lookup that tells the item what it fixes. The URL is
        ``NODEJS_VULN_URL`` plus ``slug``, which must come from ``nodejs_slug``, never the item's link. One post is
        fetched once per pass and kept in memory only; a fetch spends the budget, a failed one too. An HTTP error or a
        page above ``MAX_NODEJS_PAGE_BYTES`` leaves the item unclaimed for retry (for at most
        ``ENRICH_RETRY_SECONDS``); a successful page naming no CVE gives an empty ``cves``, which the caller also
        leaves unclaimed, but for ``NODEJS_PENDING_SECONDS`` from the first such page, since the post may precede its
        CVE list.
        """
        if not NODEJS_SLUG_RE.fullmatch(slug):
            LOG.warning("nodejs.org: %r is not a vulnerability post slug; not fetched", slug)
            return None
        if slug not in self._nodejs:
            self.tracker_left -= 1
            status, _, body = self._http("GET", NODEJS_VULN_URL + slug, {"Accept": "text/html"}, None)
            if status != 200:
                LOG.warning("nodejs.org: no page for %s (HTTP %s); the item is deferred for retry", slug, status)
                self._nodejs[slug] = None
            elif len(body) > MAX_NODEJS_PAGE_BYTES:
                LOG.warning(
                    "nodejs.org: the page for %s exceeds %d bytes; the item is deferred for retry",
                    slug,
                    MAX_NODEJS_PAGE_BYTES,
                )
                self._nodejs[slug] = None
            else:
                page = parse_nodejs_page(body.decode("utf-8", "replace"))
                if not page.cves:
                    LOG.warning("nodejs.org: the page for %s names no CVE; the item waits for its CVE list", slug)
                self._nodejs[slug] = page
        return self._nodejs[slug]

    def ghsa(self, ghsa: str) -> OsvFacts:
        entry = self._fresh(ghsa, False)
        if entry is not None:
            return OsvFacts(
                tuple(entry["cves"]),
                entry["cvss"],
                bool(entry.get("complete", True)),
                bool(entry.get("withdrawn", False)),
                entry.get("evidence"),
            )
        status, document = self._get(OSV_URL + ghsa)
        if status == 404:
            # OSV does not know this advisory. That is not a measurement of zero severity: a LOW sibling must
            # not suppress an item whose other advisory is unmeasured.
            return OsvFacts((), None, False)
        if not isinstance(document, dict):
            return OsvFacts((), None, False)
        identifier = document.get("id")
        if not isinstance(identifier, str) or identifier.upper() != ghsa.upper():
            return OsvFacts((), None, False)  # another advisory's record is not evidence about this one
        aliases = document.get("aliases")
        cves = tuple(
            dict.fromkeys(
                alias.upper()
                for alias in (aliases if isinstance(aliases, list) else [])
                if isinstance(alias, str) and CVE_RE.fullmatch(alias)
            )
        )
        # A withdrawn record keeps an RFC3339 ``withdrawn`` timestamp; OSV omits the member otherwise. Only a
        # valid timestamp is evidence of a withdrawal: a malformed non-empty value is tolerated and read as
        # active, so it can neither strip this record's severity nor be cached as withdrawn.
        withdrawn = _is_rfc3339(document.get("withdrawn"))
        specific = document.get("database_specific")
        specific = specific if isinstance(specific, dict) else {}
        label = specific.get("severity")
        cvss = None if withdrawn else (OSV_SEVERITY_SCORE.get(label.upper()) if isinstance(label, str) else None)
        # An advisory with neither a CVE alias nor a usable severity label was not measured: its severity is
        # unknown, and it must not be suppressed by a LOW sibling. A withdrawn record also makes no completeness
        # claim, so an item naming it is never suppressed while its lifecycle is unknown to the verdict.
        complete = not withdrawn and (bool(cves) or cvss is not None)
        affected = document.get("affected")
        if isinstance(affected, list) and affected and not withdrawn:
            self.affected[_normalise_id(identifier)] = {"cves": list(cves), "affected": affected}
        # OSV gives a vector without its base score, and none is computed here: the score stays unknown.
        vectors = [row["score"] for row in _dicts(document.get("severity")) if isinstance(row.get("score"), str)]
        evidence = {
            "cvss": _distinct(
                _cvss_row("GHSA/OSV", vector.removeprefix("CVSS:")[:3], {"vectorString": vector}) for vector in vectors
            ),
            "cwe": _cwes(specific.get("cwe_ids")),
        }
        kept = None if withdrawn else evidence  # A withdrawn record is no evidence of a current severity.
        self._cache[ghsa] = {
            "at": int(self._clock()),
            "cves": list(cves),
            "cvss": cvss,
            "complete": complete,
            "withdrawn": withdrawn,
            "evidence": kept,
        }
        return OsvFacts(cves, cvss, complete, withdrawn, kept)


# --------------------------------------------------------------------------
# Routing


#: Every reason ``critical_reason`` gives. An item with several critical CVEs shows the one whose reason comes first.
CRITICAL_REASONS = ("kev", "ssvc", "stated", "takeover", "remote", "login", "epss")


def _statement(value: object) -> dict | None:
    """A stored statement of exploitation; None for a damaged one. The state is JSON a person can edit."""
    usable = isinstance(value, dict) and isinstance(value.get("text"), str)
    return value if usable and value.get("source") in ("vendor", "record") else None


def _record_statement(facts: CveFacts) -> dict | None:
    words = facts.evidence.get("stated") if isinstance(facts.evidence, dict) else None
    return _statement({"text": words, "source": "record"})


def _item_statements(item: Item, source_id: str, about: Sequence[str]) -> dict[str, dict]:
    """What the text of an item, which names the flaws ``about``, states as exploited, by CVE.

    A row of KEV or NVD is no vendor's text, and a changedetection.io page change can carry the lines that were
    removed. Its guid says so, after the source id that ``pipeline`` puts first.
    """
    page_change = item.guid.removeprefix(f"{source_id}:").startswith(("wh:cd:", "cd:"))
    if item.title_only or page_change or _host(item.source_url) == "nvd.nist.gov":
        return {}
    found = stated.in_item(item.title, item.summary, about)
    return {cve: {"text": text, "source": "vendor"} for cve, text in found.items()}


def critical_reason(facts: CveFacts, kev: bool, *, thresholds: Thresholds) -> str | None:
    """One of ``CRITICAL_REASONS`` (first match wins), else None.

    ``takeover`` and ``login`` belong to the ``takeover`` rule, ``remote`` to the ``cvss`` rule. ``remote`` also judges
    facts that an earlier release stored without vectors. ``facts.stated`` is set under the ``takeover`` rule only.
    """
    if kev:
        return "kev"
    if facts.ssvc == "active":
        return "ssvc"
    if facts.stated:
        return "stated"
    vectors = _vectors(facts) if thresholds.level_rule == "takeover" else None
    if vectors is not None:

        def reached(reach: frozenset[str], bar: float) -> bool:
            return any(v.high and v.reach == reach and v.score is not None and v.score >= bar for v in vectors)

        ssvc = facts.evidence.get("ssvc")
        ssvc = ssvc if isinstance(ssvc, dict) else {}
        if reached(_TAKEOVER_REACH, TAKEOVER_CVSS) or (
            ssvc.get("Automatable") == "yes" and ssvc.get("Technical Impact") == "total"
        ):
            return "takeover"
        if thresholds.include_login_required and reached(_LOGIN_REACH, LOGIN_CVSS):
            return "login"
    if facts.cvss is not None and facts.cvss >= thresholds.critical_cvss:
        if facts.remote_unauth and vectors is None:
            return "remote"
        if facts.epss is not None and facts.epss >= thresholds.critical_epss:
            return "epss"
    return None


def level_of(
    facts: CveFacts,
    kev: bool,
    kev_known: bool,
    fallback_cvss: float | None = None,
    *,
    thresholds: Thresholds,
) -> tuple[str, str | None]:
    """(``critical`` | ``warning`` | ``suppressed``, why critical). Unknown is a warning.

    The ``takeover`` rule also suppresses a scored CVE, whatever its score, when every vector was read and none has a
    High confidentiality or integrity impact. One with such an impact is never suppressed, however low its score.
    """
    reason = critical_reason(facts, kev, thresholds=thresholds)
    if reason:
        return "critical", reason
    cvss = facts.cvss if facts.cvss is not None else fallback_cvss
    if not facts.complete or not kev_known or cvss is None:
        return "warning", None
    suppress = cvss < thresholds.suppress_below_cvss
    if thresholds.level_rule == "takeover":
        vectors = _vectors(facts) or []
        harmless = facts.cvss is not None and bool(vectors) and all(v.readable for v in vectors)
        suppress = (suppress or harmless) and not any(v.high for v in vectors) and not _total_impact(facts)
    return ("suppressed" if suppress else "warning"), None


def warning_is_news(facts: CveFacts, thresholds: Thresholds) -> bool:
    """Whether a CVE that is a warning now can raise one that was recorded without a message.

    A score at the floor is, and so is what keeps the ``takeover`` rule from suppressing a lower one. An unknown score
    alone is not: the CVE was recorded on the score of an OSV advisory, and nothing changed.
    """
    if facts.cvss is not None and facts.cvss >= thresholds.suppress_below_cvss:
        return True
    return thresholds.level_rule == "takeover" and (any(v.high for v in _vectors(facts) or []) or _total_impact(facts))


#: What an attacker needs, by the vectors with a High impact, fewest obstacles first.
_OBSTACLES = (
    (_TAKEOVER_REACH, "remote"),
    (frozenset({"AV:N", "UI:N"}), "login"),
    (frozenset({"AV:N", "PR:N"}), "interaction"),
    (frozenset({"AV:N"}), "login_interaction"),
    (frozenset({"AV:A"}), "adjacent"),
    (frozenset(), "local_only"),
)


def _obstacle(vectors: Sequence[_Vector]) -> str | None:
    """The ``_OBSTACLES`` name of the vector with a High impact and the fewest obstacles; None when none speaks."""
    reaches = [v.reach for v in vectors if v.high and v.reach]
    return next((name for tokens, name in _OBSTACLES if any(tokens <= reach for reach in reaches)), None)


def _mild(vectors: Sequence[_Vector]) -> str | None:
    """What vectors without a High confidentiality or integrity impact say; None unless every one could be read."""
    if not vectors or not all(v.readable for v in vectors):
        return None
    return "denial" if any(not v.tokens.isdisjoint(_HIGH_AVAILABILITY) for v in vectors) else "low"


def _detail(
    facts: CveFacts, kev_known: bool, fallback_cvss: float | None, thresholds: Thresholds
) -> tuple[str, dict[str, object]]:
    """Why a CVE is not critical: the name of an ``impact.*`` text, and its fields."""
    suppressed = level_of(facts, False, kev_known, fallback_cvss, thresholds=thresholds)[0] == "suppressed"
    if not facts.complete:
        return "incomplete", {}
    if facts.cvss is None and fallback_cvss is None:
        return "unscored", {}
    vectors = _vectors(facts) or []
    obstacle = _obstacle(vectors)
    if thresholds.level_rule == "takeover" and any(
        v.high and v.reach == _TAKEOVER_REACH and v.score is not None for v in vectors
    ):
        return "remote_score", {"bar": TAKEOVER_CVSS}  # Another vector can have the higher score that is shown.
    if obstacle:
        return obstacle, {}
    if _total_impact(facts):
        return "total", {}
    if not kev_known:
        return "kev_unread", {}
    if mild := _mild(vectors):
        return mild, {}
    return ("score", {"bar": f"{thresholds.suppress_below_cvss:g}"}) if suppressed else ("no_vector", {})


#: The pages keep these words; a message says them in others.
_PAGE_DETAIL = {
    "unscored": "not scored yet",
    "login_interaction": "needs a login and user interaction",
    "total": "total impact by CISA, not known to be automatable",
}


def level_detail(
    facts: CveFacts, kev_known: bool, fallback_cvss: float | None = None, *, thresholds: Thresholds
) -> str:
    """Why the ``takeover`` rule did not make a CVE critical, in a few English words for the pages.

    Of several vectors with a High impact, the one with the fewest obstacles speaks.
    """
    name, fields = _detail(facts, kev_known, fallback_cvss, thresholds)
    return _PAGE_DETAIL.get(name) or messages.text(DEFAULT_LANGUAGE, f"impact.{name}", **fields)


def metrics_line(
    cvss: float | None,
    epss: float | None,
    percentile: float | None,
    ssvc: str | None,
    kev: bool,
    *,
    approximate: bool = False,
    language: str = DEFAULT_LANGUAGE,
) -> str:
    none = messages.text(language, "metrics.none")
    if cvss is None:
        score = none
    elif approximate:
        score = messages.text(language, "metrics.cvss_approximate", score=f"{cvss:.1f}")
    else:
        score = f"{cvss:.1f}"
    parts = [f"CVSS {score}"]
    if epss is None:
        parts.append(f"EPSS {none}")
    else:
        parts.append(f"EPSS {epss:.2f}" + (f" (p{int(percentile * 100)})" if percentile is not None else ""))
    parts.append(f"SSVC {ssvc or none}")
    if kev:
        parts.append("KEV")
    return " · ".join(parts)


@dataclass(frozen=True)
class Decider:
    """The one CVE or advisory that decided a level. A message states its facts and never those of another."""

    #: Its CVE or GHSA id; empty when nothing with an id was measured.
    identifier: str = ""
    facts: CveFacts = CveFacts(None, None, None, None, False)
    #: One of ``CRITICAL_REASONS``; None for a level below critical and for a critical severity label.
    reason: str | None = None
    #: The score of an OSV severity label, when it stands in for a CVSS score.
    label: float | None = None


@dataclass(frozen=True)
class Verdict:
    tag: str
    #: Per-CVE level, kept in state for the daily re-evaluation.
    levels: tuple[tuple[str, str], ...]
    line: str
    note: str
    #: CVEs that were never enriched in this pass (past the lookup cap). They are watched for KEV only, which
    #: costs no request, so a later KEV addition still escalates them.
    skipped: tuple[str, ...] = ()
    #: Why an item that is not critical got its level: the distinct ``level_detail`` texts. Empty under the ``cvss``
    #: rule and for an item without a measured severity, where ``note`` says so.
    why: str = ""
    decider: Decider = Decider()


def _ghsa_level(
    score: float, evidence: dict | None, complete: bool, kev_known: bool, thresholds: Thresholds
) -> tuple[str, str | None, str]:
    """(level, why critical, ``level_detail``) of a scored advisory without a CVE id, from its OSV label's score.

    A record without a vector says nothing the ``takeover`` rule could read, so the numbers decide, as they do under
    the ``cvss`` rule. A CRITICAL label whose vector cannot be read stays critical for the same reason.
    """
    facts = CveFacts(score, None, None, None, complete, evidence=evidence)
    takeover = thresholds.level_rule == "takeover"
    vectors = [v for v in _vectors(facts) or [] if v.tokens != {""}] if takeover else []
    if score >= thresholds.critical_cvss and not any(v.readable for v in vectors):
        return "critical", None, ""
    if not vectors:
        level = "suppressed" if complete and score < thresholds.suppress_below_cvss else "warning"
        return level, None, level_detail(facts, kev_known, thresholds=thresholds) if takeover else ""
    level, reason = level_of(facts, False, kev_known, thresholds=thresholds)
    return level, reason, level_detail(facts, kev_known, thresholds=thresholds)


def _joined(reasons: Iterable[str]) -> str:
    return ", ".join(dict.fromkeys(reasons))


def _cvss_floor(facts: CveFacts) -> float:
    return -1.0 if facts.cvss is None else facts.cvss


def judge(
    cves: Sequence[str],
    facts: Mapping[str, CveFacts],
    kev: frozenset[str],
    kev_known: bool,
    osv_cvss: float | None,
    osv_complete: bool = True,
    osv_fallbacks: Mapping[str, float] | None = None,
    independent_ghsa_cvss: float | None = None,
    osv_scores_are_aliased: bool = False,
    independent_ghsas: Sequence[tuple[float, dict | None]] = (),
    *,
    thresholds: Thresholds,
    language: str = DEFAULT_LANGUAGE,
    ghsa_ids: Sequence[str] = (),
) -> Verdict:
    """Item verdict from the CVEs it names; the CVE that decides is the one shown.

    ``osv_complete`` is False when an OSV lookup for one of the item's GHSA ids did not answer:
    that advisory was never measured, so the item can be a warning or critical but never suppressed.
    ``language`` is the language of the verdict's own text (the severity line and the note); the tag and the
    levels are the same in every language.

    ``independent_ghsas`` holds (label score, evidence) of each advisory without a CVE id. ``independent_ghsa_cvss``
    alone is one such advisory without evidence. ``ghsa_ids`` names them, in the same order.
    """
    if not independent_ghsas and independent_ghsa_cvss is not None:
        independent_ghsas = ((independent_ghsa_cvss, None),)
    advisories = [
        (score, *_ghsa_level(score, evidence, osv_complete, kev_known, thresholds))
        for score, evidence in independent_ghsas
    ]
    # The advisory that decides is the one shown.
    ghsa_score, ghsa_level = None, ""
    ghsa_decider = Decider()
    if advisories:
        first = max(range(len(advisories)), key=lambda index: (RANK[advisories[index][1]], advisories[index][0]))
        ghsa_score, ghsa_level, ghsa_reason, _ = advisories[first]
        ghsa_decider = Decider(
            ghsa_ids[first] if ghsa_ids else "",
            CveFacts(ghsa_score, None, None, None, osv_complete, evidence=independent_ghsas[first][1]),
            ghsa_reason,
            ghsa_score,
        )
    ghsa_why = [why for *_, why in advisories]
    incomplete_note = messages.text(language, "note.incomplete")

    def osv_line(score: float | None) -> str:
        """The severity line of an item whose only evidence is an OSV label's score."""
        return metrics_line(score, None, None, None, False, approximate=True, language=language)

    if not cves:
        if ghsa_score is not None:
            # An alias-free advisory carries its own severity, whatever else the item mentions. Once it
            # exists, the aggregate score is not used: part of it may belong to an already-claimed CVE.
            note = incomplete_note if ghsa_level == "warning" and not osv_complete else ""
            why = _joined(ghsa_why) if ghsa_level != "critical" else ""
            return Verdict(ghsa_level, (), osv_line(ghsa_score), note, why=why, decider=ghsa_decider)
        if osv_scores_are_aliased:
            # Every scored advisory aliases a CVE that is not being judged here (it was already claimed), so
            # the OSV label is not independent evidence about this item: keep it visible as unknown.
            line = osv_line(osv_cvss)
            label = Decider(facts=CveFacts(None, None, None, None, False), label=osv_cvss)
            return Verdict("warning", (), line, incomplete_note, decider=label)
        # With no CVE named, every OSV score here belongs to an advisory that has no CVE alias, so its
        # severity decides on its own: a CRITICAL label is critical, not merely a warning.
        label = Decider(facts=CveFacts(osv_cvss, None, None, None, osv_complete), label=osv_cvss)
        if osv_cvss is not None and osv_cvss >= thresholds.critical_cvss:
            return Verdict("critical", (), osv_line(osv_cvss), "", decider=label)
        if osv_complete and osv_cvss is not None and osv_cvss < thresholds.suppress_below_cvss:
            return Verdict("suppressed", (), osv_line(osv_cvss), "")
        line = messages.text(language, "judge.unknown") if osv_cvss is None else osv_line(osv_cvss)
        return Verdict("warning", (), line, "" if osv_complete else incomplete_note, decider=label)
    fallbacks = osv_fallbacks or {}
    judged = {
        cve: level_of(
            facts[cve],
            cve in kev,
            kev_known,
            fallbacks.get(cve),
            thresholds=thresholds,
        )
        for cve in cves
    }
    # An unscored CVE (past the lookup cap) is not watched unless a critical signal names it.
    # Every CVE the advisory names is watched. CVEs past the per-item lookup cap were not enriched here, so
    # they are watched for KEV only (a local set, no request): their identifiers are claimed by this message,
    # and without a watch entry a later KEV addition could never escalate them.
    levels = tuple((cve, level) for cve, (level, _) in judged.items())
    skipped_cves = tuple(cve for cve, fact in facts.items() if fact.skipped)
    critical = [cve for cve in cves if judged[cve][0] == "critical"]
    if critical:
        decides = min(critical, key=lambda cve: CRITICAL_REASONS.index(judged[cve][1] or "epss"))
        tag = "critical"
    else:
        tag = "suppressed" if all(level == "suppressed" for level, _ in judged.values()) else "warning"
        # The highest score can belong to a suppressed CVE beside the one that is the warning.
        decides = max((cve for cve in cves if judged[cve][0] == tag), key=lambda cve: _cvss_floor(facts[cve]))
        if tag == "suppressed" and not osv_complete:
            # Sent as a warning, so the watch records it as sent: a later re-score is not a second warning.
            tag = "warning"
            levels = tuple((cve, "warning") for cve, _ in levels)
    ghsa_decides = False
    if ghsa_score is not None:
        # An alias-free GHSA carries its own severity: a LOW CVE beside it must not hide it, and an aliased
        # GHSA (whose score is already represented by its CVE) must not override the CVE's own score.
        if ghsa_level == "critical":
            # A CVE that is critical itself decides: only it can say that attacks are known.
            tag = "critical"
            ghsa_decides = not critical
        elif tag == "suppressed" and ghsa_level == "warning":
            # Both components are measured and both are LOW: keep the suppression. Only a second advisory
            # above the LOW floor is news.
            tag = "warning"
            ghsa_decides = True
    decider = Decider(
        decides, facts[decides], judged[decides][1], fallbacks.get(decides) if facts[decides].cvss is None else None
    )
    if tag == "warning" and judged[decides][0] == "suppressed":  # Only the missing OSV answer makes it a warning.
        decider = replace(decider, facts=replace(decider.facts, complete=False))
    if ghsa_decides:
        decider = ghsa_decider
    chosen = facts[decides]
    # The displayed score must belong to the CVE that is shown: the item-wide OSV fallback may be another
    # advisory's measurement.
    shown_fallback = fallbacks.get(decides)
    cvss = chosen.cvss if chosen.cvss is not None else shown_fallback
    line = metrics_line(
        cvss,
        chosen.epss,
        chosen.percentile,
        chosen.ssvc,
        decides in kev,
        approximate=chosen.cvss is None and shown_fallback is not None,
        language=language,
    )
    if ghsa_decides:
        # The deciding evidence is the GHSA's OSV label, not the CVE we happen to show beside it.
        line = messages.text(language, "judge.ghsa_severity", score=f"{ghsa_score:g}", line=line)
    if len(cves) > 1:
        line = messages.text(language, "judge.more_cves", cve=decides, line=line, count=len(cves) - 1)
    unscored = sum(1 for cve in cves if not facts[cve].complete)
    if unscored:
        line = messages.text(language, "judge.unscored", line=line, count=unscored)
    note = messages.text(language, "note.ghsa_decides") if ghsa_decides else ""
    if tag == "warning" and (not osv_complete or any(not facts[cve].complete for cve in cves)):
        note = incomplete_note
    why = ""
    if tag != "critical" and thresholds.level_rule == "takeover":
        decided = (cve for cve in cves if tag == "suppressed" or judged[cve][0] == tag)
        details = (level_detail(facts[cve], kev_known, fallbacks.get(cve), thresholds=thresholds) for cve in decided)
        why = _joined([*details, *(why for _, level, _, why in advisories if level == tag)])
    return Verdict(tag, levels, line, note, skipped_cves, why, decider)


# --------------------------------------------------------------------------
# Messages


def _cap(text: str, limit: int) -> str:
    """``text`` cut to ``limit`` characters with an ellipsis; never ends in a lone backslash, which would escape it."""
    if len(text) <= limit:
        return text
    kept = text[: max(limit - 1, 0)]
    if (len(kept) - len(kept.rstrip("\\"))) % 2:
        kept = kept[:-1]
    return kept + "…"


#: Backslash-escaped, so Matrix Hookshot (markdown-it) and Discord show the character and give it no meaning:
#: links, images and masked links (``[ ] ( ) ! < >``), code spans, emphasis, headings, quotes, tables, spoilers and
#: strikethrough (``* _ # > | ~``), character references (``&``) and a backslash that would cancel an escape.
_MARKDOWN_ESCAPES = str.maketrans({char: "\\" + char for char in "\\`*_[]()<>#|~!&"})
#: A line that opens with a bullet or numbered-list marker (``1.``; ``1)`` is escaped above).
_LINE_MARKER = re.compile(r"^( *)(?:([-+])|(\d+)(\.))", re.MULTILINE)


def neutralise(text: str) -> str:
    """Raw feed text made harmless as Markdown: no control or format characters, no live Markdown.

    Drops every Unicode category C character (bidi overrides, zero-width characters, controls) except newline;
    a tab or carriage return becomes a space. Then backslash-escapes every Markdown control character (see
    ``_MARKDOWN_ESCAPES``), a line-leading ``-``, ``+`` or ``1.``, and the ``//`` of a ``scheme://`` so that Discord
    does not turn a bare URL into a link. A vendor string can therefore not make a link, image, heading, list,
    quote, code, table or HTML element on either renderer.
    Apply it to every string that came from a feed, before ``inert`` (which adds the zero-width space this drops).
    ``_md`` and ``_inline`` also make the text one line.
    """
    kept = "".join(
        " " if char in "\t\r" else char for char in text if char in "\n\t\r" or unicodedata.category(char)[0] != "C"
    )
    escaped = _LINE_MARKER.sub(
        lambda m: f"{m[1]}\\{m[2]}" if m[2] else f"{m[1]}{m[3]}\\{m[4]}", kept.translate(_MARKDOWN_ESCAPES)
    )
    return escaped.replace("://", "\\://")


#: A vendor summary often is Markdown source (a GitHub advisory). In one line its heading markers
#: and code fences are only noise, so they are dropped from the excerpt; whatever remains is escaped as usual.
_EXCERPT_NOISE = re.compile(r"(?<!\S)#{1,6}(?=\s)|`+")


def _md(text: str) -> str:
    """One line of feed text, safe as inline Markdown: whitespace is collapsed first, so no line adds a marker."""
    return neutralise(" ".join(text.split()))


def _inline(text: str) -> str:
    """``_md`` and ``inert`` for feed text that never starts a line, so ``1.31.2`` is not escaped as a list marker."""
    return inert(_md("." + text)[1:]).strip()


#: Characters that would let a printed URL carry markup or hide its target: ``[text](url)`` masked links, code
#: spans, ``<url>``/``<@id>`` forms and spoilers. A URL holding one is not printed rather than escaped, so the line
#: stays a plain, clickable vendor link.
_URL_FORBIDDEN = frozenset("<>`\\|[]()")


def _public_https(url: str) -> bool:
    """True for an https URL with an ASCII host (punycode ``xn--`` passes) and no userinfo, safe to print."""
    if any(unicodedata.category(char)[0] == "C" or char.isspace() or char in _URL_FORBIDDEN for char in url):
        return False
    try:
        parts = urllib.parse.urlsplit(url)
        host, _ = parts.hostname, parts.port
    except ValueError:
        return False
    return parts.scheme == "https" and bool(host) and host.isascii() and "@" not in parts.netloc


def _autolink(url: str) -> str:
    """``<url>``: Discord shows it without an embed and markdown-it makes it a link. Only for a ``_public_https`` URL.

    An ``@`` becomes ``%40``: ``inert`` would put a zero-width space into the address, and a Matrix client would
    read ``@room`` in a path as a mention.
    """
    return f"<{url.replace('@', '%40')}>"


#: RFC3339 date-time grammar, ASCII only: seconds are required, the offset is ``Z`` or a numeric offset whose
#: hours are 00-23 and minutes 00-59, and RFC3339 allows a lower-case ``t``/``z``. The classes are written out
#: rather than ``\d`` because ``\d`` matches non-ASCII digits. The calendar values are checked by constructing a
#: ``datetime``: ``fromisoformat`` would also accept a bare date, an arbitrary single-character separator, a
#: missing seconds field and an out-of-range offset, none of which RFC3339 allows.
_RFC3339 = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?"
    r"(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def _is_rfc3339(value: object) -> bool:
    """Whether ``value`` is a valid RFC3339 timestamp.

    The grammar is matched ASCII-only and the calendar values are validated by constructing the moment, so a
    malformed spelling cannot be mistaken for the fact. A leap second (``:60``) is deliberately not supported:
    RFC 3339 permits an application to leave leap seconds out, and refusing one can only keep the record active,
    never strip its severity. A caller reads a lifecycle field with this: a value this parser rejects is not
    evidence of a withdrawal, and the caller must keep the record active.
    """
    if not isinstance(value, str):
        return False
    # Validated exactly as sent: RFC3339 has no surrounding whitespace, and a padded value must not be read as
    # the fact either -- the field is evidence, not user input to tidy.
    match = _RFC3339.fullmatch(value)
    if match is None:
        return False
    year, month, day, hour, minute, second = (int(part) for part in match.groups())
    try:
        datetime.datetime(year, month, day, hour, minute, second)
    except ValueError:
        return False
    return True


def _day(epoch: float) -> str:
    """``YYYY-MM-DD`` (UTC) of an epoch, the one date format of a message."""
    return datetime.datetime.fromtimestamp(epoch, datetime.UTC).strftime("%Y-%m-%d")


#: Room for the parts of a message that can be shortened, most first (``_fit``): the characters of the subject, the
#: affected versions, the fixed versions and the publisher's own words, and whether everything optional is said.
_ROOMS = (
    (60, 120, 60, 120, True),
    (60, 60, 60, 80, True),
    (40, 30, 40, 40, True),
    (24, 0, 24, 24, True),
    (16, 0, 24, 0, False),
    (6, 0, 12, 0, False),
    (6, 0, 0, 0, False),
)
#: A Markdown hard break: two spaces that a channel without Markdown does not show.
_BREAK = "  \n"


def _fit(build: Callable[[int, int, int, int, bool], tuple[str, list[str]]], link: str) -> tuple[str, str]:
    """(title, body) of the longest form that ``build`` gives for a row of ``_ROOMS`` within ``MESSAGE_CHARS``.

    The body starts with a newline, so the title stays a paragraph of its own: chat renderers prefix ``**title**`` to
    the text or send the title, a line break and the body. The link is the last line and is never cut. It is left out
    only when it is not a public https URL, or so long that the message would not fit a channel (``MESSAGE_LIMIT``).
    """
    shown = _public_https(link) and _host(link) not in HIDDEN_SOURCE_HOSTS
    title = body = ""
    for last in ([_autolink(link)] if shown else []), []:
        for room in _ROOMS:
            title, lines = build(*room)
            body = "\n" + _BREAK.join([line for line in lines if line] + last)
            if len(title) + len(body) <= MESSAGE_CHARS:
                return title, body
        if len(title) + len(body) <= MESSAGE_LIMIT - 100:
            break
    return title, body


def _sentence(facts: Sequence[str]) -> str:
    line = " - ".join(facts)
    return line[0].upper() + line[1:]


def _whole(parts: Sequence[str], room: int, separator: str) -> str:
    """The first parts that fit ``room``, joined, with ``…`` for the rest; no part is ever cut. Empty if none fits."""
    text = ""
    for index, part in enumerate(parts):
        longer = f"{text}{separator}{part}" if text else part
        rest = f"{separator}…" if index + 1 < len(parts) else ""
        if len(longer + rest) > room:
            return f"{text}{separator}…" if text else ""
        text = longer
    return text


def _subject(title: str, link: str, products: Sequence[str] = ()) -> str:
    """The name a reader recognises: a Debian package, a PHP release, Node.js, the one matched product or the heading.

    ``title`` is the publisher's heading, or the one on record. Raw text: ``render`` escapes and cuts it.
    """
    if debian := DSA_RE.match(title):
        return debian.group(2)
    if version := php_release(title, link):
        return f"PHP {version}"
    if nodejs_slug(link):
        return "Node.js"
    return products[0] if len(products) == 1 else title


#: The weaknesses that let an attacker run code, and those that let one in without the right credentials.
_CODE_CWES = frozenset({"CWE-77", "CWE-78", "CWE-94", "CWE-95", "CWE-502", "CWE-1336"})
_BYPASS_CWES = frozenset({"CWE-287", "CWE-288", "CWE-289", "CWE-290", "CWE-306"})
#: The same two in the name that the KEV catalogue gives a flaw.
_REMOTE_CODE_NAME = re.compile(r"\bremote code execution\b", re.I)
_CODE_NAME = re.compile(r"\b(?:remote|arbitrary) code execution\b", re.I)
_BYPASS_NAME = re.compile(r"\b(?:authentication|login) bypass\b", re.I)


def _impact(
    tag: str, decider: Decider, kev_name: str, kev_known: bool, thresholds: Thresholds, language: str
) -> list[str]:
    """What the CVE that decided means for the reader; a second text, when there is one, is a condition of the first.

    ``kev_name`` is the name of its row in the KEV catalogue, or empty. Nothing is claimed beyond what that name and
    its own vectors, weaknesses and SSVC values say. The text of a feed is not read: it can be about another flaw.
    """

    def say(*names: str) -> list[str]:
        return [messages.text(language, f"impact.{name}") for name in names]

    facts, reason = decider.facts, decider.reason
    if tag != "critical":
        name, fields = _detail(facts, kev_known, decider.label, thresholds)
        return [messages.text(language, f"impact.{name}", **fields)]
    vectors = _vectors(facts) or []
    obstacle = _obstacle(vectors)
    if facts.remote_unauth and not any(v.readable for v in vectors):
        # A cut vector, or facts that an earlier release stored without one: who can attack is all that is known.
        obstacle = "remote"
    evidence = facts.evidence if isinstance(facts.evidence, dict) else {}
    kind = ""
    network = obstacle in ("remote", "login", "interaction", "login_interaction")
    if network:
        cwes = _stored_list(evidence.get("cwe"))
        if not _CODE_CWES.isdisjoint(cwes) or _CODE_NAME.search(kev_name):
            kind = "code"
        elif obstacle in ("remote", "interaction") and (  # An attacker who needs a login did not bypass it.
            not _BYPASS_CWES.isdisjoint(cwes) or _BYPASS_NAME.search(kev_name)
        ):
            kind = "bypass"
    if network:
        how = "account" if reason == "login" else "no_login" if obstacle == "remote" else obstacle
        what = kind or ("epss" if reason == "epss" else "takeover")
        return say(what) if (what, how) == ("bypass", "no_login") else say(what, how)
    if reason == "epss":
        return say("epss", obstacle) if obstacle else say("epss")
    ssvc = evidence.get("ssvc")
    automatable = isinstance(ssvc, dict) and ssvc.get("Automatable") == "yes"
    if _total_impact(facts) and automatable:
        # Why it is critical. CISA's two values do not say that the attack is remote, and a vector can say it is not.
        return say("total", obstacle) if obstacle else say("total")
    if reason is None and (decider.label or 0) >= 9.0:  # GHSA's own "critical"; a lower bar can make a "high" one so.
        return say("label")
    if obstacle:
        return say(obstacle)
    if _total_impact(facts):
        return say("total")
    if mild := _mild(vectors) if facts.complete else None:
        return say(mild)
    if any(v.tokens - {""} for v in vectors):  # A CVSS 2.0 vector is not judged, but it can contradict the name.
        return say("unknown")
    # Nothing measured says what the flaw does, or that it is remote. The catalogue may, in the name of the row.
    return say(
        "code" if _REMOTE_CODE_NAME.search(kev_name) else "bypass" if _BYPASS_NAME.search(kev_name) else "unknown"
    )


def _affected(facts: CveFacts, subject: str, room: int, language: str) -> str:
    """The affected versions of the CVE.org record as whole ranges, without the name the title already has."""
    evidence = facts.evidence if isinstance(facts.evidence, dict) else {}
    stored = evidence.get("affected")
    parts = stored.split("; ") if isinstance(stored, str) and stored else []
    if parts and parts[-1].endswith("…"):  # Cut when it was stored, perhaps inside a version.
        parts[-1] = "…"
    shown = []
    for part in parts:
        if part.casefold().startswith(subject.casefold() + " "):
            part = part[len(subject) + 1 :]
        part = re.sub(r"(?:^|(?<= ))(\S+) (?=before \1$)", "", part)  # Some records start a range at its own end.
        # "0" and "unspecified" are how a record says "from the start".
        part = re.sub(r"(?:^|(?<= ))(?:0(?:\.0)*|unspecified|n/a) (?=before |up to )", "", part)
        if part.split(" ")[-1] in ("n/a", "unspecified", "*"):  # No end is known, so the list is not whole.
            part = "…"
        for word, key in ((" before ", "versions.before"), (" up to ", "versions.up_to")):
            part = f" {part}".replace(word, f" {messages.text(language, key)} ")[1:]
        shown.append(_inline(part))
    if "…" in shown:
        shown = [part for part in shown if part != "…"] + ["…"]
    if not shown or shown == ["…"]:
        return messages.text(language, "versions.unknown") if room else ""
    whole = _whole(shown, room, "; ")
    return whole or (messages.text(language, "versions.see_link") if room else "")


def _versions_line(
    affected: str, fixed: Sequence[str] | None, room: int, language: str, key: str = "versions.fixed"
) -> str:
    """``Affected: ... Fixed version: ...``; the first sentence is left out when ``affected`` is empty.

    ``fixed`` is None when no one version answers, so the reader is sent to the link.
    """
    if fixed is None:
        text = messages.text(language, "versions.fixed_elsewhere")
    elif fixed:
        shown = _whole([_inline(version) for version in fixed], room, ", ")
        text = (
            messages.text(language, key, versions=shown)
            if shown
            else messages.text(language, "versions.fixed_elsewhere")
        )
    else:
        text = messages.text(language, "versions.fixed", versions=messages.text(language, "versions.unknown"))
    return f"{messages.text(language, 'versions.affected', versions=affected)} {text}" if affected else text


def render(
    tag: str,
    decider: Decider,
    subject: str,
    ids: Sequence[str],
    link: str,
    *,
    kev_known: bool,
    thresholds: Thresholds,
    language: str = DEFAULT_LANGUAGE,
    kev: bool = False,
    escalated: bool = False,
    kev_name: str = "",
    unmeasured: int = 0,
    fixed: Sequence[str] | None = (),
    fixed_key: str = "versions.fixed",
    packaged: bool = False,
    context: str = "",
    excerpt: str = "",
) -> tuple[str, str]:
    """(title, body) of one message about an advisory: at most five lines and ``MESSAGE_CHARS`` characters.

    The title says how bad it is, for what and why. The body says which CVE decided, its CVSS and whether it is
    exploited, then the versions, then ``context`` (what the reader was told before) or
    ``excerpt`` (the publisher's words), and the link. The rest of the evidence is on the advisory page.

    ``subject``, ``excerpt`` and the versions are feed text: they are escaped, made one line and their mentions are
    broken. ``ids`` are the vulnerabilities of the message,
    ``unmeasured`` how many of them beside the deciding one were not measured, and ``fixed`` the versions (or, with
    ``fixed_key``, the release lines) that a release fixes, or None when no one version answers. ``packaged`` is an
    advisory of a distribution, whose own version numbers the CVE record does not know.
    """
    lead = decider.identifier or (ids[0] if ids else "")
    more = len(ids) - 1
    said = _impact(tag, decider, kev_name, kev_known, thresholds, language)
    word = "exploited" if decider.reason in ("kev", "ssvc") else tag
    if kev:
        exploited = "kev"
    elif decider.facts.ssvc == "active":
        exploited = "ssvc"
    elif decider.facts.stated:
        exploited = decider.facts.stated["source"]
    else:  # KEV lists CVE ids only, so it says nothing about an advisory without one.
        exploited = "none" if kev_known and decider.identifier.startswith("CVE-") else "unknown"
    facts = [messages.text(language, f"exploitation.{exploited}")]
    if decider.label is not None:
        facts.insert(0, messages.text(language, "metrics.cvss_label", score=f"{decider.label:.1f}"))
    elif decider.facts.cvss is not None:
        facts.insert(0, f"CVSS {decider.facts.cvss:.1f}")

    def build(name: int, affected: int, versions: int, words: int, full: bool) -> tuple[str, list[str]]:
        title = messages.level_title(
            language,
            word,
            f"{_cap(_inline(subject), name) or lead} - {', '.join(said)}",
            escalated=escalated,
        )
        named = lead
        if more > 0:
            key = "ids.more_unmeasured" if unmeasured else "ids.more"
            named = messages.text(language, key, ids=lead, count=more, unmeasured=unmeasured)
        return title, [
            _sentence([named, *facts] if named else facts),
            _versions_line(
                "" if packaged else _affected(decider.facts, subject, affected, language),
                None if packaged else fixed,
                versions,
                language,
                fixed_key,
            )
            if versions
            else "",
            context,
            inert(_cap(_md(_EXCERPT_NOISE.sub("", excerpt)), words)) if words else "",
        ]

    return _fit(build, link)


# --------------------------------------------------------------------------
# State


def new_state() -> dict:
    return {"schema": STATE_SCHEMA, "seen": {}, "pending": [], "parked": [], "watch": {}, "cache": {}}


def _prune(state: dict, now: int) -> None:
    # Watched for REEVAL_WINDOW, and longer (``enrichment.EXTENDED_WINDOW``) while its enrichment is outstanding.
    state["watch"] = {
        cve: entry for cve, entry in state["watch"].items() if enrichment.keeps(entry, now, REEVAL_WINDOW)
    }
    if "unsent" in state:
        state["unsent"] = [note for note in _dicts(state["unsent"]) if now - _event_at(note) < UNSENT_KEEP]
    # A lookup trusts an entry for CACHE_TTL only (``Intel._fresh``). One about a CVE that is watched or still queued
    # stays longer, so that a failed lookup leaves the older evidence and its time to show. So does one about a CVE that
    # is on record, newest first: a late KEV addition sends a message that says what the flaw does (``sweep_kev``).
    records = [*_dicts(state.get("unsent", ())), *(event for _, event in delivery_events(state))]
    records.sort(key=_event_at, reverse=True)
    noted = dict.fromkeys(cve for record in records for key in ("ids", "cves") for cve in _stored_list(record.get(key)))
    # The bound counts CVEs: the newest records of the GHSAs that name one stay with it.
    measured = {cve for key, entry in state["cache"].items() for cve in (key, *_stored_list(entry.get("cves")))}
    held = (cve for cve in noted if cve in measured and cve not in state["watch"] and CVE_RE.fullmatch(cve))
    room = dict.fromkeys(itertools.islice(held, MAX_HELD_EVIDENCE), MAX_HELD_GHSAS)
    live = set(state["watch"])
    for entry in (*state["pending"], *state.get("parked", ())):
        live.update(_stored_list(entry.get("ids")))
    kept = set()
    for key, entry in sorted(state["cache"].items(), key=lambda item: item[1]["at"], reverse=True):
        named = _stored_list(entry.get("cves"))
        if now - entry["at"] < CACHE_TTL or key in room or not live.isdisjoint((key, *named)):
            kept.add(key)
        elif free := [cve for cve in named if room.get(cve)]:
            room[free[0]] -= 1
            kept.add(key)
    state["cache"] = {key: entry for key, entry in state["cache"].items() if key in kept}


def _stored_list(value: object) -> list[str]:
    """A list of identifier strings off a queue entry; anything else is stored as the empty list.

    The entry came through the state document, where a hand edit can turn a list into a string; splitting that
    into characters would put nonsense on the advisory page.
    """
    if not isinstance(value, (list, tuple)):
        return []
    return [item for item in value if isinstance(item, str)]


def _delivery_snapshot(entry: dict, delivered_to: Sequence[str], *, at: int, outcome: str) -> dict:
    """The compact record of one delivery event, copied off the queue entry so a later edit cannot reach it.

    ``tag``/``source_id``/``source``/``levels``/``scores`` are the classification the message was sent with,
    and the identifiers, KEV-only CVEs and matched products answer the rest of the advisory page from the
    record alone. ``source`` is display text -- a feed item's advisory heading or an Adobe bulletin's name --
    while ``source_id`` is the configured source the item was queued from, ``ADOBE_SOURCE_ID`` for an Adobe
    Commerce bulletin, and ``""`` for an escalation, which are not feed items. ``at`` and ``outcome`` are the
    escalation or drop keeps its event beside the first-seen record instead of overwriting it. The body is
    deliberately absent: it is the rendered text, not a fact. ``queued_at`` travels too, because the message
    was owed from that moment: the inbox must not move an identifier's ownership when delivery succeeds.
    """
    snapshot = {
        "tag": entry.get("tag", ""),
        "source_id": entry.get("source_id", ""),
        "source": entry.get("source", ""),
        "title": entry.get("title", ""),
        "link": entry.get("link", ""),
        # Stored too, because the snapshot's meaning depends on which kind of message produced it.
        "kind": entry.get("kind", ""),
        "ids": _stored_list(entry.get("ids")),
        "cves": _stored_list(entry.get("cves")),
        "kev_only": _stored_list(entry.get("kev_only")),
        "products": _stored_list(entry.get("products")),
        **({"by_name": True} if entry.get("by_name") is True else {}),
        "levels": dict(entry.get("levels") or {}),
        "scores": dict(entry.get("scores") or {}),
        "delivered_to": list(delivered_to),
        "at": at,
        "outcome": outcome,
    }
    # The message's claim clock travels with the snapshot. A queue entry queued before ``queued_at`` existed
    # still has its first attempt, and dropping that would hand its identifiers to a message queued later. Such a clock
    # is later than the true one, and ``queued_late`` says so. So it does for an entry that only ``kev`` describes: an
    # earlier release queued it, and may have copied its clock from a later moment without a mark. One that says nothing
    # about KEV needs no mark, because its snapshot gets no ``kev_cves`` (``_first_sight_is_exact``).
    told = _kev_cves(entry)
    for key in ("queued_at", "first_attempt_at"):
        stamp = entry.get(key)
        if isinstance(stamp, int) and not isinstance(stamp, bool) and stamp > 0:
            snapshot["queued_at"] = stamp
            if key != "queued_at" or entry.get("queued_late") or ("kev_cves" not in entry and told is not None):
                snapshot["queued_late"] = True
            break
    if "stated" in entry:
        snapshot["stated"] = entry["stated"]
    if told is not None:
        snapshot["kev_cves"] = told
    return snapshot


def _kev_cves(record: Mapping) -> list[str] | None:
    """The CVEs a queue entry or a delivery snapshot reports as listed in KEV; None when an earlier release wrote it
    and it does not say which.

    ``kev_cves`` is written on a ``new`` message, which can name listed and unlisted CVEs. ``kev`` is about the whole
    message, so it answers alone when it is not true or when the message names one CVE, as an escalation does.
    """
    if "kev_cves" in record:
        return _stored_list(record["kev_cves"])
    if "kev" not in record:
        return None
    cves = _stored_list(record.get("cves"))
    if record["kev"] is not True:
        return []
    return cves if len(cves) == 1 else None


def _snapshot_id(snapshot: dict) -> str:
    """A stable id for one delivery snapshot, so its collections are stored once rather than per identifier."""
    material = json.dumps(snapshot, sort_keys=True, default=str)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _record_event(state: dict, entry: dict, now: int, outcome: str, delivered_to: Sequence[str]) -> str:
    """Store one delivery event and return its id; the stored snapshot is never edited afterwards."""
    snapshot = _delivery_snapshot(entry, delivered_to, at=now, outcome=outcome)
    deliveries = state.setdefault("deliveries", {})
    snapshot_id = _snapshot_id(snapshot)
    deliveries[snapshot_id] = snapshot
    return snapshot_id


#: The watch keys that record what the rules in force make of a CVE, with those rules and the source that supplied
#: them. They are one fact and move together: rules that do not belong to the judgement beside them make the next
#: re-evaluation read a settings change where there was none, and re-baseline the entry in silence.
_JUDGEMENT_KEYS = frozenset({"judged", "thresholds", "source_id"})


def _news_statement(entry: dict, facts: CveFacts, thresholds: Thresholds) -> CveFacts:
    """``facts`` with what the CVE record states, when that is news about a watched CVE.

    ``stated`` of the entry is whether the record said it already. Without the key, after an upgrade or a new rule,
    what the record says now is only noted, so neither sends a backlog.
    """
    if thresholds.level_rule != "takeover":
        entry.pop("stated", None)
    elif isinstance(entry.get("stated"), bool):
        return facts if entry["stated"] else replace(facts, stated=_record_statement(facts))
    elif isinstance(facts.evidence, dict) and "stated" in facts.evidence:  # Else nothing read the text yet.
        entry["stated"] = _record_statement(facts) is not None
    return facts


def _watch_after_new_message(existing: object, incoming: dict) -> dict:
    """The watch record once a delivered ``new`` message names a CVE: the message's, never below what is held.

    A record keeps two levels, each with the facts that belong to it. ``level`` is what the reader was last told,
    with the message that told it (``since``, ``title``, ``link``, ``cvss``, ``kev_only``) and the re-evaluation
    clock (``last_eval``). ``judged`` is what the rules in force make of the CVE, with those rules and their
    source (``thresholds``, ``source_id``). Each side keeps the higher of the held record and the message, and a
    tie goes to the message, as a message at the held level has always replaced it. A message below what the
    reader was told therefore changes none of that, the clock included: it must not undo a delivered escalation,
    and a delivery that tells the reader nothing new must neither stretch the ``REEVAL_WINDOW`` nor postpone the
    next evaluation. A key stays absent where its side has none: a record without ``cvss`` has a score that counts
    as known, and a judgement without ``source_id`` is the global rules'.

    The escalation branch of ``_delivered`` makes the same two comparisons in place.
    """
    if not isinstance(existing, dict):
        return incoming
    told = incoming if _rank(incoming["level"]) >= _rank(existing.get("level")) else existing
    judged = incoming if _rank(incoming["judged"]) >= _rank(existing.get("judged")) else existing
    if told is judged:
        return told
    merged = {key: value for key, value in told.items() if key not in _JUDGEMENT_KEYS}
    merged.update({key: value for key, value in judged.items() if key in _JUDGEMENT_KEYS})
    return merged


def _delivered(
    state: dict, entry: dict, now: int, outcome: str = "delivered", delivered_to: Sequence[str] = ()
) -> None:
    """Advance state for one message the gateway accepted, or (``outcome="dropped"``) the operator discarded.

    ``delivered_to`` names the notifiers that accepted the message; ``deliver`` clears ``sent_to`` from the
    entry before calling this, so the accepted ids are passed in rather than read back off it.

    Every accepted or dropped message leaves one delivery event under ``state["deliveries"]``; a seen
    identifier points at the event that first named it, and later escalations or Adobe bulletins add events
    without rewriting it. Copying an event into every identifier's record would be quadratic: one accepted
    message can name thousands of identifiers, each of which would then carry a copy of the full list.
    """
    kind = entry["kind"]
    if kind == "new":
        # Only the identifiers this message introduced may become first-seen here. A message that merely
        # names an identifier another message owns must not write that identifier's history: the owner's
        # delivery is what the operator is owed, and this message's classification is not about it.
        owned = entry.get("fresh")
        owned_set = set(owned) if isinstance(owned, (list, tuple)) else None
        candidates = (
            [identifier for identifier in entry["ids"] if identifier in owned_set]
            if owned_set is not None
            else list(entry["ids"])
        )
        fresh = []
        for identifier in candidates:
            record = state["seen"].get(identifier)
            if record is None or (isinstance(record, dict) and record.get("outcome") not in ("delivered", "dropped")):
                # A legacy suppression (or another non-delivery disposition) for an identifier this message
                # owns is a placeholder, not first-seen history: the owner's outcome replaces it.
                fresh.append(identifier)
        if fresh:
            snapshot_id = _record_event(state, entry, now, outcome, delivered_to)
            for identifier in fresh:
                # The first record wins: an identifier keeps what was sent for it first, even when a later
                # message about the same advisory is dropped or delivered again from another source.
                state["seen"][identifier] = {"at": now, "outcome": outcome, "delivery": snapshot_id}
        kev_only = set(entry.get("kev_only") or ())
        # The rules that judged this message travel with it: a queue entry written before thresholds were
        # configurable carries none, and then the defaults are what judged it.
        judged_by = Thresholds.from_snapshot(entry.get("thresholds")).snapshot()
        source_id = entry.get("source_id")
        for cve, level in entry["levels"].items() if outcome == "delivered" else ():
            # A message the operator dropped was never sent, so no later escalation may refer to it as sent.
            record = {
                "since": now,
                "last_eval": now,
                "level": level,
                "kev_only": cve in kev_only,
                "title": entry["source"],
                "link": entry["link"],
                "thresholds": judged_by,
                "judged": level,
            }
            if isinstance(source_id, str) and source_id:
                # The source that queued the entry, so a later evaluation applies its own numbers rather than
                # the global block. An entry recorded before this key existed keeps judging by the global one.
                record["source_id"] = source_id
            if "scores" in entry:  # A message queued before the key existed has no score on record: legacy.
                record["cvss"] = entry["scores"].get(cve)
            if "stated" in entry:
                record["stated"] = False
            # A delivery only ever raises the watch, as an escalation does: a message that names a CVE the entry
            # already holds higher must not lower it, and must not move its clock either.
            state["watch"][cve] = _watch_after_new_message(state["watch"].get(cve), record)
    elif kind == "escalation":
        watch = state["watch"].get(entry["cves"][0])
        if watch is not None and outcome == "delivered":
            # Like a new message, a dropped escalation was never sent: the watch must keep the level the reader
            # was last told. Advancing it would make the next re-score treat the escalation as old news and never
            # owe it again; left alone, the next daily re-score queues it again while the CVE is still watched.
            #
            # A delivery only ever raises the watch. A warning escalation that failed once can still be queued
            # when a critical one is added beside it, and a pass delivers the critical first: writing the warning
            # over it afterwards would put the watch back below what the reader has been told, and the next daily
            # re-score would queue the critical again. The same holds for ``judged``, which a silent re-baseline
            # may have raised past the message, and the rules travel with the judgement they produced.
            tag = entry["tag"]
            if _rank(tag) >= _rank(watch.get("level")):
                watch["level"] = tag
            if _rank(tag) >= _rank(watch.get("judged")):
                watch["judged"] = tag
                watch["thresholds"] = Thresholds.from_snapshot(entry.get("thresholds")).snapshot()
        # The escalation is a later notification about an advisory already recorded: the seen record keeps
        # what was first sent, and this event explains the higher level.
        _record_event(state, entry, now, outcome, delivered_to)
    else:
        # An Adobe bulletin has no seen record at all, so its event is the only persistent history it has; a
        # drop is a decision that also belongs in that history.
        _record_event(state, entry, now, outcome, delivered_to)


def _event_at(event: Mapping) -> int:
    """An event's recorded time, or 0 for a legacy or hand-edited value: ordering a page must never raise."""
    value = event.get("at")
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def delivery_events(state: dict, identifier: str | None = None) -> list[tuple[str, dict]]:
    """Delivery events newest first, optionally only those naming ``identifier``.

    ``state["deliveries"]`` holds one event per accepted or dropped message: the first-seen snapshot for a new
    advisory, and an added event for every later escalation or Adobe bulletin. A page reads the whole map once,
    so a scan is simpler than an index while the state is one JSON document; an entry that is not an object, or
    a hand-edited one, is skipped rather than allowed to fail the page.
    """
    deliveries = state.get("deliveries")
    if not isinstance(deliveries, dict):
        return []
    events: list[tuple[str, dict]] = []
    for event_id, event in deliveries.items():
        if not isinstance(event_id, str) or not isinstance(event, dict):
            continue
        if identifier is not None:
            names = (*_stored_list(event.get("ids")), *_stored_list(event.get("cves")))
            if identifier not in names:
                continue
        events.append((event_id, event))
    events.sort(key=lambda item: (-_event_at(item[1]), item[0]))
    return events


def _unsent(
    state: dict,
    ids: Sequence[str],
    item: Item,
    outcome: str,
    reason: str,
    now: int,
    listed: frozenset[str] = frozenset(),
    vectors: Sequence[str] = (),
) -> None:
    """Record identifiers of an advisory that was judged and not sent, and once per advisory what it was and why.

    The text is stored beside ``seen``, not in it: one advisory can name many identifiers, and ``seen`` is never
    pruned. A link too long to keep whole is left out, because a cut one leads elsewhere.

    ``kev`` in the record marks a CVE that the KEV catalogue (``listed``) already had at first sight. The catalogue
    dates an addition by the day only, so without the mark ``sweep_kev`` could not tell it from one made later on the
    same day. An unreadable catalogue (an empty ``listed``) proves nothing and leaves no mark.
    """
    for identifier in ids:
        mark = {"kev": True} if identifier in listed else {}
        state["seen"].setdefault(identifier, {"at": now, "outcome": outcome, **mark})
    if ids:
        _note_unsent(state, ids, item_headline(item, DEFAULT_LANGUAGE)[0], item.link, reason, now, vectors)


def _note_unsent(
    state: dict, ids: Sequence[str], title: str, link: str, reason: str, now: int, vectors: Sequence[str]
) -> None:
    note = {
        "at": now,
        "ids": list(ids),
        "title": _cap(title, MAX_UNSENT_TITLE),
        "link": link if len(link) <= MAX_UNSENT_LINK else "",
        "reason": reason,
    }
    if vectors:
        note["vectors"] = list(vectors)
    notes = state.setdefault("unsent", [])
    notes.append(note)
    del notes[:-MAX_UNSENT]


def _vector_texts(facts: Iterable[CveFacts], advisories: Iterable[dict | None] = ()) -> list[str]:
    """The distinct CVSS vectors of these CVEs and GHSA records, for the note of an advisory that was not sent."""
    rows: list = []
    for fact in facts:
        rows += [*_cvss_rows(fact.evidence or {}), *fact.advisory_rows]
    for held in advisories:
        rows += _cvss_rows(held or {})
    texts = (row[3] for row in rows if isinstance(row, list) and len(row) == 4 and isinstance(row[3], str))
    return list(dict.fromkeys(text for text in texts if text))[:MAX_UNSENT_VECTORS]


def _backlog_reason(item: Item) -> str:
    return f"published {_day(item.published or 0)}, more than {BACKLOG_AGE // DAY} days before it was first seen"


def unsent_note(state: Mapping, identifier: str) -> dict | None:
    """What was kept about an advisory that was judged and not sent; None for any other, and once it expired.

    The newest note answers: a CVE recorded as suppressed that later rose to a warning has one of each.
    """
    notes = reversed(_dicts(state.get("unsent")))
    return next((note for note in notes if identifier in _stored_list(note.get("ids"))), None)


def _in_panel(state: Mapping, cve: str) -> bool:
    """Whether the CVE is on record as a warning that sent no message (``warnings: panel``)."""
    record = state["seen"].get(cve)
    return isinstance(record, dict) and record.get("outcome") == "panel"


def channel_accepted(message: Mapping) -> bool:
    """Whether a channel has the message: delivered, or accepted by one before it was parked or dropped."""
    return message.get("outcome") == "delivered" or bool(message.get("delivered_to") or message.get("sent_to"))


def _told_about_panel(state: dict, cve: str) -> tuple[str, int]:
    """What the reader was last told about a CVE of the panel, as an ``escalation.before.*`` text, and when.

    Its record is about the first sight. A CVE that rose since then was sent, also when only one channel has the
    message. A message about another CVE of the same advisory did not name it.
    """
    events = (event for _, event in delivery_events(state, cve))
    for message in (*state["pending"], *state.get("parked", ()), *events):
        if channel_accepted(message) and cve in _stored_list(message.get("cves")):
            return "sent_critical" if _is_critical(message) else "sent", _event_at(message) or _queue_time(message)
    return "panel", _event_at(state["seen"][cve])


def _level_in(message: Mapping, cve: str) -> str | None:
    """The level at which a message reported one of its CVEs, or None when it does not say.

    The message's own tag is its worst level, which may be another CVE's: it counts for a single CVE only.
    """
    levels = message.get("levels")
    if isinstance(levels, dict) and levels:
        return levels.get(cve)
    return message.get("tag") if _stored_list(message.get("cves")) == [cve] else None


def _sent_as_critical(state: dict, cve: str) -> int | None:
    """When the newest message that reported this CVE as critical reached a channel, or None."""
    events = (event for _, event in delivery_events(state, cve))
    for message in (*state["pending"], *state.get("parked", ()), *events):
        if channel_accepted(message) and _level_in(message, cve) == "critical":
            return _event_at(message) or _queue_time(message)
    return None


def _raise_in_panel(
    state: dict,
    cve: str,
    entry: dict,
    facts: CveFacts,
    label: float | None,
    line: str,
    thresholds: Thresholds,
    kev_known: bool,
    now: int,
) -> None:
    """Record that a CVE nobody was told about is a warning now, in place of a message.

    ``entry["level"]`` stays what the reader was told, which is nothing. An identifier that a message delivered keeps
    that record; the note alone then says that this CVE rose.
    """
    entry["judged"] = "warning"
    record = state["seen"].get(cve)
    if not isinstance(record, dict) or record.get("outcome") == "suppressed":
        first = seen_claim_time(record, state.get("deliveries")) or entry["since"]
        # The day of the first sight decides which KEV additions are owed (``sweep_kev``), so it is kept.
        state["seen"][cve] = {"at": now, "outcome": "panel", "first_at": first}
    reason = _measured_reason(facts, "warning", kev_known, thresholds, line, label)
    note = unsent_note(state, cve) or {}
    if (note.get("ids"), note.get("at"), note.get("reason")) != ([cve], now, reason):  # Not refreshed in this look.
        _note_unsent(state, [cve], str(entry["title"]), str(entry["link"]), reason, now, _vector_texts([facts]))
    LOG.info("reevaluate: %s is a warning now; recorded in the panel, not sent", cve)


def _measured_reason(
    facts: CveFacts, level: str, kev_known: bool, thresholds: Thresholds, line: str, label: float | None = None
) -> str:
    if thresholds.level_rule == "takeover":
        why = level_detail(facts, kev_known, label, thresholds=thresholds)
    else:
        why = (
            "a warning under the cvss rule" if level == "warning" else f"below CVSS {thresholds.suppress_below_cvss:g}"
        )
    return f"{why}: {line}"


def _refresh_panel_note(
    state: dict,
    cve: str,
    entry: dict,
    facts: CveFacts,
    level: str,
    line: str,
    thresholds: Thresholds,
    kev_known: bool,
    now: int,
) -> None:
    """Keep the note of a panel CVE true to its latest score and vectors, without a message.

    Most advisories arrive unscored, and the note is what the page has left once the watch ends. A note about several
    identifiers stays as it is: the CVE gets one of its own.
    """
    note = unsent_note(state, cve)
    if note is None:
        return
    reason, vectors = _measured_reason(facts, level, kev_known, thresholds, line), _vector_texts([facts])
    stored = _stored_list(note.get("vectors"))
    if note.get("ids") != [cve]:
        if entry.get("cvss") != facts.cvss or not set(vectors) <= set(stored):
            _note_unsent(state, [cve], str(entry["title"]), str(entry["link"]), reason, now, vectors)
    # EPSS moves every day, and that alone is no reason to write the note again.
    elif str(note.get("reason")).split(" · EPSS")[0] != reason.split(" · EPSS")[0] or stored != vectors:
        note["reason"] = reason
        note["vectors"] = vectors


def record_kev(state: dict, kev: frozenset[str], kev_known: bool, added: Mapping[str, int], now: int) -> None:
    """Keep which identifiers on record the KEV catalogue lists, with the day each was added, for the pages.

    ``at`` is when the catalogue itself was last read. A fallback copy still adds what it lists, but it neither moves
    ``at`` nor removes a CVE, and with no copy at all nothing changes: a failed read is never "not listed".
    """
    if not kev_known and not kev:
        return
    listed = {cve: _day(added[cve] * DAY) if cve in added else None for cve in kev & _claimed(state)}
    at: object = now
    if not kev_known:
        held = state.get("kev_listed")
        held = held if isinstance(held, dict) else {}
        at = held.get("at")
        kept = held.get("listed")
        kept = kept if isinstance(kept, dict) else {}
        listed = {**kept, **{cve: day or kept.get(cve) for cve, day in listed.items()}}
    state["kev_listed"] = {"at": at, "listed": listed}


def kev_listing(state: Mapping, cve: str) -> tuple[bool | None, str | None, int | None]:
    """(whether the KEV catalogue lists the CVE, the day it was added, when the catalogue was read).

    ``None`` is unknown. ``record_kev`` keeps only identifiers on record, so the absence of one says something only
    when it was on record by the last read of the catalogue.
    """
    held = state.get("kev_listed")
    held = held if isinstance(held, dict) else {}
    listed = held.get("listed")
    if isinstance(listed, dict) and cve in listed:
        day = listed[cve]
        return True, day if isinstance(day, str) else None, None
    # An equal time counts: a pass has one time, and ``record_kev`` runs after it put its new CVEs on record.
    at = held.get("at")
    if not isinstance(at, int) or isinstance(at, bool):
        return None, None, None
    record = state["seen"].get(cve)
    first = [seen_claim_time(record, state.get("deliveries"))] if isinstance(record, dict) else []
    first += [
        _queue_time(e) for e in (*state["pending"], *state.get("parked", ())) if cve in _stored_list(e.get("ids"))
    ]
    return (False, None, at) if any(0 < stamp <= at for stamp in first) else (None, None, None)


def _suppressed(
    state: dict,
    ids: Sequence[str],
    verdict: Verdict,
    item: Item,
    scores: Mapping[str, float | None],
    now: int,
    thresholds: Thresholds,
    source_id: str = "",
    *,
    language: str = DEFAULT_LANGUAGE,
    vectors: Sequence[str] = (),
    low_ids: Container[str] = (),
    low: Verdict | None = None,
) -> None:
    """Record an item that sends no message: a suppressed one, or a warning under ``warnings: panel``.

    ``low`` is the verdict on the CVEs of a warning that are suppressed themselves, and ``low_ids`` has their
    identifiers: each is recorded with its own outcome and reason, not with those of the CVE beside it.

    ``level`` of a watch entry is what the reader was told, so it is the lowest one whatever ``judged`` says: a rise
    to critical is news, and the level the item already has is not.
    """
    claimed = _claimed(state)
    # An identifier another message owns keeps that message's history: a suppressed message must not
    # record a co-named advisory as suppressed and make it look like this message judged it.
    own = [identifier for identifier in ids if identifier not in claimed]
    if verdict.tag == "warning":
        why = verdict.why or verdict.note or "a warning under the cvss rule"
        warned = [identifier for identifier in own if identifier not in low_ids]
        _unsent(state, warned, item, "panel", f"{why}: {verdict.line}", now, vectors=vectors)
        own = [identifier for identifier in own if identifier in low_ids]
    else:
        low = verdict
    if low is not None:
        why = low.why or f"below CVSS {thresholds.suppress_below_cvss:g}"
        _unsent(state, own, item, "suppressed", f"{why}: {low.line}", now)
    for cve, level in verdict.levels:
        watch = {
            "since": now,
            "last_eval": now,
            "level": "suppressed",
            "judged": level,
            "title": item_headline(item, language)[0],
            "link": item.link,
            "cvss": scores.get(cve),
            "thresholds": thresholds.snapshot(),
        }
        if cve in verdict.skipped:
            watch["kev_only"] = True  # Never looked up: ``enrichment`` owes it a measurement.
        if source_id:
            # A suppressed advisory is watched too, and the source that recorded it is which numbers may judge
            # it later: without this, a re-evaluation would fall back to the global block and re-baseline a
            # CVE whose source never changed its rules.
            watch["source_id"] = source_id
        if thresholds.level_rule == "takeover":
            watch["stated"] = False  # See ``_news_statement``.
        state["watch"][cve] = watch


#: A legacy claim with no recorded time sorts behind every dated one.
_LEGACY_UNKNOWN_CLAIM = 1 << 62


def seen_claim_time(record: object, deliveries: object) -> int:
    """When the message that first recorded an identifier was queued, not when it was delivered.

    A delivered message's snapshot carries the entry's ``queued_at``, so ownership does not move when a
    retrying message finally succeeds while a later message also names the identifier. A record written
    before snapshots held that key falls back to its own recorded time.
    """
    source = record if isinstance(record, dict) else {}
    first = source.get("first_at")  # A suppressed CVE that later rose to the panel (``_raise_in_panel``).
    if isinstance(first, int) and not isinstance(first, bool) and first > 0:
        return first
    reference = source.get("delivery")
    snapshot = deliveries.get(reference) if isinstance(deliveries, dict) and isinstance(reference, str) else None
    if isinstance(snapshot, dict):
        stamp = snapshot.get("queued_at")
        if isinstance(stamp, int) and not isinstance(stamp, bool) and stamp > 0:
            return stamp
    at = source.get("at")
    return at if isinstance(at, int) and not isinstance(at, bool) else 0


def _first_sight_is_exact(record: Mapping, deliveries: Mapping) -> bool:
    """Whether :func:`seen_claim_time` is when the CVE was first seen, and not only a later moment.

    A message queued by a release without ``queued_at`` left its first attempt, release or delivery time. Later releases
    copied that without a mark, so only a snapshot that says what it told about KEV, as this version writes it, counts.
    """
    if record.get("outcome") not in ("delivered", "dropped"):
        return True  # recorded when it was judged, without a message
    snapshot = deliveries.get(record.get("delivery"))
    return isinstance(snapshot, dict) and {"queued_at", "kev_cves"} <= set(snapshot) and "queued_late" not in snapshot


def _left_scope(event: Mapping, policy: Policy | None) -> bool:
    """Whether a delivered message is about a product that is now excluded or no longer in the watchlist.

    Exclusions are matched as for a new item, on the ids it was matched by, its heading and its link.
    """
    if policy is None:
        return False
    matched = _stored_list(event.get("products"))
    heading, host = str(event.get("source") or ""), _host(event.get("link") or "")
    if by_name := event.get("by_name") is True:
        heading = heading.partition(": ")[0]  # an NVD record is matched on its product names, not its description
    if _names_excluded(f"{' '.join(matched)} {heading}", host, policy, loose=by_name):
        return True
    return bool(matched and policy.products) and not set(matched) & {product.id for product in policy.products}


def _queue_time(entry: object) -> int:
    """When a queued message entered the queue, from the best clock the state recorded."""
    source = entry if isinstance(entry, dict) else {}
    for key in ("queued_at", "first_attempt_at"):
        value = source.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
    return 0


#: The message kinds that are about every identifier they name: an escalation is one CVE and a bulletin is
#: its own id. Every other message's ``fresh`` list says which identifiers it introduced.
WHOLE_MESSAGE_KINDS = ("escalation", "adobe", "adobe-kev")


def _ensure_ownership(state: dict) -> None:
    """Record what each queued and parked message owns when it predates the recorded list.

    A message written by this version carries ``fresh``: exactly the identifiers it introduced. An older
    message does not, and the earliest-claim rule the inbox uses is applied once here and stored, so delivery
    and drop write the same history the inbox displays. The rule: the earliest recorded claim wins, a tie
    prefers parked work, then the queue, then history, and a message with no clock sorts last.
    """
    pending = state.get("pending")
    pending = pending if isinstance(pending, list) else []
    parked = state.get("parked")
    parked = parked if isinstance(parked, list) else []
    seen = state.get("seen")
    seen = seen if isinstance(seen, dict) else {}
    claims: dict[str, tuple[int, int, int]] = {}
    # Recorded ownership is reserved first: a message that wrote ``fresh`` owns exactly those identifiers, and
    # a legacy message may not compete for them even if it names them too.
    reserved: set[str] = set()
    for entry in (*parked, *pending):
        if (
            isinstance(entry, dict)
            and entry.get("kind") not in WHOLE_MESSAGE_KINDS
            and isinstance(entry.get("fresh"), (list, tuple))
        ):
            # A whole-message fact (an escalation, a bulletin) is additional work, not an exclusive claim:
            # the inbox keeps it alongside another owner, so it must not reserve the identifier here.
            reserved.update(_stored_list(entry.get("fresh")))

    def claim(identifier: object, *, kind: int, at: object, index: int) -> None:
        if not isinstance(identifier, str) or identifier in reserved:
            return
        stamp = at if isinstance(at, int) and not isinstance(at, bool) and at > 0 else _LEGACY_UNKNOWN_CLAIM
        key = (stamp, kind, index)
        current = claims.get(identifier)
        if current is None or key < current:
            claims[identifier] = key

    deliveries = state.get("deliveries")
    for identifier, record in seen.items():
        if isinstance(record, dict):
            claim(identifier, kind=2, at=seen_claim_time(record, deliveries), index=0)
    # Only a legacy entry competes: a message that recorded ``fresh`` already said which ids it owns, and the
    # rest of its ids are mentions that must not take a claim from a legacy owner.
    for index, entry in enumerate(parked):
        if isinstance(entry, dict) and "fresh" not in entry and entry.get("kind") not in WHOLE_MESSAGE_KINDS:
            for identifier in _stored_list(entry.get("ids")):
                claim(identifier, kind=0, at=_queue_time(entry), index=index)
    for index, entry in enumerate(pending):
        if isinstance(entry, dict) and "fresh" not in entry and entry.get("kind") not in WHOLE_MESSAGE_KINDS:
            for identifier in _stored_list(entry.get("ids")):
                claim(identifier, kind=1, at=_queue_time(entry), index=index)

    def record(entries: list, kind: int) -> None:
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict) or "fresh" in entry:
                continue
            identifiers = _stored_list(entry.get("ids"))
            if entry.get("kind") in WHOLE_MESSAGE_KINDS:
                # An escalation or bulletin is about everything it names, whatever the claim competition says.
                entry["fresh"] = identifiers
                continue
            at = _queue_time(entry)
            stamp = at if at > 0 else _LEGACY_UNKNOWN_CLAIM
            entry["fresh"] = [
                identifier for identifier in identifiers if claims.get(identifier) == (stamp, kind, index)
            ]

    record(parked, 0)
    record(pending, 1)


def owner_of(state: dict, identifier: str) -> tuple[str, dict] | None:
    """Which message or seen record owns an identifier, read without changing the state.

    Recorded ownership comes first: a whole-message kind owns every identifier it names, and a message owns
    exactly its ``fresh`` list. Competing recorded owners resolve as the inbox displays them -- parked before
    queued, and the newest message within a rank -- so a newer parked critical escalation opens over an older
    warning. With no recorded owner, the seen record competes on the message's claim clock against the legacy
    claim rule (earliest recorded time, parked before queued, unknown time last). A caller that must not write
    state -- a page render, before a pass has settled the queue -- gets the same answer the inbox row was
    built from.
    """
    pending = state.get("pending")
    pending = pending if isinstance(pending, list) else []
    parked = state.get("parked")
    parked = parked if isinstance(parked, list) else []
    seen = state.get("seen")
    seen = seen if isinstance(seen, dict) else {}

    def display_at(entry: dict) -> int:
        parked_at = entry.get("parked_at")
        if isinstance(parked_at, int) and not isinstance(parked_at, bool) and parked_at > 0:
            return parked_at
        return _queue_time(entry)

    candidates: list[tuple[int, int, int, str, dict]] = []

    def candidate(label: str, entry: dict, index: int) -> None:
        # The inbox keeps the first fact when rank and time tie, and it appends parked entries in queue order.
        candidates.append((0 if label == "parked" else 1, -display_at(entry), index, label, entry))

    # Exclusive owners: a message's recorded ``fresh`` list. A whole-message fact (escalation, bulletin) is
    # additional work the inbox keeps alongside another owner, so it is a candidate too, never a replacement.
    exclusive = False
    for label, entries in (("parked", parked), ("pending", pending)):
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            if entry.get("kind") in WHOLE_MESSAGE_KINDS:
                if identifier in _stored_list(entry.get("ids")):
                    candidate(label, entry, index)
                continue
            fresh = entry.get("fresh")
            if isinstance(fresh, (list, tuple)) and identifier in _stored_list(fresh):
                exclusive = True
                candidate(label, entry, index)

    if not exclusive:
        # No exclusive owner: the seen record and the legacy entries compete on the claim clock, exactly as
        # the inbox's legacy branch does.
        claims: dict[str, tuple[int, int, int]] = {}
        record = seen.get(identifier)
        if isinstance(record, dict):
            at = seen_claim_time(record, state.get("deliveries"))
            claims[identifier] = (at if at > 0 else _LEGACY_UNKNOWN_CLAIM, 2, 0)
        for entries, kind in ((parked, 0), (pending, 1)):
            for index, entry in enumerate(entries):
                if not isinstance(entry, dict) or "fresh" in entry or entry.get("kind") in WHOLE_MESSAGE_KINDS:
                    continue
                if identifier not in _stored_list(entry.get("ids")):
                    continue
                stamp = _queue_time(entry)
                key = (stamp if stamp > 0 else _LEGACY_UNKNOWN_CLAIM, kind, index)
                current = claims.get(identifier)
                if current is None or key < current:
                    claims[identifier] = key
        key = claims.get(identifier)
        if key is not None:
            _, kind, index = key
            if kind == 2:
                if isinstance(record, dict):
                    candidates.append((3, -seen_claim_time(record, state.get("deliveries")), 0, "seen", record))
            else:
                entries = parked if kind == 0 else pending
                entry = entries[index] if index < len(entries) else None
                if isinstance(entry, dict):
                    candidate("parked" if kind == 0 else "pending", entry, index)

    if not candidates:
        return None
    # The inbox's primary order: parked before queued, then the newest fact, then queue order on a tie.
    _, _, _, label, entry = min(candidates, key=lambda item: (item[0], item[1], item[2]))
    return label, entry


def _claimed(state: dict) -> set[str]:
    """Every id the worker already answers for: seen, queued, or parked (a parked message is not lost).

    Compared exactly as stored. An identity is never rewritten, so a document written before this version --
    which already holds the publisher's raw guid -- matches that same raw guid read again, and no claim can
    be moved onto a different advisory by a normalisation that happened to agree.
    """
    stored = set(state["seen"]) | {
        identifier for entry in (*state["pending"], *state.get("parked", ())) for identifier in entry["ids"]
    }
    return {value for value in stored if isinstance(value, str)}


def _log_id(value: str) -> str:
    """An untrusted identifier made safe for one log record without losing a character of it.

    A control character would end the record and let a publisher write what looks like an application log
    line; a string that is not a Unicode scalar value (an escaped unpaired surrogate) cannot be encoded by a
    log handler at all. Both are escaped rather than dropped, because the log may spell an identity
    differently but must not change which advisory it names. Nothing is shortened here either: redaction runs
    on the finished record and replaces a whole configured credential, so shortening first would leave its
    prefix in the log where the redactor could no longer recognise it. The length bound therefore lives in
    ``http.RedactFilter.filter``, after the replacements. The spelling itself is ``http.log_safe``, which the
    redactor also knows, so escaping the argument first cannot hide a credential from it.
    """
    return log_safe(value)


def _is_history(item: Item, now: int, last_ok: int, trusted: Collection[str]) -> bool:
    """Whether an item at first sight is old news: older than BACKLOG_AGE and not hidden by an outage.

    ``last_ok`` is the epoch of the source's last successful read, 0 when it never answered (or was removed or
    disabled and came back: its health record is dropped while it does not run). A source that answered but never
    read clean has no successful read, and the pipeline passes the pass at which it first answered
    (``pipeline._last_success``). A source that was down for longer than BACKLOG_AGE returns, on recovery, the
    advisories published while it was down; age alone would record every one of them as history and the operator
    would never hear of them. An item published after ``last_ok`` less BACKLOG_OUTAGE_SLACK cannot have been in a
    window an earlier pass read, so it is news however old it now is. The slack covers a publisher that dates an
    entry slightly before the pass that first listed it. A ``last_ok`` of 0 keeps the age rule unchanged, and one
    in the future (a clock that stepped back) is clamped to ``now``, so it can never turn history into news. A
    carried item (``trusted``) was recent when it first arrived and is never history.
    """
    if item.published is None or item.guid in trusted or now - item.published <= BACKLOG_AGE:
        return False
    return last_ok <= 0 or item.published < min(last_ok, now) - BACKLOG_OUTAGE_SLACK


def _sendable(entry: dict, now: int, quiet_hours: delivery.QuietHours | None) -> bool:
    """Whether delivery would offer this entry to a channel now, rather than hold it for the window."""
    return not _exhausted(entry) and not delivery.is_held(now, entry, quiet_hours)


def _never() -> bool:
    """The default ``out_of_time`` of ``classify_new`` and ``adobe_pass``: with no pass budget time never runs out."""
    return False


def classify_new(
    state: dict,
    items: Sequence[Item],
    intel: Intel,
    kev: frozenset[str],
    kev_known: bool,
    now: int,
    feed_host: str,
    policy: Policy,
    *,
    share: int | None = None,
    trusted: Collection[str] = (),
    source_id: str = "",
    thresholds: Thresholds,
    quiet_hours: delivery.QuietHours | None = None,
    language: str = DEFAULT_LANGUAGE,
    last_ok: int = 0,
    out_of_time: Callable[[], bool] = _never,
    panel: bool = False,
    unmeasured: list[tuple[str, str]] | None = None,
) -> list[Item]:
    """Queue the items nobody has seen, oldest first, until the delivery cap, the lookup budget or the pass budget.

    An item older than ``BACKLOG_AGE`` at first sight is history: recorded as ``backlog``, never alerted. It is
    not history when it was published after ``last_ok``, the source's last successful read, less
    ``BACKLOG_OUTAGE_SLACK``: the source could not be read when it appeared (see ``_is_history``).

    ``share`` bounds how much of the pending room one source may take, so a busy first source cannot fill the
    queue and leave later sources unclassified pass after pass.

    ``quiet_hours`` is the window in which delivery holds everything but a critical message. Only entries
    delivery would send now count towards the cap: a queue held by the window must not take the room a newly
    arrived critical advisory needs, and a message queued below is counted by the same rule, so a warning
    queued during the window still consumes none of it. ``delivery.is_held`` is the one owner of "held".
    A message that used all its attempts and waits for a place in the full parked list (``_exhausted``) is not
    sent again, so it takes no room either. Once MAX_PARKED of those wait, nothing more is queued and every
    candidate is carried until the operator releases or drops parked messages.

    ``language`` is the language the queued messages are written in (``messages``). A message is rendered once,
    here, so it keeps the language it was queued in when the setting changes later.

    ``source_id`` is the configured ``source.id`` the items came from, and each queued message records it with
    the watchlist products the item matched. Routing reads both; Adobe Commerce bulletins record
    ``ADOBE_SOURCE_ID`` and ``ADOBE_PRODUCTS`` directly, while an escalation has neither, so it falls through
    ``source``/``product`` rules to ``tag``, ``ids`` or the default.

    ``out_of_time`` says the pass budget is spent (``budget``). Nothing is looked up after that: the items still to
    do are returned, so they are carried and measured by a later pass, and an item whose lookups the budget cut
    short is returned whole rather than judged on what they happened to answer. The default is no budget. An item that
    names a KEV CVE is the exception, because observed exploitation needs no lookup: it is queued critical even then,
    and the CVEs the budget kept from a lookup are watched as capped (``enrichment``), not dropped.

    ``panel`` is ``warnings: panel``: an item judged a warning is recorded with its reason instead of queued, unless
    nothing could ever measure it again (``_stays_measurable``).

    ``unmeasured``, when given, receives (CVE, its description) of each warning whose deciding CVE has no score, for
    ``decide``.

    Returns the candidates left unclassified. The caller must carry them to the next pass: the feed window
    advances past them, so without that they can rotate out of the export unrecorded.
    """
    seen: dict = state["seen"]
    listed = kev if kev_known else frozenset()
    pending: list[dict] = state["pending"]

    # The delivery cap bounds what this pass may send, so only sendable entries fill it; held ones stay durable
    # and keep their attempts. ``room`` is fixed for the pass: entries queued below do not widen it.
    sendable_pending = sum(1 for entry in pending if _sendable(entry, now, quiet_hours))
    room = min(DELIVERY_CAP, sendable_pending + share) if share else DELIVERY_CAP
    exhausted = sum(1 for entry in pending if _exhausted(entry))
    if exhausted >= MAX_PARKED:
        room = 0
        LOG.error(
            "classification stopped: %d message(s) wait for a place in the parked list; new items are carried; "
            "run release-parked or drop-parked",
            exhausted,
        )
    claimed = _claimed(state)
    # Item guid -> epoch of its first enrichment fault (``_enrichment_wait``); ``_prune_enrich_clock`` keeps it clean.
    retry: dict[str, int] = state.setdefault("enrich_retry", {})
    # Node.js only: guid -> epoch of the first page naming no CVE, a longer clock that a later fault cannot shorten.
    waiting: dict[str, int] = state.setdefault("enrich_pending", {})
    classified = 0
    backlog = 0
    deferred: list[Item] = []
    ordered = sorted(items, key=lambda candidate: candidate.published or 0)
    for position, item in enumerate(ordered):
        if _is_history(item, now, last_ok, trusted):
            # History is decided before capacity: a full queue must not push an old item into carry, where
            # the next pass would treat it as recent.
            first_sight = item.explicit or (f"src:{item.guid}",)
            unclaimed = [identifier for identifier in first_sight if identifier not in claimed]
            _unsent(state, unclaimed, item, "backlog", _backlog_reason(item), now, listed)
            claimed.update(unclaimed)
            backlog += bool(unclaimed)
            continue
        if sendable_pending >= room or classified >= MAX_CLASSIFY:
            # The tail still gets the history decision: carrying an old item would make the next pass treat
            # it as recent merely because it came from carry.
            carryable: list[Item] = []
            for rest in ordered[position:]:
                first = list(rest.explicit or (f"src:{rest.guid}",))
                if _is_history(rest, now, last_ok, trusted):
                    unclaimed_rest = [identifier for identifier in first if identifier not in claimed]
                    _unsent(state, unclaimed_rest, rest, "backlog", _backlog_reason(rest), now, listed)
                    claimed.update(unclaimed_rest)
                    backlog += bool(unclaimed_rest)
                    continue
                carryable.append(rest)
            if carryable:
                LOG.info("%d item(s) left unclassified this pass; carried to the next one", len(carryable))
            return carryable + deferred
        if out_of_time() and not kev.intersection(item.explicit):
            # The budget is spent, and only an item that names a KEV CVE can be judged without a lookup: observed
            # exploitation is a local fact. That one is classified below; every other item is carried whole.
            deferred.append(item)
            continue
        if f"src:{item.guid}" in claimed:
            continue  # Already seen under its own guid, before a PSA/CVE id was read from it.
        explicit = item.explicit
        # A new source subscription brings its whole history into the window as unseen entries, and nothing
        # here tells them apart from news but their age. So an old item at first sight is backlog: recorded,
        # never looked up or queued, and free of the lookup budget. Its ids stay claimed, so the same CVE in a
        # fresh item from another feed is a duplicate. Age alone decides: an old item that also names an
        # already-claimed id is still backlog, and only its unclaimed ids are recorded.
        first_sight = list(explicit or (f"src:{item.guid}",))
        # A carried item was recent when it first arrived, so age must not turn it into history later.
        if _is_history(item, now, last_ok, trusted):
            unclaimed = [identifier for identifier in first_sight if identifier not in claimed]
            _unsent(state, unclaimed, item, "backlog", _backlog_reason(item), now, listed)
            claimed.update(unclaimed)
            backlog += bool(unclaimed)
            continue
        if explicit and all(identifier in claimed for identifier in explicit):
            continue
        # Debian's, php.net's and nodejs.org's feeds name no CVE: the tracker page, the ChangeLog section or the post
        # does. Running out of fetch budget leaves the item unseen for the next pass, as an item past MAX_CLASSIFY is.
        # A fault leaves it unseen too, and starts its ENRICH_RETRY_SECONDS clock (see ``_enrichment_wait``).
        dsa = dsa_id(item.title)
        php = php_release(item.title, item.link)
        node = None if dsa or php else nodejs_slug(item.link)
        # A php.net "Critical PHP Security Release" news entry names no id and no version: it is enriched by its day.
        day = (
            _day(item.published)
            if item.published is not None
            and not (dsa or php)
            and not explicit
            and php_announcement(item.title, item.link)
            else None
        )
        source = dsa or php or node
        unenriched = False
        release: PhpRelease | None = None
        page: NodejsRelease | None = None
        own: list[str] = []
        if day or (source and not any(identifier.startswith("CVE-") for identifier in explicit)):
            # An enriched PHP or Node.js item is also recorded under its guid: its own text names no id by which a
            # later pass could skip it (a DSA item has its DSA id), so without it every pass would fetch the page
            # again.
            own = [f"src:{item.guid}"] if php or node or day else []
            read = (
                intel.announcement_read()
                if day
                else bool(php and intel.changelog_read(php)) or bool(node and intel.nodejs_read(node))
            )
            if intel.tracker_left <= 0 and not read:
                deferred.append(item)  # out of fetch budget: retried next pass, so it must be carried
                continue
            clock, limit = retry, ENRICH_RETRY_SECONDS
            if dsa:
                found = intel.dsa_cves(dsa)
            elif node:
                page = intel.nodejs_page(node)
                # A post may precede its CVE list: a page without one starts its own 24 h clock, and a later page
                # fault does not shorten it.
                found = None if page is None else page.cves or None
                if page is not None or item.guid in waiting:
                    clock, limit = waiting, NODEJS_PENDING_SECONDS
                    # One clock per item: the day replaces an earlier fault's 2 h.
                    retry.pop(item.guid, None)
            else:
                release = intel.php_cves_on(day) if day else intel.php_cves(php) if php else None
                found = None if release is None else list(dict.fromkeys([*release.cves, *release.ghsas]))
            if found is None:
                if out_of_time():
                    # The pass budget ended the lookup, which is no fault of the page: the item is carried
                    # without starting its retry clock.
                    deferred.append(item)
                    continue
                if _enrichment_wait(clock, item.guid, now, limit):
                    deferred.append(item)  # waiting on its retry clock: carried so the feed cannot drop it
                    continue
                retry.pop(item.guid, None)
                waiting.pop(item.guid, None)
                unenriched = True
            else:
                retry.pop(item.guid, None)
                waiting.pop(item.guid, None)
                if release is not None and not found:
                    seen[f"src:{item.guid}"] = {"at": now, "outcome": "not-security"}
                    claimed.add(f"src:{item.guid}")
                    LOG.info("php changelog: %s names no CVE or GHSA; recorded as not-security, not alerted", php)
                    continue
                explicit = (*explicit, *(identifier for identifier in found if identifier not in explicit))
        cves = [identifier for identifier in explicit if identifier.startswith("CVE-")]
        ghsas = [identifier for identifier in explicit if identifier.startswith("GHSA-")]
        osv_cvss: float | None = None
        osv_complete = True
        #: CVE -> the score of the GHSA that aliases it, so one advisory's LOW cannot judge another's CVE.
        osv_fallbacks: dict[str, float] = {}
        independent_ghsas: list[tuple[float, dict | None]] = []
        ghsa_ids: list[str] = []
        #: GHSA -> the CVEs it is about; none for a record that gave no complete answer, as a withdrawn one.
        aliases: dict[str, Sequence[str]] = {}
        aliased_scored = False
        if len(ghsas) > MAX_ITEM_GHSA_LOOKUPS:
            osv_complete = False  # the rest were not looked up, so nothing here is a complete measurement
        for ghsa in ghsas[:MAX_ITEM_GHSA_LOOKUPS]:
            osv = intel.ghsa(ghsa)
            osv_complete = osv_complete and osv.complete
            cves += [cve for cve in osv.cves if cve not in cves]
            if osv.cves:
                aliases[ghsa] = osv.cves if osv.complete else ()
            claimed_advisory = not osv.cves and ghsa in claimed
            if osv.cvss is not None and not claimed_advisory:
                # An advisory already delivered is not evidence about the new finding this item carries.
                osv_cvss = max(osv_cvss or 0.0, osv.cvss)
                if osv.cves:
                    aliased_scored = True
                    for alias in osv.cves:
                        osv_fallbacks[alias] = max(osv_fallbacks.get(alias, 0.0), osv.cvss)
                elif not claimed_advisory:
                    # An alias-free advisory is its own severity evidence.
                    independent_ghsas.append((osv.cvss, osv.evidence))
                    ghsa_ids.append(ghsa)
        vendor_ids = [identifier for identifier in explicit if identifier.startswith(("PSA-", "DSA-"))]
        # Every explicit identifier is an identity: an unclaimed GHSA must not be hidden behind a CVE that
        # an earlier message already claimed.
        identity = list(dict.fromkeys([*cves, *ghsas, *vendor_ids])) or [f"src:{item.guid}"]
        ids = list(dict.fromkeys([*explicit, *identity, *own]))
        if all(identifier in claimed for identifier in identity):
            # Remember the alias so the next pass skips the OSV lookup, or the tracker or ChangeLog fetch. Another
            # branch of the same PHP release claimed these CVEs moments ago: this item is that release, not news.
            for alias in (*ghsas, *(identifier for identifier in explicit if identifier.startswith("DSA-")), *own):
                if alias in claimed:
                    continue  # a queued message owns it and will record its own outcome
                seen.setdefault(alias, {"at": now, "outcome": "alias"})
            continue
        classified += 1
        new_cves = [cve for cve in cves if cve not in claimed]
        cut: set[str] = set()
        facts = intel.cves(new_cves, lookup_limit=MAX_ITEM_CVE_LOOKUPS, deferred=cut) if new_cves else {}
        if out_of_time():
            if not kev.intersection(new_cves):
                # The pass budget ended while this item was being measured, so what the lookups returned is not a
                # measurement. The item is carried whole and looked up again next pass; a lookup that did finish is
                # cached.
                deferred.append(item)
                continue
            # A KEV CVE decides the item whatever the other lookups came to, so it is sent now. The CVEs the budget
            # kept from a lookup were not measured: they are watched as capped, and ``enrichment`` owes each one.
            facts = {cve: replace(fact, skipped=True) if cve in cut else fact for cve, fact in facts.items()}
        if thresholds.level_rule == "takeover":
            # A GitHub advisory that no lookup ties to a CVE can be another flaw.
            other = [ghsa for ghsa in ghsas if not aliases.get(ghsa)]
            said = _item_statements(item, source_id, [*cves, *other])
            facts = {cve: replace(fact, stated=_record_statement(fact) or said.get(cve)) for cve, fact in facts.items()}
        # A source page that stayed unreadable past ENRICH_RETRY_SECONDS: the item was never measured, so it may be
        # a warning but never suppressed (as after a failed OSV lookup), and its message says why it is unknown.
        # An OSV score is evidence about the CVEs that advisory aliases, not about every CVE in the item: a LOW
        # GHSA must not suppress an unrelated, unmeasured CVE.
        verdict = judge(
            new_cves,
            facts,
            kev,
            kev_known,
            osv_cvss,
            osv_complete and not unenriched,
            osv_fallbacks=osv_fallbacks,
            independent_ghsas=independent_ghsas,
            osv_scores_are_aliased=aliased_scored and not independent_ghsas,
            thresholds=thresholds,
            language=language,
            ghsa_ids=ghsa_ids,
        )
        # The CVSS each watched CVE had when its message was queued: a later escalation by the remote rule needs it.
        scores = {cve: facts[cve].cvss for cve, _ in verdict.levels}
        # Membership is positive evidence on its own (including cached hits when kev_known is False); only an
        # unreadable catalog with no hit is recorded as ``None`` so ``kev: false`` cannot claim an unobserved negative.
        epss = {cve: facts[cve].epss for cve, _ in verdict.levels}
        kev_membership = True if any(cve in kev for cve, _ in verdict.levels) else (False if kev_known else None)
        in_panel = (
            panel
            and verdict.tag == "warning"
            and not unenriched
            and _stays_measurable(state, cves, new_cves, ghsas, osv_complete, bool(independent_ghsas), now)
        )
        if in_panel or verdict.tag == "suppressed":
            vectors, low, low_ids = (), None, set()
            if in_panel:
                # Beside a GHSA that gave no complete answer ``judge`` raises suppressed CVEs, because a message is
                # sent about them. Here none is, so each CVE has the level of its own facts.
                levels = tuple(
                    (cve, level_of(facts[cve], cve in kev, kev_known, osv_fallbacks.get(cve), thresholds=thresholds)[0])
                    for cve in new_cves
                )
                verdict = replace(verdict, levels=levels)
                low_ids = {cve for cve, level in levels if level == "suppressed"}
                if low_ids:
                    low = judge(
                        [cve for cve in new_cves if cve in low_ids],
                        facts,
                        kev,
                        kev_known,
                        None,
                        osv_fallbacks=osv_fallbacks,
                        thresholds=thresholds,
                        language=language,
                    )
                    low_ids |= {ghsa for ghsa, named in aliases.items() if named and low_ids.issuperset(named)}
                warned = [facts[cve] for cve, level in verdict.levels if level == "warning"]
                vectors = _vector_texts(warned, [held for _, held in independent_ghsas])
            _suppressed(
                state,
                ids,
                verdict,
                item,
                # A score from a lookup that failed in part does not count yet: the CVE is measured again, and its
                # reason follows.
                {cve: score if facts[cve].complete else None for cve, score in scores.items()},
                now,
                thresholds,
                source_id=source_id,
                language=language,
                vectors=vectors,
                low_ids=low_ids,
                low=low,
            )
        else:
            # The identifiers this message introduces: the ones it owns, as opposed to the ids its text
            # merely mentions because another message already owns them. The inbox keeps them apart so a
            # co-named advisory cannot inherit this message's state or severity.
            fresh_ids = [identifier for identifier in ids if identifier not in claimed]
            shown_ids = [identifier for identifier in fresh_ids if not identifier.startswith("src:")]
            heading, excerpt = item_headline(item, language)
            products = matched_products(item, policy)
            separate = [ghsa for ghsa in ghsas if ghsa not in aliases]
            title, body = render(
                verdict.tag,
                verdict.decider,
                _subject(heading, item.link, products),
                [*new_cves, *(ghsa for ghsa in separate if ghsa not in claimed)] or shown_ids,
                item.link,
                kev_known=kev_known,
                thresholds=thresholds,
                language=language,
                kev=verdict.decider.identifier in kev,
                kev_name=item.title if item.title_only else "",
                unmeasured=sum(not facts[cve].complete for cve in new_cves if cve != verdict.decider.identifier),
                fixed=release.versions
                if release
                else page.lines
                if page
                else _stated_fix(
                    [
                        *(facts[cve] for cve in new_cves),
                        *(CveFacts(None, None, None, None, False) for ghsa in separate if ghsa not in claimed),
                    ]
                ),
                packaged=DSA_RE.match(heading) is not None,
                fixed_key="versions.fixed_lines" if page else "versions.fixed",
                context=messages.text(language, "note.enrich_failed") if unenriched else "",
                # Without an identifier the publisher's words are all that says what happened.
                excerpt="" if shown_ids or unenriched else excerpt,
            )
            queued = {
                "kind": "new",
                # The one clock an unattempted entry has: delivery stamps ``first_attempt_at`` only when it
                # first tries, so a held warning would otherwise have no age at all.
                "queued_at": now,
                "tag": verdict.tag,
                "title": title,
                "body": body,
                "ids": ids,
                "fresh": fresh_ids,
                "cves": new_cves,
                "levels": dict(verdict.levels),
                "kev_only": list(verdict.skipped),
                "scores": scores,
                "epss": epss,
                "kev": kev_membership,
                "kev_cves": [cve for cve, _ in verdict.levels if cve in kev],
                "thresholds": thresholds.snapshot(),
                "source": heading,
                "link": item.link,
                "source_id": source_id,
                "products": list(products),
                # The heading then starts with the product names the item was matched on: see ``_left_scope``.
                **({"by_name": True} if item.names else {}),
            }
            if thresholds.level_rule == "takeover":
                queued["stated"] = [{**fact.stated, "cve": cve} for cve, fact in facts.items() if fact.stated]
            pending.append(queued)
            # Counted by the same rule as the entries already there: a warning queued inside the window is
            # held and leaves the room free, while a critical queued now consumes it.
            if _sendable(queued, now, quiet_hours):
                sendable_pending += 1
        decider = verdict.decider
        if (
            unmeasured is not None
            and verdict.tag == "warning"  # So no CVE of it is in KEV or has active exploitation in SSVC.
            and kev_known
            and decider.facts.cvss is None
            and decider.label is None
            and (description := intel.descriptions.get(decider.identifier))
        ):
            unmeasured.append((decider.identifier, description))
        claimed.update(ids)
        LOG.info(
            "classified %s as %s%s",
            _log_id(item.guid if not item.explicit else item.explicit[0]),
            verdict.tag,
            "; recorded in the panel, not sent" if in_panel else "",
        )
    if backlog:
        LOG.info("recorded %d item(s) older than %d days as backlog, not alerted", backlog, BACKLOG_AGE // DAY)
    if not retry:
        state.pop("enrich_retry", None)
    if not waiting:
        state.pop("enrich_pending", None)
    return deferred


def _stays_measurable(
    state: dict,
    cves: Sequence[str],
    new_cves: Sequence[str],
    ghsas: Sequence[str],
    osv_complete: bool,
    scored: bool,
    now: int,
) -> bool:
    """Whether a warning may stay in the panel: it has a severity now, or a watched CVE will still bring one.

    Only a CVE is measured again. ``new_cves`` get a watch entry with this item. An item whose CVEs all belong to
    earlier messages relies on their entries, if they last until the next daily look, and needs none for a CVE that was
    reported as critical: the reader knows more than this item can say. One whose GHSA did not answer
    relies on its CVE; with several GHSAs that CVE may belong to another one. ``scored`` says that an advisory without a
    CVE id has its own severity.
    """
    if not osv_complete and (not cves or len(ghsas) > 1):
        return False
    if new_cves or scored:
        return True
    ahead = now + REEVAL_INTERVAL
    watched = {cve for cve, entry in state["watch"].items() if enrichment.keeps(entry, ahead, REEVAL_WINDOW)}
    for entry in (*state["pending"], *state.get("parked", ())):
        if entry["kind"] == "new":
            watched.update(entry["levels"])  # Watched once it is delivered.
    watched.update(cve for cve in cves if cve not in watched and _sent_as_critical(state, cve) is not None)
    return bool(cves) and watched.issuperset(cves)


def _enrichment_wait(retry: dict[str, int], guid: str, now: int, limit: int = ENRICH_RETRY_SECONDS) -> bool:
    """After an enrichment fault: True while item ``guid`` is inside ``limit`` seconds of its first failure.

    The first fault starts the clock, and so does a time in the future: the clock of the machine was corrected since.
    Once it has run out the entry is removed and the item goes out once as unknown severity; the claim then keeps it
    from being fetched or sent again.
    """
    key = guid
    first = retry[key] = min(retry.get(key, now), now)
    if now - first < limit:
        LOG.warning(
            "enrichment: item %s waits for its CVE list or source page (first missing %d s ago); retried next pass",
            _log_id(guid),
            now - first,
        )
        return True
    LOG.warning(
        "enrichment: item %s has no CVE list or readable source page after %d s; sent once with unknown severity",
        _log_id(guid),
        now - first,
    )
    del retry[key]
    return False


def _prune_enrich_clock(state: dict, key: str, guids: set[str]) -> None:
    """Keep the ``key`` (``enrich_retry`` or ``enrich_pending``) entries of items still in the export; drop a damaged
    one. State written before the key existed has none, and an empty map is not written."""
    stored = state.get(key)
    kept = {
        guid: first
        for guid, first in (stored.items() if isinstance(stored, dict) else ())
        if guid in guids and type(first) is int
    }
    if kept:
        state[key] = kept
    else:
        state.pop(key, None)


def _score_is_new(entry: dict, thresholds: Thresholds) -> bool:
    """True when the CVSS now on record is news to a reader: the CVE was unscored or below the bar when queued.

    A watch entry without the ``cvss`` key was written before the score was recorded; its score counts as known.
    """
    return "cvss" in entry and (entry["cvss"] is None or entry["cvss"] < thresholds.critical_cvss)


def _former_rule_alerts(entry: dict, facts: CveFacts, kev: bool, judged_by: Thresholds, *, first_score: bool) -> bool:
    """True when the rule that judged a watched CVE so far would raise it on the facts of this look.

    A rule changes everywhere at once, by an upgrade too, and the facts of a CVE can change in the same look. That
    change is news, and the silent switch must not swallow it when the new rule reports it too: the caller sends only
    what the new rule puts above the level that the reader knows. An unread KEV catalogue is no fact.
    """
    if facts.cvss is None:
        return False
    if first_score:
        return True
    level, reason = level_of(facts, kev, True, thresholds=judged_by)
    if reason == "remote" and not _score_is_new(entry, judged_by):
        level, _ = level_of(replace(facts, remote_unauth=False), kev, True, thresholds=judged_by)
    if level == "warning" and not warning_is_news(facts, judged_by):
        return False
    return _rank(level) > max(_rank(entry.get("level")), _rank(entry.get("judged")))


def _entry_thresholds(entry: dict, default: Thresholds, overrides: Mapping[str, Thresholds] | None) -> Thresholds:
    """The numbers that judge one watch entry: those of the source that queued it, or the global block.

    A watch entry written before the source was recorded, a hand-edited ``source_id`` and a source the
    configuration no longer defines all fall back to the global block -- which is what judged them when they
    were written, and the state file is JSON a person can damage without warning.
    """
    source_id = entry.get("source_id")
    if isinstance(source_id, str) and source_id:
        return (overrides or {}).get(source_id, default)
    return default


def reevaluate(
    state: dict,
    intel: Intel,
    kev: frozenset[str],
    kev_known: bool,
    now: int,
    feed_host: str,
    *,
    thresholds: Thresholds,
    source_thresholds: Mapping[str, Thresholds] | None = None,
    language: str = DEFAULT_LANGUAGE,
    work: Sequence[str] = (),
    outcomes: dict[str, str] | None = None,
    unscored: bool = False,
    panel: bool = False,
) -> None:
    """Re-score due CVEs once a day; queue one escalation per level a CVE newly reaches.

    With ``unscored`` the call measures only the new CVEs that still have no score (``enrichment.unscored``), which are
    asked again sooner than daily. Each needs NVD, so that call comes after classification and takes at most
    ``enrichment.NVD_PER_PASS`` of the requests that are left: a new item never loses its measurement to them.

    Under the ``cvss`` rule, the remote-and-unauthenticated test alone escalates only a CVE whose score was new
    (``_score_is_new``): a rule that changed since the first message is not a change in the world. KEV, SSVC and EPSS
    escalate as before. The ``takeover`` rule needs no such test: an entry records the rule that judged it, so a rise
    under the same rule is new evidence.

    ``work`` is the capped CVEs the caller chose to measure now (``enrichment.select``), whatever their daily clock
    says; they are judged exactly like a due CVE, so one that turns out critical is escalated once. ``outcomes``
    receives what each lookup of this call (due or chosen) came to: ``measured``, ``deferred``, ``interrupted`` or
    ``failed`` (``enrichment``). A capped CVE is read against the KEV catalogue on every pass, not on its daily clock:
    that is a local set and costs no request, so observed exploitation waits neither for a lookup nor for a day.

    Each entry is judged by the numbers of the source that queued it (``source_thresholds``, from
    ``Config.thresholds_for``), so a per-source override behaves exactly like the global block: a *threshold*
    change is the same kind of rule change, so an entry judged under other numbers is re-baselined once
    (``entry["thresholds"]``) instead of being escalated: otherwise lowering the floor would send the whole
    watch list out at once. Observed exploitation is the exception -- a KEV hit or CISA's active flag that a
    reader was never told about is a miss, whatever the thresholds say. So is ``_news_statement``.

    ``language`` is the language the escalation messages are written in (``messages``); the text of the first
    message that an escalation quotes is shown as it was queued.

    With ``panel`` (``warnings: panel``) a rise to warning is recorded in the panel and not queued.
    """
    watch: dict = state["watch"]
    due: list[str] = []
    drain: list[str] = []
    quick: list[str] = []
    kev_only_due: list[str] = []
    if unscored:
        if not intel.out_of_time():
            room = min(enrichment.NVD_PER_PASS, intel.nvd_left)
            quick = enrichment.unscored(state, now, room, skip=_dropped_cves(state, now))
    else:
        due = sorted(
            (
                cve
                for cve, entry in watch.items()
                if not 0 <= now - entry["last_eval"] < REEVAL_INTERVAL and not entry.get("kev_only")
            ),
            key=lambda cve: (watch[cve]["last_eval"], cve),
        )[:MAX_REEVAL]
        drain = [cve for cve in work if cve in watch]
        kev_only_due = [
            cve
            for cve, entry in watch.items()
            if entry.get("kev_only") and (cve in kev or not 0 <= now - entry["last_eval"] < REEVAL_INTERVAL)
        ]
    if not (due or drain or quick or kev_only_due):
        return
    # Read before the lookups replace the cache: the CVEs that no complete measurement gave a score so far.
    cache = state.get("cache") or {}
    unscored_before = {cve for cve in (*due, *drain, *quick) if (cache.get(cve) or watch[cve]).get("cvss", 0) is None}
    deferred: set[str] = set()
    facts = intel.cves(due, force=True, deferred=deferred) if due else {}
    if drain:
        facts.update(intel.cves(drain, deferred=deferred, nvd_limit=enrichment.NVD_PER_PASS))
    if quick:
        facts.update(intel.cves(quick, force=True, deferred=deferred))
    for cve in (*due, *drain, *quick):
        result = (
            enrichment.MEASURED
            if facts[cve].complete
            else enrichment.INTERRUPTED
            if facts[cve].interrupted
            else enrichment.DEFERRED
            if cve in deferred
            else enrichment.FAILED
        )
        # An extra lookup that never began is not outstanding work: the CVE keeps its place and its daily clock. The
        # shared EPSS request is the start of the lookup of each CVE it names, so when it spends the share they have
        # had their turn. Otherwise a slow EPSS would take the share again in every pass.
        if not (unscored and result == enrichment.DEFERRED):
            enrichment.record(watch[cve], result, now)
        if outcomes is not None:
            outcomes[cve] = result
    for cve in kev_only_due:
        facts.setdefault(cve, CveFacts(None, None, None, None, False))
    due = list(dict.fromkeys([*due, *drain, *quick, *kev_only_due]))
    for cve in due:
        current = facts[cve]
        entry = watch[cve]
        entry_thresholds = _entry_thresholds(entry, thresholds, source_thresholds)
        current = _news_statement(entry, current, entry_thresholds)
        if current.cvss is not None:
            # A message can tell a score that a lookup, incomplete for another reason, does not store.
            entry.pop("estimate", None)
        # Membership is positive evidence on its own; kev_known only gates the *absence*-based suppression.
        deciding = critical_reason(current, cve in kev, thresholds=entry_thresholds)
        if cve in deferred and not deciding:
            # Nothing independently decisive is known: try again next pass rather than waiting a whole day.
            # KEV or SSVC evidence still escalates now. A lookup the budget cut took its turn, though: its
            # clock moves as a failed one does, so it goes behind the due CVEs it kept from being looked up
            # instead of spending the next pass's budget first as well. One that never began keeps its place.
            if current.interrupted:
                entry["last_eval"] = now
            continue
        if not current.complete and not deciding:
            # A failed lookup changes nothing unless an independently sufficient signal (KEV, SSVC active,
            # or a remote-unauthenticated CVSS >= 9.0) already decides the level.
            # Retried after the next daily interval rather than on every pass: otherwise a handful of CVEs
            # whose lookups keep failing would hold the whole batch and every later watch would starve.
            # A KEV hit is a local fact and does not need the failed lookups.
            entry["last_eval"] = now
            continue
        entry["last_eval"] = now
        level, reason = level_of(current, cve in kev, kev_known, thresholds=entry_thresholds)
        if (
            entry_thresholds.level_rule == "takeover"
            and level == "warning"
            and not kev_known
            and level_of(current, False, True, thresholds=entry_thresholds)[0] == "suppressed"
        ):
            continue  # Only the unread catalogue makes it a warning, and that is no news about the CVE.
        # Two levels, deliberately kept apart: ``level`` is what the reader was last told, and ``judged`` is what
        # the numbers in force now make of the CVE, whether or not anything was sent. A re-baseline raises only
        # the second, so it stays silent -- while later evidence (KEV, SSVC) can still escalate against the first.
        told = _rank(entry.get("level"))
        judged_by = Thresholds.from_snapshot(entry.get("thresholds"))
        entry["thresholds"] = entry_thresholds.snapshot()
        if judged_by.level_rule != entry_thresholds.level_rule:
            entry["rule_changed"] = True  # For the dashboard's notice; it leaves with the entry.
        evidence = reason in ("kev", "ssvc", "stated") and _rank(level) > told
        rule_changed = judged_by.snapshot()[3:] != entry["thresholds"][3:]  # The rule or its login setting.
        if rule_changed and _former_rule_alerts(
            entry, current, cve in kev, judged_by, first_score=level == "critical" and cve in unscored_before
        ):
            evidence = _rank(level) > told
        in_panel = entry["level"] == "suppressed" and _in_panel(state, cve)
        if (
            in_panel
            and level == "critical"
            and (
                cve in unscored_before
                or level_of(current, cve in kev, kev_known, thresholds=judged_by)[0] == "critical"
            )
        ):
            # A first score, or facts that are critical under the old numbers too: the world changed as well as the
            # settings, and nobody was told about this CVE yet.
            evidence = True
        label = _label_score(state, cve) if current.cvss is None else None
        line = metrics_line(
            current.cvss if label is None else label,
            current.epss,
            current.percentile,
            current.ssvc,
            cve in kev,
            approximate=label is not None,
            language=language,
        )
        if in_panel and level != "critical" and current.complete and current.cvss is not None:
            _refresh_panel_note(state, cve, entry, current, level, line, entry_thresholds, kev_known, now)
        # Compared as recorded: a setting that the rule in force does not read is no change of rules.
        if judged_by.snapshot() != entry["thresholds"] and not evidence:
            # A settings edit is not a change in the world, so it must not look like one. With evidence only the
            # delivery raises ``judged``, so that a message that is dropped on its way is queued again.
            entry["judged"] = level
            if in_panel and level == "critical":
                # Nobody was told about it, so a later look still compares its facts with the numbers from before the
                # change. Otherwise a real rise after this look would pass as old news.
                entry["thresholds"] = judged_by.snapshot()
            LOG.info("reevaluate: %s recorded as %s under changed thresholds; nothing sent", cve, level)
            continue
        held = (
            entry_thresholds.level_rule == "cvss"
            and reason == "remote"
            and not _score_is_new(entry, entry_thresholds)
            and not in_panel  # No message told its score, so a vector that arrives later is news.
        )
        if held:  # Judge again without the remote rule, so EPSS can still escalate.
            level, reason = level_of(
                replace(current, remote_unauth=False), cve in kev, kev_known, thresholds=entry_thresholds
            )
            evidence = evidence and _rank(level) > told
        if level == "warning" and not warning_is_news(current, entry_thresholds):
            continue  # Still unscored or LOW: not an escalation.
        if _rank(level) <= max(told, _rank(entry.get("judged"))) and not evidence:
            if held and entry["level"] != "critical":
                LOG.info(
                    "reevaluate: %s already scored %.1f when sent; the remote rule alone does not escalate it",
                    cve,
                    current.cvss,
                )
            continue
        if any(
            queued["kind"] == "escalation" and queued["cves"] == [cve] and RANK[queued["tag"]] >= RANK[level]
            for queued in (*state["pending"], *state.get("parked", ()))
        ):
            continue
        if panel and level == "warning":
            _raise_in_panel(state, cve, entry, current, label, line, entry_thresholds, kev_known, now)
            continue
        told_before, told_at = _told_about_panel(state, cve) if in_panel else ("", entry["since"])
        _queue_escalation(
            state,
            cve,
            level,
            current,
            reason,
            now,
            before=told_before
            if in_panel
            else "sent"
            if entry["level"] != "suppressed"
            else "low_impact"
            if entry_thresholds.level_rule == "takeover"
            else "suppressed",
            since=told_at,
            title=entry["title"],
            link=entry["link"],
            kev=True if cve in kev else (False if kev_known else None),
            thresholds=entry_thresholds,
            language=language,
        )


def _queue_escalation(
    state: dict,
    cve: str,
    level: str,
    facts: CveFacts,
    reason: str | None,
    now: int,
    *,
    before: str,
    since: int,
    title: str,
    link: str,
    kev: bool | None,
    thresholds: Thresholds,
    language: str,
) -> None:
    """Queue the one message that tells a reader a CVE they may know about is now ``level``.

    ``before`` (an ``escalation.before.*`` text), ``since``, ``title`` and ``link`` are what is on record of the first
    message or, when none was sent, of the first sight.
    """
    if facts.cvss is None and not facts.complete:
        facts = replace(_measured_before(state, cve, facts), stated=facts.stated)
    heading, body = render(
        level,
        Decider(cve, facts, reason, _label_score(state, cve) if facts.cvss is None else None),
        _subject(title, link),
        [cve],
        link,
        kev_known=kev is not None,
        thresholds=thresholds,
        language=language,
        kev=kev is True,
        escalated=True,
        context=messages.text(
            language,
            "escalation.previously",
            before=messages.text(language, f"escalation.before.{before}"),
            day=_day(since),
        ),
        fixed=_stated_fix([facts]),
        packaged=DSA_RE.match(title) is not None,
    )
    # No source_id and no products: an escalation is not a feed item, so routing falls through a
    # source/product rule to tag, ids or the default. Its measured score travels with it so a numeric
    # predicate judges what the escalation message reports, and its KEV membership is the fact that decided it.
    state["pending"].append(
        {
            "kind": "escalation",
            "queued_at": now,
            "fresh": [cve],
            "tag": level,
            "title": heading,
            "body": body,
            "ids": [cve],
            "cves": [cve],
            "levels": {},
            "scores": {cve: facts.cvss},
            "epss": {cve: facts.epss},
            "kev": kev,
            "source": title,
            "link": link,
            "thresholds": thresholds.snapshot(),
            **({"stated": [{**facts.stated, "cve": cve}]} if facts.stated else {}),
        }
    )


def _label_score(state: Mapping, cve: str) -> float | None:
    """The highest score that the label of a GHSA about this CVE stands for now.

    The cache has the latest record of each GHSA, and ``_prune`` keeps it as long as the evidence of the CVE.
    """
    held = (_number(entry.get("cvss")) for entry in state["cache"].values() if cve in _stored_list(entry.get("cves")))
    return max((score for score in held if score is not None), default=None)


def _held_facts(state: Mapping, cve: str) -> CveFacts:
    """The last complete lookup of the CVE that the cache still holds, however old it is, and what its GHSAs say.

    Without such a lookup the facts are not ``complete``.
    """
    held = state["cache"].get(cve)
    if not isinstance(held, dict):
        unknown = CveFacts(None, None, None, None, False, evidence={})
        return _with_advisories(state["cache"], {cve: unknown})[cve]
    facts = CveFacts(
        *(_number(held.get(key)) if key != "ssvc" else held.get(key) for key in ("cvss", "ssvc", "epss", "percentile")),
        True,
        remote_unauth=held.get("remote_unauth") is True,
        evidence=held.get("evidence"),
    )
    return _with_advisories(state["cache"], {cve: facts})[cve]


def _measured_before(state: Mapping, cve: str, facts: CveFacts) -> CveFacts:
    """``facts`` of a lookup that failed before it had a score, with the last measurement for what it did not answer."""
    held = _held_facts(state, cve)
    if not held.complete and facts.evidence:
        held = facts
    score = held.cvss if held.cvss is not None else _number((state["watch"].get(cve) or {}).get("cvss"))
    return replace(
        held,
        cvss=score,
        ssvc=facts.ssvc or held.ssvc,
        epss=held.epss if facts.epss is None else facts.epss,
        percentile=held.percentile if facts.epss is None else facts.percentile,
    )


def adobe_kev_told(state: Mapping) -> set[str]:
    """Every CVE that a message about an Adobe Commerce bulletin reported as listed in KEV, dropped ones included."""
    adobe_state = state.get("adobe")
    seen = adobe_state.get("seen") if isinstance(adobe_state, dict) else None
    records = seen.values() if isinstance(seen, dict) else ()
    return {cve for record in records if isinstance(record, dict) for cve in _stored_list(record.get("kev_told"))}


def _dropped_cves(state: Mapping, now: int) -> set[str]:
    """The CVEs of a message dropped less than a day ago: it comes back on the daily clock, not on a shorter one.

    Also when a channel had accepted it: a drop never raises the level the watch entry holds, so it is owed again.
    """
    deliveries = state.get("deliveries")
    events = deliveries.values() if isinstance(deliveries, dict) else ()
    return {
        cve
        for event in events
        if isinstance(event, dict) and event.get("outcome") == "dropped" and now - _event_at(event) < REEVAL_INTERVAL
        for cve in _stored_list(event.get("cves"))
    }


def _kev_reported(state: Mapping, added: Mapping[str, int] | None = None) -> set[str]:
    """Every CVE that a queued, parked or delivered message already names as listed in KEV.

    A message of an earlier release does not say so. With ``added`` (CVE -> day) it counts for a CVE that it reported as
    critical on or after the day of the addition: that release made every listed CVE critical. Not with a queue time
    that is later than the true one (``queued_late``): the message may be older than the addition.
    """
    deliveries = state.get("deliveries")
    events = deliveries.values() if isinstance(deliveries, dict) else ()
    told = adobe_kev_told(state)  # a bulletin's message names no CVE in ``cves``
    for message in (*state["pending"], *state.get("parked", ()), *events):
        if not isinstance(message, dict):
            continue
        named = _kev_cves(message)
        if named is None:
            queued = message.get("queued_at")
            day = queued // DAY if type(queued) is int and not message.get("queued_late") else -1
            named = [
                cve
                for cve in _stored_list(message.get("cves"))
                if day >= (added or {}).get(cve, day + 1) and _level_in(message, cve) == "critical"
            ]
        told.update(named)
    return told


def sweep_kev(
    state: dict,
    added: Mapping[str, int],
    now: int,
    *,
    thresholds: Thresholds,
    source_thresholds: Mapping[str, Thresholds] | None = None,
    language: str = DEFAULT_LANGUAGE,
    policy: Policy | None = None,
    fresh: bool = False,
    limit: int = KEV_SWEEP_PER_PASS,
) -> list[str]:
    """Queue one escalation for each CVE on record that was added to KEV on or after the day it was first seen.

    ``reevaluate`` escalates only what is still watched, and only above the level the reader was told. This compares
    ``added`` (``kev.load_kev``: CVE -> day) with ``state["seen"]``, which is never pruned, so an addition is reported
    however long ago the CVE was seen, whether or not anything was sent for it then, and also when it was already sent
    as critical for another reason. It costs no request, and an empty ``added`` queues nothing.

    Nothing is marked when a message is queued. The delivery events are the record of what was told
    (``_kev_reported``), and a message in the queue or the parked list still owes its own. A dropped message counts
    too: the operator who dropped it has seen it. An event that an earlier release wrote counts when it reported the CVE
    as critical on the day of the addition or later. Any other one does not, because a second message costs less than a
    KEV addition nobody hears about. For the same reason a CVE whose first sight is not known exactly
    (``_first_sight_is_exact``) is taken as seen before it.

    ``policy`` is the scope in force: a CVE is left out when the products its message was matched by have left it. A CVE
    on record without a message is kept, because nothing says which product it is about.

    ``fresh`` says that ``added`` holds only rows the ``kev`` source has just found to be new. Such a row is news even
    when its CVE went on record after ``dateAdded``, or as already listed (``_unsent``).

    At most ``limit`` messages are queued, and none while ``MAX_PARKED`` critical ones wait: those are never held for
    quiet hours, so nothing is being delivered. The CVEs still owed after that are returned: the catalogue offers them
    again in the next pass, except the ``fresh`` ones, which the caller must carry. A ``fresh`` CVE whose first message
    is still queued or parked, and does not name KEV, is returned as well: its escalation follows that message.
    """
    deliveries = state.get("deliveries")
    deliveries = deliveries if isinstance(deliveries, dict) else {}
    waiting_entries = (*state["pending"], *state.get("parked", ()))
    unsent = {identifier for entry in waiting_entries for identifier in entry["ids"]} if fresh else set()
    owed: dict[str, int] = {}
    held = set(_stored_list(state.get("kev_waiting")))  # the bound held these back: their time does not run out
    for cve, day in added.items():
        if not fresh and now // DAY - day > KEV_SWEEP_DAYS and cve not in held:
            continue
        record = state["seen"].get(cve)
        if record is None and cve in unsent:
            owed[cve] = day
        if not isinstance(record, dict) or record.get("outcome") == "filtered":
            continue
        # The first sight is when the first message was queued: quiet hours may have held it past the addition.
        late = record.get("kev") is not True and (
            day >= seen_claim_time(record, deliveries) // DAY or not _first_sight_is_exact(record, deliveries)
        )
        if (fresh or late) and not _left_scope(deliveries.get(record.get("delivery")) or {}, policy):
            owed[cve] = day

    def rules(cve: str, event: dict) -> Thresholds:
        return _entry_thresholds(state["watch"].get(cve) or event, thresholds, source_thresholds)

    for cve in owed.keys() & _kev_reported(state, owed):
        del owed[cve]
    # Oldest addition first: it is the next one to leave the window.
    ordered = sorted(owed, key=lambda cve: (owed[cve], cve))
    room = max(0, MAX_PARKED - sum(entry.get("tag") == "critical" for entry in state["pending"]))
    ready = [cve for cve in ordered if cve in state["seen"]][: min(limit, room)]
    for cve in ready:
        record = state["seen"][cve]
        reference = record.get("delivery")
        first = deliveries.get(reference) if isinstance(reference, str) else None
        first = first if isinstance(first, dict) else {}
        watch = state["watch"].get(cve) or {}
        outcome = record.get("outcome")
        if outcome == "delivered" and first:
            told = {"critical": "sent_critical", "warning": "sent", "suppressed": "suppressed"}
            before = told.get(_level_in(first, cve), "recorded")
        else:
            before = outcome if outcome in ("suppressed", "backlog", "panel") else "recorded"
        since = _event_at(record)
        if outcome == "panel":
            before, since = _told_about_panel(state, cve)
        if before != "sent_critical" and (raised := _sent_as_critical(state, cve)) is not None:
            before, since = "sent_critical", raised  # The record is about the first sight, and the CVE rose since then.
        scores = first.get("scores")
        score = scores.get(cve) if isinstance(scores, dict) else watch.get("cvss")
        entry_thresholds = rules(cve, first)
        if before == "suppressed" and (
            entry_thresholds.level_rule == "takeover" or (_number(score) or 0) >= entry_thresholds.suppress_below_cvss
        ):
            # The takeover rule suppresses by impact too, and it may have judged this CVE before the setting changed.
            before = "low_impact"
        # What was measured last, while the cache has it (``_prune``); else the score of the first message.
        facts = _held_facts(state, cve)
        if facts.cvss is None:
            facts = replace(facts, cvss=_number(score))
        note = unsent_note(state, cve) or {}
        _queue_escalation(
            state,
            cve,
            "critical",
            facts,
            "kev",
            now,
            before=before,
            since=since,
            title=str(first.get("source") or watch.get("title") or note.get("title") or cve),
            link=str(first.get("link") or watch.get("link") or note.get("link") or ""),
            kev=True,
            thresholds=entry_thresholds,
            language=language,
        )
    waiting = [cve for cve in ordered if cve not in ready]
    if added and not fresh:  # an empty catalogue was not read, so it settles nothing
        state["kev_waiting"] = waiting
    if waiting:
        LOG.info("kev: %d more late addition(s) wait for the next pass", len(waiting))
    return waiting


# --------------------------------------------------------------------------
# The daily summary of the panel (``warnings: daily``)

#: The characters of a title in one line of the summary.
_SUMMARY_TITLE = 40


def _due_day(now: int, at: int) -> datetime.date:
    """The last local day whose summary is due: today from ``at`` (minutes since midnight) on, before it yesterday."""
    local = datetime.datetime.fromtimestamp(now)
    # The calendar day: a day with a change of the clock has 23 or 25 hours.
    return local.date() - datetime.timedelta(days=local.hour * 60 + local.minute < at)


def queue_summary(
    state: dict,
    kev: frozenset[str],
    now: int,
    *,
    at: int,
    thresholds: Thresholds,
    source_thresholds: Mapping[str, Thresholds] | None = None,
    language: str = DEFAULT_LANGUAGE,
) -> None:
    """Queue one message about what the panel got since the last summary, in the first pass that finds a day due.

    ``daily_summary`` has the last ``day`` that is done, also when it had nothing to list, and the time of that pass
    (``since``). The first pass under ``daily`` only writes it, so the older panel is never listed. A stored day can be
    one ahead, after a change of the clock or of ``at``, and is still done. One further ahead comes from a wrong clock,
    so the count starts again. The message names no CVE in its fields: it is not the delivery of one.
    """
    day = _due_day(now, at)
    held = state.get("daily_summary")
    held = held if isinstance(held, dict) else {}
    done, since = held.get("day"), held.get("since")
    ahead = (day + datetime.timedelta(days=1)).isoformat()
    if not isinstance(done, str) or not isinstance(since, int) or done > ahead:
        # One second back, so that the next summary has the records of this pass.
        state["daily_summary"] = {"day": day.isoformat(), "since": now - 1}
        return
    if done >= day.isoformat():
        return
    state["daily_summary"] = {"day": day.isoformat(), "since": now}
    rows = _summary_rows(state, kev, since, now, thresholds, source_thresholds, language)
    if not rows:
        return
    title, body = _render_summary(rows, language)
    entry = {"kind": "summary", "tag": "warning", "title": title, "body": body, "link": "", "source": "summary"}
    state["pending"].append(_queued({**entry, "ids": [], "cves": [], "levels": {}, "scores": {}}, now))
    LOG.info("summary: %d advisory(ies) in the panel since the last one", len(rows))


def _summary_rows(
    state: dict,
    kev: frozenset[str],
    since: int,
    now: int,
    thresholds: Thresholds,
    source_thresholds: Mapping[str, Thresholds] | None,
    language: str,
) -> list[tuple[str, str, str]]:
    """(identifiers, title, reason) of each advisory that went to the panel after ``since``, newest first.

    One note of ``state["unsent"]`` is one advisory. A CVE is left out when a message about it is queued, parked, sent
    or dropped, when KEV lists it (its message is due) and when its last measurement suppresses it. An advisory leaves
    with the last of its CVEs. One that only a changed setting made critical stays, because that sends no message.
    """
    seen, watch, cache = state["seen"], state["watch"], state["cache"]
    left = {
        identifier
        for identifier, record in seen.items()
        if isinstance(record, dict) and record.get("outcome") == "panel" and since < _event_at(record) <= now
    }
    told = {
        cve
        for entry in (*state["pending"], *state.get("parked", ()), *(event for _, event in delivery_events(state)))
        for cve in _stored_list(entry.get("cves"))
    }
    rows = []
    for note in _dicts(state.get("unsent")):
        own = [identifier for identifier in _stored_list(note.get("ids")) if identifier in left]
        left.difference_update(own)
        named = [identifier for identifier in own if identifier.startswith("CVE-")]
        ghsas = [identifier for identifier in own if identifier.startswith("GHSA-")]
        cves = named or [cve for ghsa in ghsas for cve in _stored_list((cache.get(ghsa) or {}).get("cves"))]
        if not named and (not ghsas or (cves and all(cve in seen for cve in cves))):
            continue  # Another advisory about CVEs that are on record already.
        live = []
        for cve in cves:
            entry = watch.get(cve) or {}
            rules = _entry_thresholds(entry, thresholds, source_thresholds)
            facts = _held_facts(state, cve)
            label = _label_score(state, cve) if facts.cvss is None else None
            # As in ``reevaluate``, an unread KEV catalogue alone makes no warning.
            level, why = level_of(facts, False, True, label, thresholds=rules)
            if cve not in told and cve not in kev and level != "suppressed":
                impact = ", ".join(_impact(level, Decider(cve, facts, why, label), "", True, rules, language))
                live.append(((RANK[level], _cvss_floor(facts)), cve, impact))
        if cves and not live:
            continue
        # The CVE with the highest score speaks, as in a message about the advisory. Without a CVE nothing does.
        _, lead, reason = max(live, key=lambda row: row[0], default=(None, "", ""))
        names = [cve for _, cve, _ in live] if named else ghsas
        first = _inline(lead if named else ghsas[0])
        if names[1:]:
            first = messages.text(language, "ids.more", ids=first, count=len(names) - 1)
        heading = _subject(str(note.get("title") or ""), str(note.get("link") or ""))
        rows.append((max(_event_at(seen[identifier]) for identifier in own), (first, heading, reason)))
    # Stable on the reversed list: of two advisories of one pass the later record goes first.
    return [row for _, row in sorted(reversed(rows), key=lambda row: -row[0])]


def _render_summary(rows: Sequence[tuple[str, str, str]], language: str) -> tuple[str, str]:
    """(title, body) of the summary, within the limits of a digest (``delivery``), which Discord shows whole.

    ``PushoverNotifier`` cuts earlier, so the count is in the title too.
    """
    title = messages.level_title(language, "warning", messages.text(language, "summary.title", count=len(rows)))
    lines = []
    for named, heading, reason in rows[: delivery.DIGEST_MAX_LINES]:
        shown = _cap(_inline(heading), _SUMMARY_TITLE) or messages.text(language, "digest.untitled")
        lines.append("- " + " - ".join(part for part in (named, shown, reason) if part))
    while True:
        omitted = len(rows) - len(lines)
        tail = [messages.text(language, "digest.omitted", count=omitted)] if omitted else []
        body = "\n" + "\n".join(lines) + "\n\n" + _BREAK.join([*tail, messages.text(language, "summary.where")])
        if len(title) + len(body) <= delivery.DIGEST_BODY_LIMIT:
            return title, body
        lines.pop()


# --------------------------------------------------------------------------
# Adobe Commerce bulletins

# --------------------------------------------------------------------------
# Adobe Commerce bulletins (--adobe-commerce)


def adobe_exploited(cves: Sequence[str], detail: adobe.Detail | None, kev: frozenset[str], kev_known: bool) -> str:
    """``yes`` | ``no`` | ``unknown``. Adobe's "not aware" sentence never counts: Adobe does not update it.

    Only a KEV hit or Adobe's positive sentence says ``yes``. ``no`` needs both sources to have answered: a
    catalog that is unknown, or a page that was not read, leaves it ``unknown``.
    """
    if any(cve in kev for cve in cves) or (detail is not None and detail.exploited):
        return "yes"
    return "no" if kev_known and detail is not None else "unknown"


def adobe_decision(bulletin: adobe.Bulletin, detail: adobe.Detail | None, exploited: str) -> bool:
    """Whether the message asks for a customer decision: priority 1, exploited, or a critical CVE needing no login."""
    return (
        bulletin.priority == 1
        or exploited == "yes"
        or (
            detail is not None and any(cve.severity == "critical" and cve.auth_required is False for cve in detail.cves)
        )
    )


def render_adobe(
    title: str,
    exploited: str,
    cvss: float | None,
    login: str,
    detail: adobe.Detail | None,
    decision: bool,
    link: str,
    *,
    language: str = DEFAULT_LANGUAGE,
    ids: Sequence[str] = (),
) -> tuple[str, str]:
    """(title, body) of a message about an Adobe Commerce bulletin, within the limits of ``render``.

    ``exploited`` names an ``adobe.exploited.*`` text and ``login`` is the answer of ``_login_answer``. ``ids`` are the
    CVEs that a KEV follow-up is about. It reads no page, so it sends the reader to the link for the fixed versions.
    Those are page text and are cut only between two versions.
    """
    facts = [
        # Neither source says so. That is no proof, so the message names the catalogue and denies nothing.
        messages.text(language, "exploitation.none")
        if exploited == "no"
        else messages.text(language, "adobe.exploited", answer=messages.text(language, f"adobe.exploited.{exploited}")),
        messages.text(
            language, "adobe.cvss", score=messages.text(language, "adobe.unknown") if cvss is None else f"{cvss:.1f}"
        ),
        messages.text(language, "adobe.login", answer=login),
    ]
    named = [messages.text(language, "ids.more", ids=ids[0], count=len(ids) - 1) if ids[1:] else ids[0]] if ids else []
    fixed = [
        version if index else f"{product} {version}"
        for product, versions in (detail.fixed if detail else ())
        for index, version in enumerate(versions)
    ]
    # The page can say that a hotfix exists or that none does, so the reader is sent there.
    elsewhere = not fixed and (bool(detail.hotfix_note) if detail else bool(ids))

    def build(name: int, affected: int, versions: int, words: int, full: bool) -> tuple[str, list[str]]:
        return title, [
            _sentence([*named, *facts] if full else facts),
            _versions_line("", None if elsewhere else fixed, versions, language),
            messages.text(language, "adobe.decision") if decision else "",
        ]

    return _fit(build, link)


def _login_answer(detail: adobe.Detail | None, language: str) -> str:
    """Whether the critical CVEs need a login: no when one of them needs none, yes only when all of them do."""
    no_details = messages.text(language, "adobe.unknown")
    critical = [cve for cve in detail.cves if cve.severity == "critical"] if detail else []
    if not critical:
        return messages.text(language, "adobe.auth.none_critical") if detail and detail.cves else no_details
    answers = {cve.auth_required for cve in critical}
    if False in answers:
        return messages.text(language, "adobe.auth.no")
    return no_details if None in answers else messages.text(language, "adobe.auth.yes")


def _queued(entry: dict, now: int) -> dict:
    """A message just built for the queue, stamped with when it was queued and what it owns.

    A message built outside classification (an escalation, an Adobe bulletin) is about every identifier it
    names: there is no larger text for it to merely mention. ``queued_at`` and ``fresh`` never move after
    this, so delivery, parking and release cannot change what the message owns.
    """
    entry.setdefault("queued_at", now)
    entry.setdefault("fresh", list(entry.get("ids") or ()))
    return entry


ADOBE_PRODUCTS = ("magento", "adobe-commerce")


def _adobe_new_message(
    bulletin: adobe.Bulletin,
    detail: adobe.Detail | None,
    exploited: str,
    language: str = DEFAULT_LANGUAGE,
    *,
    kev_listed: bool | None = None,
) -> dict:
    decision = adobe_decision(bulletin, detail, exploited)
    cve_scores: dict[str, float] = {}
    if detail:
        for cve in detail.cves:
            if cve.cvss is not None:
                prev = cve_scores.get(cve.cve)
                if prev is None or cve.cvss > prev:
                    cve_scores[cve.cve] = cve.cvss
    tag = "critical" if decision else "warning"
    title, body = render_adobe(
        messages.level_title(language, "exploited" if kev_listed else tag, f"Adobe Commerce {bulletin.apsb}"),
        # ``exploited`` is a decision token (``yes``, ``no``, ``unknown``); only its display is in the language.
        "kev" if kev_listed else exploited,
        max(cve_scores.values(), default=None),
        _login_answer(detail, language),
        detail,
        decision,
        bulletin.url,
        language=language,
    )
    # Expose source_id, products, CVSS scores and KEV state so routing rules can match Adobe Commerce bulletins.
    return {
        "kind": "adobe",
        "tag": tag,
        "title": title,
        "body": body,
        "ids": [bulletin.apsb],
        "cves": [],
        "levels": {},
        "source_id": ADOBE_SOURCE_ID,
        "products": list(ADOBE_PRODUCTS),
        "scores": cve_scores,
        "kev": kev_listed,
        "source": f"Adobe Commerce {bulletin.apsb}",
        "link": bulletin.url,
    }


def _adobe_kev_message(bulletin: adobe.Bulletin, listed: Sequence[str], language: str = DEFAULT_LANGUAGE) -> dict:
    title, body = render_adobe(
        messages.level_title(language, "exploited", f"Adobe Commerce {bulletin.apsb}", escalated=True),
        "kev",
        None,
        messages.text(language, "adobe.unknown"),
        None,
        True,
        bulletin.url,
        language=language,
        ids=listed,
    )
    # Expose source_id, products and KEV state so routing rules can match KEV follow-up bulletins.
    return {
        "kind": "adobe-kev",
        "tag": "critical",
        "title": title,
        "body": body,
        "ids": [bulletin.apsb],
        "cves": [],
        "levels": {},
        "source_id": ADOBE_SOURCE_ID,
        "products": list(ADOBE_PRODUCTS),
        "scores": {},
        "kev": True,
        "source": f"Adobe Commerce {bulletin.apsb}",
        "link": bulletin.url,
    }


def _adobe_detail(http: Http, apsb: str) -> adobe.Detail | None:
    status, _, body = http("GET", adobe.detail_url(apsb), {"Accept": "text/html"}, None)
    detail = adobe.parse_detail(body) if status == 200 else None
    if detail is None:
        LOG.warning("adobe commerce: no details for %s (HTTP %s)", apsb, status)
    return detail


def _adobe_list(http: Http, stored: object) -> tuple[adobe.Bulletin, ...] | str:
    """The Commerce bulletins, or why the response (or the stored state it is compared with) cannot be trusted."""
    status, _, body = http("GET", adobe.CAAS_URL, {"Accept": "application/json"}, None)
    if status != 200:
        return f"HTTP {status}"
    bulletins = adobe.parse_caas(body)
    if bulletins is None:
        return "the response is not a list of cards"
    if not bulletins:
        return "the response holds no Adobe Commerce bulletin"
    if stored is not None and not (
        isinstance(stored, dict)
        and isinstance(stored.get("seen"), dict)
        and all(
            isinstance(record, dict)
            and {"cves", "at", "exploited"} <= record.keys()
            and isinstance(record["cves"], list)
            and all(isinstance(cve, str) for cve in record["cves"])
            and type(record["at"]) is int
            and (record["exploited"] is None or isinstance(record["exploited"], bool))
            for record in stored["seen"].values()
        )
    ):
        return "the stored Adobe state is invalid; not re-seeding"
    # A list that shares nothing with the response seen last pass may be another or a cut-off list; comparing
    # against the lifetime history instead would reject every normally rotating response forever.
    previous = stored.get("window") if isinstance(stored, dict) else None
    current = {bulletin.apsb for bulletin in bulletins}
    if isinstance(previous, list) and previous and not current & set(previous):
        return "the response shares no bulletin with the previous one; it may be cut off"
    return bulletins


def adobe_pass(
    state: dict,
    http: Http,
    kev: frozenset[str],
    kev_known: bool,
    now: int,
    *,
    language: str = DEFAULT_LANGUAGE,
    out_of_time: Callable[[], bool] = _never,
    kev_added: Mapping[str, int] | None = None,
) -> bool:
    """Queue the Commerce bulletins nobody has been told about; False after a source fault.

    ``state["adobe"]["seen"]`` maps an APSB id to its CVEs, whether it is already reported exploited (``None``
    when it was seeded while the KEV catalog was unknown; the next pass with a catalog settles it silently, so an
    old bulletin never gets a follow-up), and when it was recorded. A bulletin is recorded when its message
    enters ``pending``, which then owns delivery. The first run (no ``adobe`` key) records everything and queues
    nothing; a failed first run records nothing. A response or stored record that cannot be trusted queues nothing
    at all; invalid stored records are kept rather than re-seeded.

    A new bulletin whose detail page cannot be read is neither queued nor recorded: ``state["adobe"]["retry"]`` maps
    its APSB id to the epoch of the first failure and the page is read again on every pass. A readable page gives
    the one complete message. Once ``ADOBE_DETAIL_RETRY_SECONDS`` have passed, the message goes out once without
    details. A detail fault is not a source fault: the return value stays True. State written before ``retry``
    existed has none. ``language`` is the language the queued messages are written in (``messages``). ``kev_added``
    holds the days of the KEV additions (``_kev_reported``).

    ``out_of_time`` says the pass budget is spent (``budget``). A detail page that was not answered while it is true
    was refused or cut by the budget, not failed by Adobe: the pass stops reading pages and leaves the bulletin as
    it was. A cut therefore starts no retry clock and never sends a bulletin without its details. A clock that a
    failure of the page started keeps counting wall time, cut passes included: the next failure of the page after
    ``ADOBE_DETAIL_RETRY_SECONDS`` ends it.
    """
    stored = state.get("adobe")
    bulletins = _adobe_list(http, stored)
    if isinstance(bulletins, str):
        LOG.error("adobe commerce: source failure: %s; nothing is treated as new", bulletins)
        return False
    if stored is None:
        state["adobe"] = {
            "window": sorted({bulletin.apsb for bulletin in bulletins}),
            "seen": {
                bulletin.apsb: {
                    "cves": list(bulletin.cves),
                    "at": now,
                    "exploited": any(cve in kev for cve in bulletin.cves) if kev_known else None,
                }
                for bulletin in bulletins
            },
        }
        LOG.info("adobe commerce: first run, %d bulletin(s) recorded without a message", len(bulletins))
        return True
    seen: dict = stored["seen"]
    unseen = [bulletin for bulletin in bulletins if bulletin.apsb not in seen]
    # Outstanding work: a bulletin first seen but not yet delivered (detail page failed, or it exceeded the
    # per-pass budget) is remembered here, so a rotation that drops it from the next response cannot lose it.
    stored_backlog = stored.get("backlog")
    backlog: dict[str, dict] = (
        {
            apsb: dict(record)
            for apsb, record in stored_backlog.items()
            if isinstance(record, dict) and isinstance(record.get("cves"), list) and isinstance(record.get("url"), str)
        }
        if isinstance(stored_backlog, dict)
        else {}
    )
    for bulletin in unseen:
        backlog.setdefault(
            bulletin.apsb,
            {"cves": list(bulletin.cves), "url": bulletin.url, "priority": bulletin.priority},
        )
    stored_retry = stored.get("retry")
    previous = stored_retry if isinstance(stored_retry, dict) else {}
    retry: dict[str, int] = {apsb: first for apsb, first in previous.items() if isinstance(first, int)}
    for apsb in backlog:
        backlog[apsb]["first"] = retry.get(apsb, now)
    # Retries come first and share the per-pass budget with the bulletins first seen now.
    fresh = sorted(
        unseen,
        key=lambda bulletin: (
            bulletin.apsb not in retry,
            [int(number) for number in re.findall(r"\d+", bulletin.apsb)],
        ),
    )
    # Record this pass's window, which the next pass compares against for the cut-off check.
    state["adobe"]["window"] = sorted({bulletin.apsb for bulletin in bulletins})
    # The backlog is the work list: this pass's unseen bulletins first, then anything still outstanding from an
    # earlier window. Bounded so a permanently broken bulletin cannot grow the state without limit.
    by_apsb = {bulletin.apsb: bulletin for bulletin in unseen}
    outstanding = [
        by_apsb.get(apsb) or adobe.Bulletin(apsb, record.get("priority"), tuple(record["cves"]), record["url"])
        for apsb, record in sorted(backlog.items(), key=lambda pair: (pair[1].get("first", now), pair[0]))
    ][: MAX_ADOBE_NEW * 4]
    fresh = outstanding[:MAX_ADOBE_NEW]
    followed = 0
    queued = 0
    # Another bulletin can hold the same CVE, and the ``kev`` source reports one itself when this pass was off or failed
    # for too long.
    reported = _kev_reported(state, kev_added)
    for bulletin in bulletins:
        record = seen.get(bulletin.apsb)
        if record is None:
            continue
        record["cves"] = list(dict.fromkeys((*record.get("cves", ()), *bulletin.cves)))
        listed = [cve for cve in record["cves"] if cve in kev]
        if record.get("exploited") is None:  # seeded while the catalog was unknown: settle it without a message
            if kev_known:
                record["exploited"] = bool(listed)
            continue
        if not listed or record["exploited"]:
            continue
        news = [cve for cve in listed if cve not in reported]
        reported.update(news)
        record["kev_told"] = listed  # kept here, because the delivery events are pruned
        if news:
            state["pending"].append(_queued(_adobe_kev_message(bulletin, news, language), now))
            record["exploited"] = True  # the ``kev`` source reports the CVEs that are added after this
            followed += 1
    for bulletin in fresh:
        detail = _adobe_detail(http, bulletin.apsb)
        if detail is None and out_of_time():
            # The budget ended this read, not Adobe: counting it would start the retry clock for a page nobody was
            # asked for, and enough short passes would then send the bulletin without its details. Nothing after it
            # can be read either, so it and the bulletins behind it are read again next pass.
            LOG.warning(
                "adobe commerce: the pass budget ended the read of %s; it is read again next pass", bulletin.apsb
            )
            break
        if detail is None:
            first = retry[bulletin.apsb] = min(retry.get(bulletin.apsb, now), now)  # As in ``_enrichment_wait``.
            backlog.setdefault(bulletin.apsb, {"cves": list(bulletin.cves), "url": bulletin.url})["first"] = first
            if now - first < ADOBE_DETAIL_RETRY_SECONDS:
                LOG.warning(
                    "adobe commerce: %s waits for its detail page (first failed %d s ago); retried next pass",
                    bulletin.apsb,
                    now - first,
                )
                continue
            LOG.warning(
                "adobe commerce: %s has no detail page after %d s; its message says so", bulletin.apsb, now - first
            )
        retry.pop(bulletin.apsb, None)
        backlog.pop(bulletin.apsb, None)  # delivered: no longer outstanding
        cves = list(dict.fromkeys((*bulletin.cves, *(cve.cve for cve in detail.cves))) if detail else bulletin.cves)
        exploited = adobe_exploited(cves, detail, kev, kev_known)
        if any(cve in kev for cve in cves):
            kev_listed: bool | None = True
        elif kev_known and detail is not None:
            kev_listed = False
        else:
            kev_listed = None
        state["pending"].append(
            _queued(_adobe_new_message(bulletin, detail, exploited, language, kev_listed=kev_listed), now)
        )
        seen[bulletin.apsb] = {"cves": cves, "at": now, "exploited": exploited == "yes"}
        if kev_listed:
            seen[bulletin.apsb]["kev_told"] = [cve for cve in cves if cve in kev]
        queued += 1
    if retry:
        stored["retry"] = retry
    else:
        stored.pop("retry", None)
    if backlog:
        stored["backlog"] = backlog
    else:
        stored.pop("backlog", None)
    LOG.info(
        "adobe commerce: %d bulletin(s) in the list, %d new queued, %d outstanding, %d KEV follow-up(s) queued",
        len(bulletins),
        queued,
        len(backlog),
        followed,
    )
    return True


def item_to_state(item: Item) -> dict:
    """A candidate carried to the next pass; a rotating feed would otherwise drop it unrecorded.

    The keys that name the words the service wrote are stored only when set, so the row of an ordinary item is
    the row it always was.
    """
    row = {
        "guid": item.guid,
        "title": item.title,
        "link": item.link,
        "summary": item.summary,
        "published": item.published,
        "explicit": list(item.explicit),
        "source_title": item.source_title,
        "source_url": item.source_url,
    }
    if item.title_key:
        row["title_key"] = item.title_key
    if item.summary_key:
        row["summary_key"] = item.summary_key
    if item.text_fields:
        row["text_fields"] = dict(item.text_fields)
    if item.title_only:
        row["title_only"] = True
    if item.names:
        row["names"] = item.names
    return row


def stored_text_keys(row: Mapping[str, object]) -> dict[str, object]:
    """The ``Item`` keywords a stored row names its own words with, or none if this version cannot write them.

    A carried row and a webhook inbox entry are JSON that another version or a hand edit may have written. A key
    the catalogue lacks, or fields that do not fill it, would raise when the message is written, inside a pass,
    and again on every pass after it. So each stored key is tried once here, in the default language (every
    language holds the same keys and placeholders), and a row that fails keeps the English words it stored and
    says so in the log. A row stored before these keys existed names none and is read exactly as it was.
    """
    keys = {name: row[name] for name in ("title_key", "summary_key") if row.get(name)}
    if not keys:
        return {}
    stored = row.get("text_fields")
    fields = tuple((str(name), str(value)) for name, value in stored.items()) if isinstance(stored, dict) else ()
    try:
        for key in keys.values():
            messages.text(DEFAULT_LANGUAGE, key, **dict(fields))
    except (KeyError, TypeError):
        LOG.warning(
            "item %s names words this version cannot write; its stored words are used",
            _log_id(str(row.get("guid", ""))),
        )
        return {}
    return {**keys, **({"text_fields": fields} if fields else {})}


def item_from_state(row: object) -> Item:
    data = row if isinstance(row, dict) else {}
    published = data.get("published")
    explicit = data.get("explicit")
    return Item(
        str(data.get("guid", "")),
        str(data.get("title", "")),
        str(data.get("link", "")),
        str(data.get("summary", "")),
        published if type(published) is int else None,
        tuple(str(value) for value in explicit) if isinstance(explicit, list) else (),
        str(data.get("source_title", "")),
        str(data.get("source_url", "")),
        **stored_text_keys(data),
        title_only=data.get("title_only") is True,
        names=str(data.get("names") or ""),
    )


# --------------------------------------------------------------------------
# Delivery


def deliver(
    state: dict,
    notifiers: Sequence,
    http: Http,
    now: int,
    *,
    persist: Callable[[], None] | None = None,
    routes: Sequence[dict] = (),
    default: Sequence[str] = (),
    digest: bool = False,
    quiet_hours: delivery.QuietHours | None = None,
    language: str = DEFAULT_LANGUAGE,
    inventory_status: Callable[[dict], str | None] | None = None,
    kev: Collection[str] = frozenset(),
) -> bool:
    """Deliver up to DELIVERY_CAP pending messages; False on a failed pass.

    The window is the queue taken critical-first (:func:`_critical_first`): a stable sort, so each class keeps
    its queue order and a queue without a critical message is offered exactly as before. A critical advisory
    therefore never waits behind a window's worth of warnings. Inside each class, and in the order the window is
    then sent, the messages that name a CVE in ``kev`` (the catalogue of this pass) go first (:func:`_kev_first`).

    The guarantee a failure may not break: a refused payload that carries no critical advisory never prevents a
    payload that carries a critical advisory from being tried in the same pass. A payload is what one POST
    carries: a queued message, or the digest of the advisories one destination still lacks. The rule that keeps
    it is the same on every path: a failure never ends the pass. Once anything has failed (a refused or
    unreachable channel, a selection that names no built notifier),
    the pass goes on, but it posts only payloads that carry a critical advisory (:func:`_is_critical`). A payload
    that carries none waits for a later pass: it is not posted, it is not an attempt, and its entries stay
    exactly as they were found. An advisory a destination acknowledged is never sent to it again (``sent_to``),
    so going on cannot duplicate a post. The state of the pass is read when a message or a batch starts, never
    between its destinations: the channels behind a refusing one still get the same message.

    ``routes`` and ``default`` narrow the channels per message (see :func:`routing.select`); both empty keeps
    the pre-routing behaviour of every enabled notifier. A failed message stays pending. Its
    MAX_DELIVERY_ATTEMPTS-th failed attempt, or a first attempt older than PARK_AFTER, parks it instead (see
    ``_park``). Parking is not a failure: the pass goes on with the next message, warnings included, unless the
    parked list is full. Then the message stays pending and the pass has failed. A message that already failed
    MAX_DELIVERY_ATTEMPTS times is never posted again, so a full parked list cannot turn into a duplicate post
    on every pass. On later passes it only waits for a place (:func:`_park_exhausted`): the pass reports failure,
    but the message takes no slot of the window and holds nothing back, warnings included.
    A selection that names no built notifier is a configuration fault: it logs an error, fails
    the pass and leaves the message queued, never marked delivered and never charged an attempt.

    A failed pass tries every critical advisory of its window, where it used to stop at the first failed message.
    During an outage the criticals of the window are therefore charged an attempt on every pass and reach the
    parking limit together, while warnings that no critical payload carries wait untouched. A channel that is down
    gets one request per critical message or digest, and a later critical can reach a channel before an earlier
    one that it refused.

    With ``digest`` and ``quiet_hours`` both unset this is the message-by-message loop it has always been,
    kept whole in :func:`_deliver_each`: while nothing fails, turning the features off changes no request, no
    state field and no log line. When either is set, the routing decision is made per entry and the entries are
    grouped by the set of notifiers it selects, because a digest may only cover advisories that reach the same
    channels. Entries quiet hours hold are skipped while the delivery window is filled, so a queue of held
    warnings cannot take the slot a critical advisory needs; they stay pending and are looked at again on a
    later pass. Each group is planned once (:func:`delivery.plan`): a digest becomes one POST per destination
    covering the entries that still need it, and an entry held by quiet hours is absent from every batch, stays
    pending and does not count as a failed attempt. The batches of every group are posted in the order of the
    window, not group by group, with a digest at the place of its first entry. Success or failure is then
    recorded per covered entry (one POST that covered several advisories is one attempt for each of them) so the
    parking rule and ``state["seen"]`` stay honest.

    ``language`` is the language of a digest's own words (``messages``); a queued message is posted in the
    language it was rendered in.
    """
    if not notifiers:  # an empty notifier list must never mark a message delivered
        return not state["pending"]
    enabled_ids = [notifier.id for notifier in notifiers]
    # Before the window is taken, and not a failure of a channel: nothing below is held back by it.
    parked = _park_exhausted(state, now)
    if not digest and quiet_hours is None:
        delivered = _deliver_each(
            state,
            notifiers,
            http,
            now,
            persist=persist,
            routes=routes,
            default=default,
            enabled_ids=enabled_ids,
            inventory_status=inventory_status,
            kev=kev,
        )
    else:
        delivered = _deliver_grouped(
            state,
            notifiers,
            http,
            now,
            persist=persist,
            routes=routes,
            default=default,
            enabled_ids=enabled_ids,
            digest=digest,
            quiet_hours=quiet_hours,
            language=language,
            inventory_status=inventory_status,
            kev=kev,
        )
    return delivered and parked


def _is_critical(message: Mapping) -> bool:
    """Whether a queue entry, or the digest built from entries, carries a critical advisory.

    The predicate is the one ``delivery.is_held`` and ``delivery.digest_message`` read: a message tagged
    ``critical`` is the one kind quiet hours never hold, and a digest is critical when any entry it covers is. The
    window order and the rule for what a failed pass may still post both use it (see :func:`deliver`). A missing
    or damaged tag is not evidence of a critical advisory, so it is not critical.
    """
    return message.get("tag") == "critical"


def _critical_first(entries: Sequence[dict]) -> list[dict]:
    """The queue in the order a pass offers it to its delivery window: critical messages first.

    A stable sort, so each class keeps its queue order and a queue without a critical message is offered exactly
    as before. Without it, a window's worth of warnings queued ahead of a critical advisory takes every slot, and
    the critical advisory waits a pass. The stored queue is not reordered: this is only the window.
    """
    return sorted(entries, key=lambda entry: not _is_critical(entry))


def _kev_first(entries: Sequence[dict], kev: Collection[str]) -> list[dict]:
    """The entries with those that name a KEV CVE first; stable, like :func:`_critical_first`.

    Applied before the critical-first sort, it orders each class; applied to the window, it orders the sends. A warning
    that waited while its CVE was listed thus goes out before the rest of the window, but takes no critical's place in
    it.
    """
    return sorted(
        entries,
        key=lambda entry: not (entry.get("kev") is True or any(cve in kev for cve in _stored_list(entry.get("cves")))),
    )


def _worst_failure(statuses: Sequence[int]) -> int:
    """The status to record for an entry that did not reach every channel: the highest one that was not a success.

    ``statuses`` holds every channel's answer, successes included, and ``max`` over all of them would report a
    channel that accepted the message (a 200 or a 204) as the reason it is still pending. The operator reads
    this value on the advisory page and in the parked-message log line, so only a status that is a failure may
    be recorded. 0 means no answer at all (a network error or a raising notifier) and is also a failure; the
    default is 0 for the case no failure is on record.
    """
    return max((status for status in statuses if not 200 <= status < 300), default=0)


def _deliver_each(
    state: dict,
    notifiers: Sequence,
    http: Http,
    now: int,
    *,
    persist: Callable[[], None] | None,
    routes: Sequence[dict],
    default: Sequence[str],
    enabled_ids: list[str],
    inventory_status: Callable[[dict], str | None] | None = None,
    kev: Collection[str] = frozenset(),
) -> bool:
    """The pre-digest delivery loop, kept whole: one message at a time, each with its own routing and attempts.

    The window is the first DELIVERY_CAP entries of the queue that have attempts left, taken critical-first
    (:func:`_critical_first`).
    The loop never ends at a failed message: it records the failure and goes on, and from the next message
    only a critical one is tried (the rule of :func:`deliver`). A warning it skips is left as found.
    """
    failed = False
    for entry in delivery_window(state, now, kev=kev):
        if failed and not _is_critical(entry):
            continue  # not tried after a failure: no attempt, no first-attempt time, nothing written to it
        entry.setdefault("first_attempt_at", now)
        already = set(entry.get("sent_to") or ())
        v = inventory_status(entry) if inventory_status else None
        e = entry if v is None else {**entry, "inventory": v}
        selected, label = routing.select(e, routes, default, enabled_ids)
        targets = [notifier for notifier in notifiers if notifier.id in set(selected)]
        # One line per decision, before any POST: the notifiers this message is routed to and the rule that
        # chose them. No body and no credential ever reaches it.
        LOG.debug("routing: %s -> %s (%s)", _audit_ids(entry), ",".join(selected) or "none", label)
        if not targets:
            LOG.error(
                "routing: %s selects no enabled notifier (%s, ids %s); the message stays pending",
                _audit_ids(entry),
                label,
                ",".join(selected) or "none",
            )
            failed = True
            continue
        statuses = []
        for notifier in targets:
            if notifier.id in already:  # a retry only re-sends to the channels that have not had it
                statuses.append(200)
                continue
            try:
                status = notifier.send(entry, http)
            except Exception as exc:  # a broken notifier is a failed attempt, never a crash or a duplicate
                LOG.error("notifier %s raised %s: %s", notifier.id, type(exc).__name__, exc)
                status = 0
            if 200 <= status < 300:
                already.add(notifier.id)
                if persist is not None:
                    # Persist the acknowledgement now: a shutdown between channels must not resend it.
                    entry["sent_to"] = sorted(already)
                    persist()
            statuses.append(status)
        if all(200 <= status < 300 for status in statuses):
            accepted = sorted(already)
            entry.pop("sent_to", None)
            state["pending"].remove(entry)
            _delivered(state, entry, now, delivered_to=accepted)
            LOG.info(
                "delivered %s %s %s (HTTP %s): %s",
                entry["tag"],
                entry["kind"],
                _audit_ids(entry),
                "/".join(str(status) for status in statuses),
                " ".join(entry["title"].split()),
            )
            continue
        status = _worst_failure(statuses)
        entry["sent_to"] = sorted(already)
        entry["attempts"] = entry.get("attempts", 0) + 1
        entry["last_status"] = status
        if entry["attempts"] >= MAX_DELIVERY_ATTEMPTS or now - entry["first_attempt_at"] > PARK_AFTER:
            if not _park(state, entry, status, now):
                failed = True
            continue
        LOG.error(
            "delivery of %s refused or unreachable (HTTP %s, attempt %d of %d); %d message(s) stay pending",
            _audit_ids(entry),
            status,
            entry["attempts"],
            MAX_DELIVERY_ATTEMPTS,
            len(state["pending"]),
        )
        failed = True
    return not failed


def _deliver_grouped(
    state: dict,
    notifiers: Sequence,
    http: Http,
    now: int,
    *,
    persist: Callable[[], None] | None,
    routes: Sequence[dict],
    default: Sequence[str],
    enabled_ids: list[str],
    digest: bool,
    quiet_hours: delivery.QuietHours | None,
    language: str,
    inventory_status: Callable[[dict], str | None] | None = None,
    kev: Collection[str] = frozenset(),
) -> bool:
    """Deliver this pass's messages by routing group, batching each group through :func:`delivery.plan`.

    The delivery window is filled from entries this pass may actually send, not from the head of the queue:
    the queue is taken critical-first (:func:`_critical_first`), and a held entry is skipped and leaves its
    slot to the next entry, so neither five held warnings nor five sendable ones can hide a critical advisory
    queued behind them. Held entries stay in ``pending`` and are looked at again on a later pass. An entry with no
    attempt left is skipped the same way.

    The walk is done before the first POST so a group is complete when it is planned: a later advisory that
    routes to the same channels belongs in the same digest. Groups are keyed by the set of destination ids, so
    two rules that name the same notifiers in another order share one digest, and the entries keep the order
    of the window. A selection that names no built notifier fails the pass and leaves that message pending and
    untouched; the other messages are still planned.

    The batches of all groups are then posted in the order of the window, a digest at the place of its first
    entry. With digests off that is the order the single-message loop uses. With digests on it is only an
    approximation: a batch is placed by its first entry, but a destination is sent what it still lacks, so a
    batch that is first because of a critical advisory can owe one destination a digest of warnings alone,
    ahead of another group's critical. The order is therefore not what keeps the guarantee of :func:`deliver`;
    the failure rule does. The pass never ends at a failed batch, and a batch that starts after a failure posts
    only the payloads that carry a critical advisory (:func:`_deliver_batch`), so a refused warning-only digest
    cannot keep another group's critical from being tried.
    """
    failed = False
    window = delivery_window(state, now, quiet_hours, kev)
    groups: dict[frozenset[str], list[dict]] = {}
    targets_by_group: dict[frozenset[str], list] = {}
    for entry in window:
        v = inventory_status(entry) if inventory_status else None
        e = entry if v is None else {**entry, "inventory": v}
        selected, label = routing.select(e, routes, default, enabled_ids)
        targets = [notifier for notifier in notifiers if notifier.id in set(selected)]
        # One line per decision, before any POST: the notifiers this message is routed to and the rule that
        # chose them. No body and no credential ever reaches it.
        LOG.debug("routing: %s -> %s (%s)", _audit_ids(entry), ",".join(selected) or "none", label)
        if not targets:
            LOG.error(
                "routing: %s selects no enabled notifier (%s, ids %s); the message stays pending",
                _audit_ids(entry),
                label,
                ",".join(selected) or "none",
            )
            failed = True
            continue
        key = frozenset(selected)
        if key not in groups:
            groups[key] = []
            targets_by_group[key] = targets
        groups[key].append(entry)
    # Planned for every group first, then posted in the order of the window, not group by group: a group walked to
    # the end before the next one starts would post its warnings ahead of another group's critical advisory.
    position = {id(entry): index for index, entry in enumerate(window)}
    scheduled = [
        (batch, targets_by_group[key])
        for key, group in groups.items()
        for batch in delivery.plan(group, now, digest=digest, quiet=quiet_hours, language=language)
    ]
    scheduled.sort(key=lambda step: position[id(step[0].entries[0])])
    for batch, targets in scheduled:
        # ``failed`` is read as the batch starts: a batch posts to every destination under the state it began in.
        if not _deliver_batch(
            state,
            http,
            now,
            persist,
            batch,
            targets,
            digest=batch.message is not None,
            language=language,
            critical_only=failed,
        ):
            failed = True
    return not failed


def _deliver_batch(
    state: dict,
    http: Http,
    now: int,
    persist: Callable[[], None] | None,
    batch: delivery.Batch,
    targets: Sequence,
    *,
    digest: bool,
    language: str,
    critical_only: bool,
) -> bool:
    """Send one planned batch, destination by destination, and record the outcome per covered entry.

    Each destination receives only the entries that still need it: ``sent_to`` is kept across passes, so a
    digest rebuilt after a partial acknowledgement must not carry an advisory that destination already
    accepted. With digesting on, a destination gets one digest of its own subset; with it off, each of those
    entries is posted as it was rendered.

    ``critical_only`` says the pass had already failed when this batch started (the rule of :func:`deliver`).
    The payload each destination would receive is judged, not the batch or its first entry: a destination whose
    payload carries no critical advisory is skipped, so a batch that is critical for one destination can still
    owe another a digest of warnings alone, and that digest waits for a later pass. A skipped payload is not an
    attempt. An entry that no refused payload covered keeps its attempts, last status and first-attempt time
    as they were found. The flag is read once for the whole batch, never between its destinations, so one
    destination's refusal does not keep the same entries from the destinations behind it.

    An entry whose destinations have all accepted is delivered even when another entry in the batch failed, an
    entry with a refused destination takes one attempt for the pass, and a batch whose entries all park lets the
    pass continue, exactly as a single parked message does. Every refused entry is charged its attempt before
    any parking is attempted, so a full parked queue cannot leave a later covered entry with no attempt or
    status recorded. The result is False when an entry was refused and stays pending, or could not be parked.
    A skipped payload does not make it False: the pass has failed already.
    """
    covered = list(batch.entries)
    statuses: list[int] = []
    failure_status: list[int | None] = [None] * len(covered)
    for notifier in targets:
        need = [index for index, entry in enumerate(covered) if notifier.id not in set(entry.get("sent_to") or ())]
        if not need:
            # Every covered entry has already had this destination; a retry may not send it anything.
            statuses.append(200)
            continue
        sends = (
            [(delivery.digest_message([covered[index] for index in need], language=language), need)]
            if digest
            else [(covered[index], [index]) for index in need]
        )
        for payload, indices in sends:
            if critical_only and not _is_critical(payload):
                continue  # not tried after a failure: the entries it covers are left as found
            for index in indices:
                covered[index].setdefault("first_attempt_at", now)
            try:
                status = notifier.send(payload, http)
            except Exception as exc:  # a broken notifier is a failed attempt, never a crash or a duplicate
                LOG.error("notifier %s raised %s: %s", notifier.id, type(exc).__name__, exc)
                status = 0
            statuses.append(status)
            if 200 <= status < 300:
                for index in indices:
                    entry = covered[index]
                    entry["sent_to"] = sorted(set(entry.get("sent_to") or ()) | {notifier.id})
                if persist is not None:
                    # Persist the acknowledgement now: a shutdown between channels must not resend it.
                    persist()
            else:
                for index in indices:
                    # Keep the worst status seen for the entry, as the single-message path always reported.
                    previous = failure_status[index]
                    failure_status[index] = status if previous is None else max(previous, status)
    delivered = {
        index
        for index, entry in enumerate(covered)
        if all(notifier.id in set(entry.get("sent_to") or ()) for notifier in targets)
    }
    if delivered:
        # No status at all when every payload of the batch was skipped: an entry acknowledged in an earlier pass
        # is completed without a request.
        status_text = "/".join(str(status) for status in statuses) or "-"
        for index in sorted(delivered):
            entry = covered[index]
            accepted = sorted(entry.get("sent_to") or ())
            entry.pop("sent_to", None)
            state["pending"].remove(entry)
            _delivered(state, entry, now, delivered_to=accepted)
            LOG.info(
                "delivered %s %s %s (HTTP %s): %s",
                entry["tag"],
                entry["kind"],
                _audit_ids(entry),
                status_text,
                " ".join(entry["title"].split()),
            )
    # Account for every refused entry before any parking is attempted. A full parked queue must not leave a
    # later covered entry with no attempt recorded: the failed POST covered it just as much as the first one. An
    # entry that is neither delivered nor refused had every payload that would have carried it skipped, or was
    # accepted by some destinations and skipped by the rest: no destination refused it, so it takes no attempt.
    refused = [index for index in range(len(covered)) if index not in delivered and failure_status[index] is not None]
    for index in refused:
        entry = covered[index]
        entry["attempts"] = entry.get("attempts", 0) + 1
        entry["last_status"] = failure_status[index]
    blocked = False
    remaining = []
    for index in refused:
        entry = covered[index]
        status = entry["last_status"]
        if entry["attempts"] >= MAX_DELIVERY_ATTEMPTS or now - entry["first_attempt_at"] > PARK_AFTER:
            if not _park(state, entry, status, now):
                # The entry stays pending exactly as ``_park`` left it; the pass still fails below.
                blocked = True
        else:
            remaining.append((entry, status))
    for entry, status in remaining:
        LOG.error(
            "delivery of %s refused or unreachable (HTTP %s, attempt %d of %d); %d message(s) stay pending",
            _audit_ids(entry),
            status,
            entry["attempts"],
            MAX_DELIVERY_ATTEMPTS,
            len(state["pending"]),
        )
    return not remaining and not blocked


def _exhausted(entry: Mapping) -> bool:
    """Whether a message used all its attempts: it is never posted again and is only waiting to be parked."""
    return entry.get("attempts", 0) >= MAX_DELIVERY_ATTEMPTS


def delivery_window(
    state: dict, now: int, quiet_hours: delivery.QuietHours | None = None, kev: Collection[str] = ()
) -> list[dict]:
    """The queued messages a pass may send now, at most DELIVERY_CAP of them, in the order they are sent.

    Critical messages get a place first; those that name a CVE in ``kev`` go first within a class and in the sending.
    The cap counts neither a held message nor one with no attempt left: both stay queued. ``dry-run`` prints this list.
    """
    window = [
        entry
        for entry in _critical_first(_kev_first(state["pending"], kev))
        if not _exhausted(entry) and not delivery.is_held(now, entry, quiet_hours)
    ][:DELIVERY_CAP]
    return _kev_first(window, kev)


def _park_exhausted(state: dict, now: int) -> bool:
    """Park the messages an earlier pass could not, because the parked list was full; False when any still waits."""
    waiting = [entry for entry in _critical_first(state["pending"]) if _exhausted(entry)]
    for position, entry in enumerate(waiting):
        entry.setdefault("first_attempt_at", now)
        if not _park(state, entry, entry.get("last_status", 0), now):
            # The list is full for the rest as well: one line for all of them, not one each on every pass.
            LOG.error("delivery: %d message(s) with no attempt left wait to be parked", len(waiting) - position)
            return False
    return True


def _park(state: dict, entry: dict, status: int, now: int) -> bool:
    """Move a message that keeps failing out of ``pending``; the operator releases or drops it.

    False when the parked list is full: the message stays pending, so an outage that fails every message can
    never discard an advisory. Only ``--drop-parked`` writes ``dropped``.
    """
    if len(state["parked"]) >= MAX_PARKED:
        LOG.error(
            "delivery: the parked list is full (%d); %s stays pending (HTTP %s); run release-parked or drop-parked",
            MAX_PARKED,
            _audit_ids(entry),
            status,
        )
        return False
    state["pending"].remove(entry)
    entry["parked_at"] = now
    state["parked"].append(entry)
    LOG.error(
        "delivery: parked %s after %d failed attempt(s) since %d (last HTTP %s); run release-parked or drop-parked",
        _audit_ids(entry),
        entry["attempts"],
        entry["first_attempt_at"],
        status,
    )
    return True


#: The fields a released message loses: they describe the failed attempts, not the advisory.
PARKED_ATTEMPT_KEYS = ("attempts", "first_attempt_at", "parked_at")


def _released(entry: dict) -> dict:
    """A parked message as it goes back to the queue: no retry history, so the next pass starts fresh.

    The queue time survives. It is the message's claim on its identifiers, and dropping it would make an
    entry queued before this field existed look newer than a later message that names the same identifier.
    """
    released = {key: value for key, value in entry.items() if key not in PARKED_ATTEMPT_KEYS}
    if "queued_at" not in released:
        for key in ("first_attempt_at", "parked_at"):
            stamp = entry.get(key)
            if isinstance(stamp, int) and not isinstance(stamp, bool) and stamp > 0:
                released |= {"queued_at": stamp, "queued_late": True}
                break
    return released


def manage_parked(store: Store, release: bool, now: int, *, expected: str | None = None) -> int:
    """The operator's decision on the parked messages; sends nothing and needs no secret.

    The caller holds the store's lock, so the read and the write are one transaction. A store that cannot be
    read is logged and reported, never treated as an empty queue: an unreachable database is not a decision.

    The result is an exit status: ``0`` when the decision was applied, ``1`` when it could not be, and ``2`` when
    ``expected`` names a different queue than the one loaded here, in which case nothing was changed. ``expected``
    is the digest of the queue a page showed the operator (the SHA-256 of its :func:`parked_token` values in
    order, 16 hex digits): the web forms pass it, so "release all" and "drop all" act on the messages that were
    listed and not on whatever was parked by the time the form arrived. The command line passes none and acts on
    the whole queue, as it always has.
    """
    try:
        state = store.load()
    except (SourceError, StoreUnavailable) as exc:
        LOG.error("%s", exc)
        return 1
    if state is None:
        LOG.error("no state document in %s; nothing is parked", store)
        return 1
    _ensure_ownership(state)
    parked = state.setdefault("parked", [])
    if expected is not None:
        # Compared against the queue loaded here, which the action below then changes: the check and the write
        # see one queue. The shape is checked first because ``compare_digest`` raises on non-ASCII input.
        shown = hashlib.sha256(
            ",".join(parked_token(entry) for entry in parked if isinstance(entry, dict)).encode("utf-8")
        ).hexdigest()[:16]
        if not re.fullmatch(r"[0-9a-f]{16}", expected) or not hmac.compare_digest(shown, expected):
            LOG.warning("the parked queue is not the one the page offered; it was not changed")
            return 2
    if release:
        state["pending"] = [*map(_released, parked), *state["pending"]]
    else:
        for entry in parked:
            _delivered(state, entry, now, outcome="dropped", delivered_to=entry.get("sent_to") or ())
    state["parked"] = []
    store.save(state)
    LOG.info(
        "%s %d parked message(s): %s",
        "released" if release else "dropped",
        len(parked),
        "; ".join(_audit_ids(entry) for entry in parked) or "none",
    )
    return 0


def parked_token(entry: Mapping) -> str:
    """A stable identity for one parked message, so an old row button cannot act on a different one.

    The position alone is not enough: a page offers "Drop" for the row it rendered, and a release or a second
    tap can move another message into that position before the form is submitted. The token covers the parts
    of the entry an operator saw (its time, identifiers, title and link) and moves with it.
    """
    material = [entry.get("parked_at"), entry.get("ids"), entry.get("title"), entry.get("link")]
    return hashlib.sha256(json.dumps(material, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]


def manage_parked_entry(store: Store, index: int, release: bool, now: int, *, expected: str | None = None) -> bool:
    """The operator's decision on one parked message, by its position in ``state["parked"]``.

    The same effect as :func:`manage_parked` for one entry. False when the state cannot be read, that
    position no longer exists, or ``expected`` names a different message: the page that offered the button
    may be older than the queue, and a stale row must refuse rather than act on whatever message moved into
    it. The caller holds the store's lock, exactly as for the bulk action.
    """
    try:
        state = store.load()
    except (SourceError, StoreUnavailable) as exc:
        LOG.error("%s", exc)
        return False
    if state is None:
        LOG.error("no state document in %s; nothing is parked", store)
        return False
    parked = state.get("parked")
    if not isinstance(parked, list) or not 0 <= index < len(parked):
        LOG.warning("no parked message at position %d; the queue changed since the page was rendered", index)
        return False
    entry = parked[index]
    # The shape is checked before the compare: ``compare_digest`` raises on non-ASCII input, and a token this
    # page never produced cannot name the row.
    if expected is not None and (
        not re.fullmatch(r"[0-9a-f]{16}", expected) or not hmac.compare_digest(parked_token(entry), expected)
    ):
        LOG.warning(
            "the message at parked position %d is not the one the page offered; the queue was not changed",
            index,
        )
        return False
    _ensure_ownership(state)
    parked.pop(index)
    if release:
        state["pending"] = [_released(entry), *state["pending"]]
    else:
        # A partial delivery may already have been accepted by one notifier: the record keeps that fact even
        # though no escalation state may advance for a dropped message.
        _delivered(state, entry, now, outcome="dropped", delivered_to=entry.get("sent_to") or ())
    store.save(state)
    LOG.info(
        "%s parked message at position %d: %s",
        "released" if release else "dropped",
        index,
        _audit_ids(entry),
    )
    return True


def _audit_ids(entry: dict) -> str:
    shown = [_log_id(identifier) for identifier in entry["ids"] if not identifier.startswith("src:")]
    return ",".join(shown[:MAX_SHOWN_IDS]) or "no-id"


def seed(state: dict, items: Sequence[Item], now: int, listed: frozenset[str] = frozenset()) -> list[Item]:
    """First run: everything older than the seed window is recorded as ``backlog``; the rest is returned to be queued.

    A bootstrap reveals history, it never delivers it, so a fresh record says ``backlog`` -- the same outcome an
    old item seen for the first time gets during classification -- and carries no delivery reference. An
    identifier already recorded keeps its first record, including when another source's history names it: the
    first record wins, as it does for every other write to ``seen``. ``listed`` is the KEV catalogue, empty when it
    could not be read (``_unsent``).
    """
    claimed = _claimed(state)
    recent = []
    for item in items:
        # An undated item is unknown, not old: a valid RSS feed may omit dates, and consuming its current
        # advisories as history would silently drop them.
        if item.published is None or now - item.published <= SEED_WINDOW:
            recent.append(item)
            continue
        # Bootstrap history must not take an identifier a queued or parked message owns: that message's
        # delivery is what the operator is owed, and a backlog record here would swallow its event.
        fresh = [identifier for identifier in item.explicit or (f"src:{item.guid}",) if identifier not in claimed]
        reason = f"published {_day(item.published)}, before this source was read for the first time"
        _unsent(state, fresh, item, "backlog", reason, now, listed)
        claimed.update(fresh)
    return recent
