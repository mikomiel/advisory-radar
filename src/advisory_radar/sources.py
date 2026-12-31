"""Built-in source plugins: RSS/Atom, the FreshRSS export, changedetection.io, webhooks, CSAF, CISA KEV and NVD."""

from __future__ import annotations

import hashlib
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace

from . import csaf, feeds, messages, nvd
from .catalogue import SOURCE_SPECS
from .config import _bool_option
from .core import DAY, KEV_SWEEP_DAYS, Item, _cap, _host, dsa_id, extract_ids, passes_filter, stored_text_keys
from .http import Http, header, json_text, parse_json
from .kev import KEV_ROW_FIELDS
from .plugins import Source, SourceWindow
from .state import SourceError
from .watchlist import Policy


def _english(key: str, **fields: str) -> str:
    """The catalogue words of ``key`` in English, which is how an item holds the words the service wrote.

    ``title`` and ``summary`` are read for matching and shown in the web UI, so they hold one language. The item
    (or the stored inbox entry) also names the key, and the notification is written from that in the configured
    language: see ``core.item_headline``.
    """
    return messages.text(messages.DEFAULT_LANGUAGE, key, **fields)


def _url_digest(url: str) -> str:
    """A stable, non-reversible name for a feed URL.

    The URL is configuration, and configuration may carry a credential -- ``?token=${FEED_TOKEN}`` is expanded
    before the source is built. Writing the URL into the state document would put that credential into
    ``state.json`` and into the state API; the digest answers the only question the validators ask, which is
    whether this is still the same feed.
    """
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _items(export: feeds.FeedExport) -> tuple[Item, ...]:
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
    return tuple(items)


class RssSource:
    """Any feed URL: RSS 2.0, Atom, RSS 1.0 (RDF), JSON Feed, or a page that advertises one.

    The format is sniffed from the document rather than configured, so an existing ``rss`` source gains a
    format without a new key. The publisher's ``ETag``/``Last-Modified`` are kept per source, so an unchanged
    feed answers ``304`` - the common case for a feed polled every 15 minutes, and the one that keeps a free
    publisher's bandwidth ours rather than theirs.
    """

    kind = "feed"

    def __init__(self, source_id: str, url: str, *, follow_next_url: object = False) -> None:
        self.id = source_id
        self.url = url
        #: Follow a JSON Feed's ``next_url`` within the same origin, bounded and until a trusted overlap.
        self.follow_next_url = _bool_option(follow_next_url, f"{source_id}: follow_next_url")
        #: Validators from this window, stored only by ``commit`` once the pipeline captured the candidates.
        self._store: dict[str, str] | None = None
        #: Raw guids of a complete paginated window, committed beside the validators as the trusted overlap
        #: baseline. It survives a 304 (where the pipeline's window list is replaced by an empty export) and is
        #: not advanced by an incomplete walk, so the next poll retries the missing pages.
        self._window: list[str] | None = None

    def _trusted_guids(self, state: dict, stored: object, same_feed: bool) -> frozenset[str]:
        if stored is None:
            return frozenset()  # a policy reset cleared the baseline; state["windows"] is stale then
        if not isinstance(stored, dict) or not same_feed:
            return frozenset()  # repointed URL or damaged record: another feed's guids must not stop this walk
        window = stored.get("window")
        if isinstance(window, list):
            return frozenset(guid for guid in window if isinstance(guid, str))
        # A validators-only record from before follow_next_url was enabled may use the stored previous window
        # once; the 304 path persists it into the feed record so a later scope reset cannot revive it.
        windows = state.get("windows")
        previous = windows.get(self.id) if isinstance(windows, dict) else None
        if not isinstance(previous, list):
            return frozenset()
        prefix = f"{self.id}:"
        return frozenset(
            guid[len(prefix) :] if guid.startswith(prefix) else guid for guid in previous if isinstance(guid, str)
        )

    def fetch(self, http: Http, state: dict) -> SourceWindow:
        self._store = None
        self._window = None
        digest = _url_digest(self.url)
        stored = state.get("feeds", {}).get(self.id)
        same_feed = isinstance(stored, dict) and stored.get("url_digest") == digest
        validators: dict[str, str] = {}
        # The validators belong to the URL that issued them. An operator may repoint a source id at another
        # feed, and an ``ETag`` is unique per resource, not per repository: sending the old one to the new URL
        # can earn a legitimate ``304`` for a feed that was never read, which silently drops its advisories.
        if same_feed:
            if isinstance(stored.get("etag"), str):
                validators["If-None-Match"] = stored["etag"]
            if isinstance(stored.get("last_modified"), str):
                validators["If-Modified-Since"] = stored["last_modified"]
        problems: tuple[str, ...] = ()
        if self.follow_next_url:
            trusted = self._trusted_guids(state, stored, same_feed)
            export, fresh, problems = feeds.fetch_any_pages(
                http, self.url, validators, follow_next=True, trusted_guids=trusted
            )
            if fresh is None:
                if same_feed and not isinstance(stored.get("window"), list) and trusted:
                    self._window = sorted(trusted)  # first opt-in poll answered 304; keep the fallback baseline
            # The first read after ``accept-gap`` sets the baseline even when the walk was cut short: the old one
            # is gone, and without a new one a long feed would stop at the same limit on every pass.
            elif (not problems and not export.truncated) or (
                self.id in state.get("accepted_gaps", {}) and self.id not in state.get("windows", {})
            ):
                self._window = [entry.guid for entry in export.items]
        else:
            export, fresh = feeds.fetch_any(http, self.url, validators)
        # ``None`` is a 304: keep what is stored. ``{}`` is a 200 that issued no validator -- including a page
        # whose autodiscovery hop found the feed, because that validator describes the feed, not the page the
        # next poll requests. Both are held until ``commit``; see there for why the empty answer must clear.
        self._store = fresh
        return SourceWindow(self.id, _items(export), export.truncated, _host(self.url), problems)

    def commit(self, state: dict) -> None:
        """Advance the stored validators only once the pipeline has captured this window's candidates.

        The same rule the changedetection cursor follows: arming the ``304`` fast path before the work is
        durable would make an unchanged feed return an empty window for advisories that were never queued.
        The pagination overlap baseline follows the same rule and stays intact across a 304.
        """
        fresh, self._store = self._store, None
        pending_window, self._window = self._window, None
        if fresh is None:
            # A 304 carries no validators and must not forget them. When a validators-only old record had no
            # pagination window yet, persist the fallback baseline beside them now.
            feeds_state = state.get("feeds")
            if pending_window is not None and isinstance(feeds_state, dict):
                current = feeds_state.get(self.id)
                if isinstance(current, dict):
                    feeds_state[self.id] = {**current, "window": pending_window}
            return
        feeds_state = state.get("feeds")
        feeds_state = feeds_state if isinstance(feeds_state, dict) else {}
        digest = _url_digest(self.url)
        existing = feeds_state.get(self.id)
        existing = existing if isinstance(existing, dict) and existing.get("url_digest") == digest else {}
        window = pending_window
        if window is None and self.follow_next_url:
            window = existing.get("window") if isinstance(existing.get("window"), list) else None
        record: dict = {}
        if fresh:
            record = {"url_digest": digest, **fresh}
        if isinstance(window, list):
            record.setdefault("url_digest", digest)
            record["window"] = window
        if record:
            state.setdefault("feeds", {})[self.id] = record
        elif feeds_state:
            # A 200 without validators replaces the stored ones with nothing: keeping them would send a stale
            # If-None-Match for a feed that has stopped offering one. An autodiscovered page is the important
            # case: the stored validator belonged to the feed the URL used to answer directly, and the page
            # would answer 304 for a feed whose changes are now behind the hop -- hiding every later advisory.
            feeds_state.pop(self.id, None)


class FreshRssSource:
    """A FreshRSS shared query exported as GReader JSON (``f=greader``)."""

    kind = "feed"

    def __init__(self, source_id: str, base_url: str, token: str, user: str = "admin") -> None:
        self.id = source_id
        self.base_url = base_url
        self.token = token
        self.user = user

    def fetch(self, http: Http, state: dict) -> SourceWindow:
        export = feeds.fetch_feed(http, self.base_url, self.token, self.user)
        return SourceWindow(self.id, _items(export), export.truncated, _host(self.base_url))


class ChangedetectionSource:
    """Poll a changedetection.io instance: one item per watch whose ``last_changed`` moved.

    API: ``GET {url}/api/v1/watch`` with header ``x-api-key`` (docs/api_v1). The
    response maps uuid -> watch object. Seen ``last_changed`` values live in
    ``state["changedetection"][id]``.
    """

    kind = "changedetection"

    def __init__(self, source_id: str, url: str, api_key: str, tag: str | None = None) -> None:
        self.id = source_id
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.tag = tag

    def fetch(self, http: Http, state: dict) -> SourceWindow:
        query = f"?{urllib.parse.urlencode({'tag': self.tag})}" if self.tag else ""
        status, _, body = http("GET", f"{self.url}/api/v1/watch{query}", {"x-api-key": self.api_key}, None)
        if status != 200:
            raise RuntimeError(
                f"changedetection.io answered HTTP {status}" if status else "changedetection.io is unreachable"
            )
        text = json_text(body)
        if text is None:
            raise RuntimeError("changedetection.io response is not valid UTF-8")
        document = parse_json(text)
        watches = document if isinstance(document, dict) else None
        if watches is None:
            raise RuntimeError("changedetection.io response is not a watch map")
        seen = state.get("changedetection", {}).get(self.id, {})
        # Cursors are *not* advanced here: a fetch whose candidates never reach pending/carry would lose them.
        pending_cursors: dict[str, int] = {}
        items: list[Item] = []
        for uuid, watch in watches.items():
            if not isinstance(watch, dict) or not isinstance(uuid, str):
                continue
            if watch.get("paused") or watch.get("notification_muted"):
                continue
            changed = watch.get("last_changed")
            if not isinstance(changed, (int, float)) or isinstance(changed, bool):
                continue
            changed = int(changed)
            if seen.get(uuid, 0) >= changed:
                continue
            pending_cursors[uuid] = changed
            title = str(watch.get("title") or watch.get("page_title") or uuid)
            link = str(watch.get("link") or watch.get("url") or "")
            fields = {"changed": str(changed)}
            summary = _english("item.summary.page_changed", **fields)
            explicit = extract_ids(title, summary, link)
            items.append(
                Item(
                    f"cd:{uuid}:{changed}",
                    f"{title} — changedetection.io",
                    link,
                    summary,
                    changed,
                    explicit,
                    title,
                    link,
                    summary_key="item.summary.page_changed",
                    text_fields=tuple(fields.items()),
                )
            )
        self._pending_cursors = pending_cursors
        return SourceWindow(self.id, tuple(items), False, _host(self.url))

    def commit(self, state: dict) -> None:
        """Advance the cursors only once the pipeline has captured this window's candidates."""
        cursors = getattr(self, "_pending_cursors", None)
        if not cursors:
            return
        state.setdefault("changedetection", {}).setdefault(self.id, {}).update(cursors)
        self._pending_cursors = {}


def _csaf_directory(url: object) -> str:
    """The provider directory URL with a trailing slash, or ``ValueError`` naming what is wrong with it.

    Every document is requested as this URL plus a path from ``changes.csv`` and is shown to the reader as the
    provenance of an alert, so a URL that carries a credential of its own (user information, a query, a fragment)
    is refused here rather than printed later. A message never repeats the URL: a rejected one may be a credential.
    """
    if not isinstance(url, str) or not url.isascii() or any(char.isspace() or not char.isprintable() for char in url):
        raise ValueError("csaf source: url must be a plain ASCII web address")
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError:
        raise ValueError("csaf source: url is not a valid web address") from None
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError("csaf source: url must be an http or https address with a host")
    if "@" in parts.netloc:
        raise ValueError("csaf source: url must not carry a user name or password")
    if "?" in url or "#" in url:
        raise ValueError("csaf source: url must not carry a query or a fragment")
    return url if url.endswith("/") else url + "/"


@dataclass(frozen=True)
class _Cursor:
    """How far a directory's ``changes.csv`` has been read: a second, and the rows read within that very second.

    A provider can list a score of documents within one second, so the second alone cannot say whether a row dated
    within it was read. The rows read in that second travel with it, each as its listing (``csaf.Row.listing``: the
    path, and the fraction of the second when the index is finer than one): a row is unread when its second is
    later than the cursor's, or is the cursor's and its listing is not among them. That is also what reads a row
    that is listed late inside a second already read, at whatever fraction, which a bare second would skip for good,
    and a document revised and listed again within the second it was read in, which only the fraction tells apart.
    The second stays a whole number of epoch seconds, as the state has always held it.
    """

    release: int
    at: frozenset[str]

    def is_new(self, row: csaf.Row) -> bool:
        return row.release > self.release or (row.release == self.release and row.listing not in self.at)

    def advance(self, passed: Sequence[csaf.Row]) -> _Cursor:
        """The cursor after ``passed``: the first unread rows in index order, so the newest of them is the last."""
        if not passed:
            return self
        release = max(self.release, passed[-1].release)
        kept = self.at if release == self.release else frozenset()
        return _Cursor(release, kept | {row.listing for row in passed if row.release == release})


def _shaped(value: object, **kinds: type) -> bool:
    """Whether ``value`` is a dict holding every named key as the named type (a bool is never an int)."""
    return isinstance(value, dict) and all(
        isinstance(value.get(key), kind) and not (kind is int and isinstance(value.get(key), bool))
        for key, kind in kinds.items()
    )


def _strong_etag(value: object) -> str:
    """Return ``value`` stripped when it is a strong ETag, else empty string."""
    if not isinstance(value, str):
        return ""
    stripped = value.strip()
    if not stripped or stripped.startswith(("W/", "w/")):
        return ""
    return stripped


@dataclass(frozen=True)
class _Stored:
    """What ``state["csaf"][id]`` holds that is still valid for this source: every field is checked, none trusted."""

    cursor: _Cursor | None = None
    #: The one document being retried: its listing (``csaf.Row.listing``, stored as ``path``), the second the index
    #: lists it at, and how many reads of it failed. A revision listed again is a new listing, with attempts of its own.
    retry: tuple[str, int, int] | None = None
    #: Documents given up on, by path: ``{"release": int, "since": int, "reason": str}``.
    given_up: dict[str, dict] = field(default_factory=dict)
    etag: str = ""
    caught_up: bool = False


class CsafSource:
    """A vendor's CSAF 2.0 provider directory, read through its ``changes.csv``: one item per new or revised advisory.

    The index says which documents changed and when; the source reads the ones its cursor has not passed, oldest
    first, at most ``csaf.MAX_DOCUMENTS`` and for at most ``csaf.PASS_SECONDS`` a pass (the first document is always
    read), validates each against the CSAF 2.0 schema (``csaf.parse_document``) and turns what the vendor states into
    an item. The item says whose words they are and that they are not a check of anything the reader runs: this
    source compares no version, and a ``known_not_affected`` statement can neither raise an alert nor take the
    identity of one that another source raises (``csaf.concerned_cves``).

    A failure is never an empty window, and neither is falling behind. An index that cannot be read raises, so the
    pass records the source as failed and keeps its cursor. A document that cannot be read or validated stops the
    pass at that document for ``csaf.MAX_ATTEMPTS`` reads, so a transient fault does not skip it; then it is given
    up, the pass goes on past it, and the window reports it in ``problems`` until a newer revision of it replaces
    the report or ``csaf.PROBLEM_RETENTION`` ends. Documents read before the failure are delivered in the same
    window. Rows the pass did not reach are read next time, and once the oldest of them was listed more than
    ``csaf.LAG_LIMIT`` ago the window says so in ``problems`` too, which turns the source red and keeps it red
    until it has caught up.

    State, under ``state["csaf"][id]``: the cursor, whether the previous pass caught up, the strong index ``etag``,
    the one document being retried, and the documents given up on, all written by ``commit`` and keyed by a digest of
    the directory URL (which is configuration and may be private). Conditional ``If-None-Match`` requests are sent
    only when a cursor exists, the source is caught up with no retry pending, and a strong ETag was stored.
    """

    kind = "csaf"

    def __init__(
        self,
        source_id: str,
        url: str,
        *,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.id = source_id
        self.base = _csaf_directory(url)
        self._digest = _url_digest(self.base)
        self._clock = clock
        self._monotonic = monotonic
        #: The record ``commit`` stores. Set by a successful ``fetch`` and cleared by every one, so a fetch that
        #: raises cannot leave an earlier window's record behind for the pipeline's next ``commit`` to store.
        self._pending: dict | None = None

    def fetch(self, http: Http, state: dict) -> SourceWindow:
        self._pending = None
        started = self._monotonic()
        now = int(self._clock())
        stored = self._stored(state, now)
        # Send If-None-Match only with a strong ETag when caught up and not retrying: Last-Modified-only or weak
        # ETags can miss same-second fractional revisions, and a 304 must never stall backlog draining.
        conditional = stored.etag if stored.cursor is not None and stored.caught_up and stored.retry is None else ""
        rows, fresh_etag = self._index(http, now, conditional)
        given_up = dict(stored.given_up)
        items: list[Item] = []
        retry: dict | None = None
        retrying = ""
        waiting: list[csaf.Row] = []
        if rows is None:
            if stored.cursor is None:
                raise csaf.CsafError("changes.csv: HTTP 304")
            cursor = stored.cursor
            etag = stored.etag
        else:
            cursor = stored.cursor
            if cursor is None:
                # A new source starts from the newest documents: the older ones are history, and a directory lists
                # tens of thousands of them. Rows before the newest few are passed without being read.
                cursor = _Cursor(0, frozenset()).advance(rows[: max(0, len(rows) - csaf.START_DOCUMENTS)])
            passed: list[csaf.Row] = []
            unread = [row for row in rows if cursor.is_new(row)]
            for number, row in enumerate(unread[: csaf.MAX_DOCUMENTS]):
                if number and self._monotonic() - started >= csaf.PASS_SECONDS:
                    break  # out of time: the rest is read next pass, and the first document of a pass is always read
                given_up.pop(row.path, None)  # a newer revision replaces what was reported about the older one
                try:
                    document = self._document(http, row)
                except csaf.CsafError as exc:
                    same = stored.retry is not None and stored.retry[:2] == (row.listing, row.release)
                    attempt = stored.retry[2] + 1 if same and stored.retry else 1
                    if attempt < csaf.MAX_ATTEMPTS:
                        # Stop here and read this document again next pass: going on would move the cursor past it.
                        retry = {"path": row.listing, "release": row.release, "n": attempt}
                        retrying = f"{row.path}: {exc} (attempt {attempt} of {csaf.MAX_ATTEMPTS})"
                        break
                    given_up[row.path] = {"release": row.release, "since": now, "reason": str(exc)}
                    passed.append(row)
                    continue
                passed.append(row)
                item = _csaf_item(document, self.base + row.path)
                if item is not None:
                    items.append(item)
            cursor = cursor.advance(passed)
            # What this pass did not reach, oldest first. A source is behind when the oldest of it has waited too long.
            waiting = unread[len(passed) :]
            etag = fresh_etag
        newest = sorted(given_up.items(), key=lambda entry: (-entry[1]["release"], entry[0]))
        record: dict = {
            "dir": self._digest,
            "release": cursor.release,
            "at": sorted(cursor.at),
            "caught_up": not waiting and retry is None,
        }
        if etag:
            record["etag"] = etag
        if retry is not None:
            record["retry"] = retry
        if newest:
            record["given_up"] = dict(newest[: csaf.MAX_KEPT_PROBLEMS])
        self._pending = record
        problems = []
        if waiting and now - waiting[0].release > csaf.LAG_LIMIT:
            age = _ago(now - waiting[0].release)
            problems.append(f"behind: {len(waiting)} listed document(s) not read yet, the oldest listed {age} ago")
        if retrying:
            problems.append(retrying)
        problems += [
            f"{path}: {entry['reason']} (given up after {csaf.MAX_ATTEMPTS} attempt(s))"
            for path, entry in newest[: csaf.MAX_LISTED_PROBLEMS]
        ]
        if len(newest) > csaf.MAX_LISTED_PROBLEMS:
            problems.append(f"{len(newest) - csaf.MAX_LISTED_PROBLEMS} more document(s) given up")
        return SourceWindow(self.id, tuple(items), False, _host(self.base), tuple(problems))

    def commit(self, state: dict) -> None:
        """Store the cursor and the failure record once the pipeline has captured this window's candidates.

        The same rule the other cursors follow: moving the cursor before the items are durable would pass
        advisories that were never queued, and they would never be read again.
        """
        record, self._pending = self._pending, None
        if record is None:
            return  # the fetch failed: the stored cursor stays where it was
        group = state.get("csaf")
        if not isinstance(group, dict):
            group = state["csaf"] = {}
        group[self.id] = record

    def _index(self, http: Http, now: int, etag: str = "") -> tuple[tuple[csaf.Row, ...] | None, str]:
        headers = {"Accept": "text/csv, */*;q=0.1"}
        if etag:
            headers["If-None-Match"] = etag
        status, response_headers, raw = http("GET", self.base + "changes.csv", headers, None)
        if status == 304 and etag:
            return None, ""
        if status != 200:
            raise csaf.CsafError("changes.csv: unreachable" if status == 0 else f"changes.csv: HTTP {status}")
        return csaf.parse_index(raw, now), _strong_etag(header(response_headers, "ETag"))

    def _document(self, http: Http, row: csaf.Row) -> csaf.Document:
        status, _, raw = http("GET", self.base + row.path, {"Accept": "application/json"}, None)
        if status != 200:
            raise csaf.CsafError("unreachable" if status == 0 else f"HTTP {status}")
        return csaf.parse_document(raw)

    def _stored(self, state: dict, now: int) -> _Stored:
        """The stored record for this source and directory, field by field; anything damaged counts as absent.

        A record that names another directory is dropped whole: its cursor describes another index. A cursor dated
        beyond the clock (a damaged file, or a clock that was wrong) would hide every later row, so it is dropped
        too and the source starts over from the newest documents.
        """
        group = state.get("csaf")
        record = group.get(self.id) if isinstance(group, dict) else None
        if not (_shaped(record, dir=str) and record["dir"] == self._digest):
            return _Stored()
        cursor = None
        release, at = record.get("release"), record.get("at")
        if isinstance(release, int) and not isinstance(release, bool) and 0 <= release <= now + csaf.FUTURE_SLACK:
            paths = frozenset(path for path in at if isinstance(path, str)) if isinstance(at, list) else frozenset()
            cursor = _Cursor(release, paths)
        retry = record.get("retry")
        retrying = (
            (retry["path"], retry["release"], retry["n"]) if _shaped(retry, path=str, release=int, n=int) else None
        )
        given_up: dict[str, dict] = {}
        stored = record.get("given_up")
        for path, entry in (stored if isinstance(stored, dict) else {}).items():
            if not (isinstance(path, str) and len(path) <= csaf.MAX_PATH_CHARS):
                continue
            if (
                _shaped(entry, release=int, since=int, reason=str)
                and -csaf.FUTURE_SLACK < now - entry["since"] < csaf.PROBLEM_RETENTION
            ):
                given_up[path] = {"release": entry["release"], "since": entry["since"], "reason": entry["reason"][:300]}
        etag = _strong_etag(record.get("etag"))
        caught_up = record.get("caught_up") is True
        return _Stored(cursor, retrying, given_up, etag, caught_up)


def _ago(seconds: int) -> str:
    """A span as one number an operator reads at a glance: hours up to two days, then days."""
    hours = seconds // 3600
    return f"{hours} h" if hours < 48 else f"{hours // 24} d"


def _csaf_item(document: csaf.Document, url: str) -> Item | None:
    """The item for a document that makes a statement other than "not affected", else None.

    The guid is the document's identity and the digest of its statements, so a revision that says something else
    is a new item and a file that is rewritten to say the same is never one twice. The vendor's version number
    cannot be the revision here: the first provider writes the same one into every document it has. ``explicit``
    claims only the vulnerabilities the document concerns: the alert pipeline dedupes by claimed identifier across
    sources, so a claim made on a not-affected vulnerability would silently drop another source's alert for it. The
    item is dated by when the vendor last changed the document, so an old advisory that is written again is history
    and not news. The words are the service's, in the catalogue (``item.summary.csaf``), and the statements in them
    are the vendor's.
    """
    cves = csaf.concerned_cves(document)
    if not cves:
        return None
    fields = {"version": document.version, "id": document.id, "statements": csaf.statements_text(document)}
    return Item(
        f"{document.id}@{document.revision}",
        document.title,
        document.url or url,
        _english("item.summary.csaf", **fields),
        document.release,
        cves,
        document.publisher,
        url,
        summary_key="item.summary.csaf",
        text_fields=tuple(fields.items()),
    )


class WebhookSource:
    """Items pushed to ``POST /webhooks/<id>`` land in ``state["webhook_inbox"][id]``; this source reads them."""

    kind = "webhook"

    def __init__(self, source_id: str) -> None:
        self.id = source_id

    def fetch(self, http: Http, state: dict) -> SourceWindow:
        def identities(entry: dict) -> tuple[str, ...]:
            """The validated structured ids first, then the ones the entry's own text names: one union."""
            stored = entry.get("explicit_ids")
            structured = (str(value) for value in stored if isinstance(value, str)) if isinstance(stored, list) else ()
            prose = extract_ids(str(entry.get("title", "")), str(entry.get("summary", "")), str(entry.get("link", "")))
            return tuple(dict.fromkeys((*structured, *prose)))

        inbox = state.get("webhook_inbox", {}).get(self.id, [])
        items = tuple(
            Item(
                str(entry.get("guid", "")),
                str(entry.get("title", "")),
                str(entry.get("link", "")),
                str(entry.get("summary", "")),
                entry.get("published") if isinstance(entry.get("published"), int) else None,
                identities(entry),
                str(entry.get("source_title", "")),
                str(entry.get("source_url", "")),
                **stored_text_keys(entry),
            )
            for entry in inbox
            if isinstance(entry, dict)
        )
        return SourceWindow(self.id, items, False, "")


@dataclass(frozen=True)
class KevReading:
    """What one read of the KEV catalogue gave (``kev.load_kev``), and the scope and day it is judged by."""

    policy: Policy
    today: int
    cves: frozenset[str] = frozenset()
    known: bool = False
    added: Mapping[str, int] = field(default_factory=dict)
    rows: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    #: CVEs another part of the pass still owes a message when they enter KEV (the Adobe Commerce follow-up).
    covered: frozenset[str] = frozenset()
    #: CVEs that such a follow-up has reported as listed.
    told: frozenset[str] = frozenset()
    #: A read outside a pass: show the rows in scope of the last ``KEV_SWEEP_DAYS`` instead of starting a cursor.
    probe: bool = False


#: A row may appear this many days after its ``dateAdded`` and still count as new.
KEV_LATE_DAYS = 7
KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
KEV_UNNAMED = "the row lacks a vendor, product or vulnerability name"
KEV_OFF = "off: the watchlist has no products to match the KEV catalogue with; add one on /watchlist"


class KevSource:
    """The rows that are new in the CISA KEV catalogue and name a watched product.

    It sends no request: the pass has read the catalogue already and hands it over in ``reading`` before ``fetch``.

    State, under ``state["kev"][id]``: ``day``, the day of the last read, and ``known``, the CVEs the catalogue then
    listed with a ``dateAdded`` of at most ``KEV_LATE_DAYS`` before it. A row is new when it is not older than that and
    not in ``known``, so a gap between two reads loses nothing. A row out of scope becomes known like any other, so a
    product added later does not bring it back. ``covered``, absent when empty, holds the new rows left to an Adobe
    Commerce follow-up. Being owed is not being told: such a row is an item, whatever its age, once no follow-up is owed
    for it and none has named it. It does not wait for one longer than ``KEV_LATE_DAYS`` before it gets too old, so a
    bulletin list that stays unreadable or refused does not lose it. The first read only records the cursor: its rows
    are never items, and their ids stay free for a vendor advisory. The rows an Adobe follow-up owes at that read are
    the exception: they are held in ``covered`` like later ones. No row older than ``KEV_SWEEP_DAYS`` is
    read. One that was read in time and then waited for room in the queue is reported however long that took.

    A row without its names cannot be judged. It is a problem in each read, until it has them or is no longer recent.
    One that the first read listed is known all the same: with its names it would have been no item either.
    """

    kind = "kev"

    def __init__(self, source_id: str) -> None:
        self.id = source_id
        self.reading: KevReading | None = None
        self._cursor: dict | None = None

    def fetch(self, http: Http, state: dict) -> SourceWindow:
        self._cursor = None
        reading = self.reading
        if reading is None:
            raise SourceError("the KEV catalogue was not read")
        if not reading.policy.products:
            self._cursor = {}  # forgotten, so that the first read with products is a first read again
            return SourceWindow(self.id, (), False, _host(KEV_PAGE), off=KEV_OFF)
        if not reading.known:
            raise SourceError("the KEV catalogue could not be read; its new rows are reported once it can be")
        problems: list[str] = []
        oldest = reading.today - KEV_SWEEP_DAYS
        undated = reading.cves - reading.added.keys()
        stored = _known_cursor(state, "kev", self.id, "day")
        held = stored[2] if stored is not None else frozenset()
        if stored is not None:
            # A clock that stepped back must not hide rows until it has caught up, hence the smaller of the two.
            last, known = min(stored[0], reading.today), stored[1]
            floor = max(oldest, last - KEV_LATE_DAYS)
            if last < oldest:
                problems.append(
                    f"not read for {reading.today - last} days: rows older than {KEV_SWEEP_DAYS} days skipped"
                )
        else:
            floor = oldest
            known = frozenset() if reading.probe else (reading.added.keys() | undated) - reading.covered
        if undated:
            problems.append(f"{len(undated)} row(s) carry no usable dateAdded, so a new one among them is not reported")
        items: list[Item] = []
        current = {cve for cve, day in reading.added.items() if day >= reading.today - KEV_LATE_DAYS}
        unread: set[str] = set()
        left = set(held & undated)
        for cve, day in sorted(reading.added.items(), key=lambda pair: (pair[1], pair[0])):
            if day < oldest or cve in reading.told:
                continue
            new = cve in held or (day >= floor and cve not in known)
            if not new and cve not in current:
                continue
            row = reading.rows.get(cve, {})
            item = self._item(cve, day, row)
            in_scope = passes_filter(item, reading.policy)
            measured = in_scope or all(row.get(key, "").strip() for key in KEV_ROW_FIELDS[:3])
            if not new:
                if not measured:
                    problems.append(f"{cve}: {KEV_UNNAMED}")
            elif cve in reading.covered and day > oldest + KEV_LATE_DAYS:
                if in_scope or not measured:
                    left.add(cve)
            elif in_scope:
                items.append(item)
            elif not measured:
                # Out of scope is a measurement, and a row without its names was not measured: it stays unknown.
                unread.add(cve)
                if cve in held:
                    left.add(cve)  # still owed when it is too old to count as new
                problems.append(f"{cve}: {KEV_UNNAMED}")
        self._cursor = {"day": reading.today, "known": sorted((current - unread) | (known & undated))}
        if left:
            self._cursor["covered"] = sorted(left)
        return SourceWindow(self.id, tuple(items), False, _host(KEV_PAGE), tuple(problems))

    @staticmethod
    def _item(cve: str, day: int, row: Mapping[str, str]) -> Item:
        vendor, product, name, description, action = (row.get(key, "").strip() for key in KEV_ROW_FIELDS)
        return Item(
            cve,
            ": ".join(part for part in (f"{vendor} {product}".strip(), name) if part) or cve,
            f"https://www.cve.org/CVERecord?id={cve}",
            f"{description} {action}".strip(),
            day * DAY,
            (cve,),
            "CISA KEV",
            KEV_PAGE,
            title_only=True,
        )

    def commit(self, state: dict) -> None:
        """Advance the cursor only once the pipeline has captured this window's items, as the other sources do."""
        _commit_cursor(state, "kev", self.id, self._cursor)
        self._cursor = None


@dataclass(frozen=True)
class NvdReading:
    """What an ``nvd_recent`` source reads with: the scope, the time and the paced request (``core.Intel.nvd``)."""

    policy: Policy
    now: int
    ask: nvd.Ask
    #: A read outside a pass: show the matches of the last ``NVD_WINDOW`` instead of starting a cursor.
    probe: bool = False


#: Every read goes back this far behind the last one. The API filters on the time NVD added a CVE, so this covers a
#: record that shows up late in the answers, a clock that is off, and one whose ``affected`` data comes after it.
NVD_OVERLAP = DAY
#: The most one read covers, the overlap included: a page or two, which fits in the smallest pass budget. A longer gap
#: is caught up over several passes. The API allows 120 days. A read outside a pass covers this much too.
NVD_WINDOW = 3 * DAY
NVD_DETAIL = "https://nvd.nist.gov/vuln/detail/"
NVD_OFF = "off: the watchlist has no products to match new NVD records with; add one on /watchlist"


class NvdRecentSource:
    """The CVEs newly published in the NVD whose ``affected`` data names a watched product.

    State, under ``state["nvd_recent"][id]``: ``until``, the time up to which NVD was read, and ``known``, the CVEs of
    the last ``NVD_OVERLAP`` before it that were judged, in scope or not. A read starts ``NVD_OVERLAP`` before
    ``until`` and skips what is known, so a product added later brings nothing back. A CVE for which NVD names no
    product yet is not known: it is read again until it leaves the overlap, and is then reported as a problem. The
    first read only records the cursor, and leaves the ids free for a vendor advisory.
    """

    kind = "nvd_recent"

    def __init__(self, source_id: str) -> None:
        self.id = source_id
        self.reading: NvdReading | None = None
        self._cursor: dict | None = None

    def fetch(self, http: Http, state: dict) -> SourceWindow:
        self._cursor = None
        reading = self.reading
        if reading is None:
            raise SourceError("the NVD request was not set up")
        if not reading.policy.products:
            self._cursor = {}  # forgotten, so that the first read with products is a first read again
            return SourceWindow(self.id, (), False, _host(NVD_DETAIL), off=NVD_OFF)
        now = reading.now
        stored = _known_cursor(state, "nvd_recent", self.id, "until")
        last, known = (stored[0], stored[1]) if stored else (now, frozenset())
        if last > now:
            # The clock was ahead at the last read and has been set back. What was published since the clock went wrong
            # was read too early, so go back as far as one read can.
            last = now - NVD_WINDOW + NVD_OVERLAP
        start = last - (NVD_WINDOW if reading.probe else NVD_OVERLAP)
        end = min(now, start + NVD_WINDOW)
        records, unusable = nvd.read_published(reading.ask, start, end)
        items: list[Item] = []
        judged: list[str] = []
        unnamed: list[str] = []
        first = stored is None and not reading.probe
        for record in records:
            again = record.published >= end - NVD_OVERLAP  # the next read lists it once more
            if again and (record.named or first) and not record.rejected:
                judged.append(record.cve)
            if first or record.rejected or record.cve in known:
                continue
            if record.named:
                items += _nvd_items(record, reading.policy)
            elif not again:
                unnamed.append(record.cve)
        problems: list[str] = []
        if end < now:
            problems.append(f"behind: read up to {time.strftime('%Y-%m-%d %H:%M', time.gmtime(end))} UTC only")
        # Such a row stays in the overlap for a day and has no id to remember it by, so only more of them is news: a
        # source with a problem ignores its interval, and would ask for the same megabytes on every pass. A record
        # that never gets a product name costs one such early read: it leaves the overlap once.
        if unusable > _number_of_unusable(state, self.id):
            problems.append(f"{unusable} record(s) without a usable CVE id or date were not read")
        if unnamed:
            shown = ", ".join(unnamed[:5]) + (", ..." if len(unnamed) > 5 else "")
            problems.append(f"NVD named no product for {len(unnamed)} CVE(s) within a day, so not matched: {shown}")
        self._cursor = {"until": end, "known": sorted(judged), **({"unusable": unusable} if unusable else {})}
        return SourceWindow(self.id, tuple(items), False, _host(NVD_DETAIL), tuple(problems))

    def commit(self, state: dict) -> None:
        """Advance the cursor only once the pipeline has captured this window's items, as the other sources do."""
        _commit_cursor(state, "nvd_recent", self.id, self._cursor)
        self._cursor = None


def _number_of_unusable(state: dict, source_id: str) -> int:
    count = ((state.get("nvd_recent") or {}).get(source_id) or {}).get("unusable", 0)
    return count if type(count) is int else 0


def _nvd_items(record: nvd.Record, policy: Policy) -> list[Item]:
    """The item of a CVE, or none when no product it affects is in scope.

    Each affected product is judged on its own, so an excluded one does not hide a watched one of the same CVE.
    """
    item = Item(
        record.cve,
        "",
        NVD_DETAIL + record.cve,
        record.description,
        record.published,
        (record.cve,),
        "NVD",
        "https://nvd.nist.gov/",
    )
    scoped = [(title, names) for title, names in record.affected if passes_filter(replace(item, names=names), policy)]
    if not scoped:
        return []
    title = _cap(scoped[0][0], 100) + (f": {_cap(record.description, 120)}" if record.description else "")
    return [replace(item, title=title, names="\n".join(names for _, names in scoped))]


def _known_cursor(
    state: dict, group: str, source_id: str, at: str
) -> tuple[int, frozenset[str], frozenset[str]] | None:
    """The stored (last read, known CVEs, covered CVEs) of a catalogue source, or None before its first read.

    Only a ``kev`` source stores covered CVEs: the rows it left to an open Adobe Commerce bulletin.
    """
    sources = state.get(group)
    stored = sources.get(source_id) if isinstance(sources, dict) else None
    if stored is None:
        return None
    last = stored.get(at) if isinstance(stored, dict) else None
    lists = (stored.get("known"), stored.get("covered", [])) if isinstance(stored, dict) else (None, None)
    if type(last) is not int or any(
        not isinstance(cves, list) or any(not isinstance(cve, str) for cve in cves) for cves in lists
    ):
        raise SourceError(f"the stored {group} cursor of {source_id} is invalid; not starting over")
    return last, frozenset(lists[0]), frozenset(lists[1])


def _commit_cursor(state: dict, group: str, source_id: str, cursor: dict | None) -> None:
    """Store a cursor; None leaves the stored one alone, and an empty one forgets it."""
    if cursor is None:
        return
    sources = state.get(group)
    sources = sources if isinstance(sources, dict) else {}
    sources.pop(source_id, None)
    if cursor:
        sources[source_id] = cursor
        state[group] = sources


class WebhookPayloadRefused(ValueError):
    """A webhook payload the intake contract refuses.

    The intake answers one with a fixed 400 and never with exception text. The class carries the reason, not
    an interpolated value, so a response cannot leak what a future caller puts into a message.
    """

    message = "payload is not acceptable"

    def __init__(self) -> None:
        super().__init__(self.message)


class WebhookIdsUnsupported(WebhookPayloadRefused):
    """``ids`` is not a list of the identifiers the text extractor understands."""

    message = "ids must be a list of CVE, GHSA or PSA identifier strings"


class WebhookTextNotEncodable(WebhookPayloadRefused):
    """A text field is not UTF-8 representable, so it cannot be hashed or stored as JSON text."""

    message = "payload text is not valid Unicode"


def webhook_item_from_payload(payload: object) -> dict | None:
    """Map a generic or changedetection.io-native webhook JSON body to an inbox entry.

    ``WebhookPayloadRefused`` (a ``ValueError``) is the refused-payload signal the intake turns into a 400: an
    ``ids`` value must be a list of identifiers the text extractor understands, and a text field must be UTF-8
    representable because it is hashed to derive a default guid. A lone surrogate is valid JSON but not a
    Unicode scalar value, so encoding it would raise after the request was accepted.
    """

    def checked(value: object) -> str:
        text = str(value)
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            raise WebhookTextNotEncodable() from None
        return text

    def declared_ids(value: object) -> tuple[str, ...]:
        """The supported structured ids, normalised and deduplicated; anything else is refused."""
        if value is None:
            return ()
        if not isinstance(value, list):
            raise WebhookIdsUnsupported()
        found: dict[str, None] = {}
        for item in value:
            if not isinstance(item, str):
                raise WebhookIdsUnsupported()
            text = item.strip()
            extracted = extract_ids(text)
            if len(extracted) != 1 or extracted[0].casefold() != text.casefold():
                raise WebhookIdsUnsupported()
            found[extracted[0]] = None
        return tuple(found)

    def merged(title: str, summary: str, link: str, value: object) -> list[str] | None:
        """The union of the ids the text names and the structured ones; None when the entry names none."""
        union = tuple(dict.fromkeys((*extract_ids(title, summary, link), *declared_ids(value))))
        return list(union) if union else None

    if not isinstance(payload, dict):
        return None
    if "watch_uuid" in payload or "watch_url" in payload:  # changedetection.io native shape
        diff = checked(payload.get("diff") or "")
        _ = checked(payload.get("watch_uuid"))  # validated before main's fingerprint line hashes it
        watch_url = checked(payload.get("watch_url") or "")
        named = payload.get("watch_title") or payload.get("watch_url")
        title = checked(named or _english("item.title.change"))
        summary = diff or _english("item.summary.no_diff")
        ids = merged(title, summary, watch_url, payload.get("ids"))
        # Words the service wrote (no title or URL, no diff) carry their catalogue key, so the notification can
        # write them in the configured language; the sender's own words carry none and are never translated.
        written = {
            **({} if named else {"title_key": "item.title.change"}),
            **({} if diff else {"summary_key": "item.summary.no_diff"}),
        }
        # This line is deliberately unchanged from main: the PR adds no new hash use, and the validation above
        # proves the value is encodable before it is hashed. An untouched line is what lets code scanning
        # attribute the pre-existing weak-hash alert to main rather than to this change.
        guid = "wh:cd:" + hashlib.sha1((str(payload.get("watch_uuid")) + diff).encode()).hexdigest()[:16]
        return {
            "guid": guid,
            "title": title,
            "link": watch_url,
            "summary": summary,
            "source_title": "changedetection.io",
            "source_url": watch_url,
            **written,
            **({"explicit_ids": ids} if ids else {}),
        }
    title = payload.get("title")
    if not isinstance(title, str) or not title.strip():
        return None
    title = checked(title)
    summary = checked(payload.get("summary") or payload.get("text") or payload.get("body") or "")
    link = checked(payload.get("link") or payload.get("url") or "")
    source = checked(payload.get("source") or "webhook")
    ids = merged(title, summary, link, payload.get("ids"))
    guid = str(payload.get("guid") or hashlib.sha1((title + summary + link).encode()).hexdigest()[:16])
    entry = {
        "guid": f"wh:{guid}",
        "title": title,
        "link": link,
        "summary": summary,
        "source_title": source,
        "source_url": "",
    }
    if ids:
        entry["explicit_ids"] = ids
    return entry


#: Config ``type`` -> builder(config dict, env) -> Source. Secret fields are
#: ``${VAR}`` placeholders resolved by config.load_config at load time. The
#: catalogue (``catalogue.py``) owns every other fact about a kind -- summary,
#: keys, example and docs anchor -- and is re-exported here for callers that
#: already import this module.
SOURCE_BUILDERS = {
    "rss": lambda cfg, env: RssSource(cfg["id"], cfg["url"], follow_next_url=cfg.get("follow_next_url", False)),
    "freshrss": lambda cfg, env: FreshRssSource(cfg["id"], cfg["url"], cfg["token"], cfg.get("user", "admin")),
    "changedetection": lambda cfg, env: ChangedetectionSource(cfg["id"], cfg["url"], cfg["api_key"], cfg.get("tag")),
    "webhook": lambda cfg, env: WebhookSource(cfg["id"]),
    "csaf": lambda cfg, env: CsafSource(cfg["id"], cfg["url"]),
    "kev": lambda cfg, env: KevSource(cfg["id"]),
    "nvd_recent": lambda cfg, env: NvdRecentSource(cfg["id"]),
}


def build_source(cfg: dict, env: dict[str, str]) -> Source:
    kind = cfg.get("type")
    builder = SOURCE_BUILDERS.get(kind or "")
    if builder is None:
        raise ValueError(f"unknown source type (id {cfg.get('id')!r}); built-ins: {sorted(SOURCE_BUILDERS)}")
    return builder(cfg, env)


__all__ = [
    "ChangedetectionSource",
    "CsafSource",
    "FreshRssSource",
    "KevReading",
    "KevSource",
    "NvdReading",
    "NvdRecentSource",
    "RssSource",
    "SOURCE_BUILDERS",
    "SOURCE_SPECS",
    "WebhookIdsUnsupported",
    "WebhookPayloadRefused",
    "WebhookSource",
    "WebhookTextNotEncodable",
    "build_source",
    "webhook_item_from_payload",
]
