"""One pass of the pipeline: fetch sources, classify, re-evaluate, deliver."""

from __future__ import annotations

import copy
import hashlib
import logging
import time
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import replace

from . import applicability, core, decide, enrichment, inventory, retention, watchlist
from .budget import (
    CLASSIFY_STAGE,
    FETCH_STAGE,
    KEV_SHARE,
    NVD_SHARE,
    UNSCORED_SHARE,
    BudgetedHttp,
    PassBudget,
)
from .config import STORED_SECRET_MARKER, Config, secret_values
from .http import Http, RedactFilter, log_safe, urllib_http
from .kev import load_kev
from .notifiers import UnavailableNotifier, build_notifier
from .plugins import Source, SourceWindow
from .sources import KevReading, KevSource, NvdReading, NvdRecentSource, build_source
from .state import LockBusy, SourceError
from .storage import Store, StoreUnavailable

LOG = logging.getLogger("advisory_radar")

KEV_CACHE_NAME = "kev.json"

#: The longest ``source_health`` error a window's problems are stored as. A raised fault is one short line; the
#: problems of a window are a few, each naming a document, and the page and the metrics show the start.
HEALTH_ERROR_LIMIT = 1000

#: ``run_pass`` exit code for "another pass held the lock, so nothing ran" on the non-blocking path. It is
#: separate from 1 so a caller (the web UI's Run a pass now) can tell a skipped request from a failed one.
PASS_BUSY = 2

#: The Adobe Commerce pass in ``state["fetch_deferred"]``: it is deferred and resumed like a source. The ``@`` keeps
#: it from ever equalling a configured source id.
ADOBE_UNIT = "@adobe"

#: The health error of a source whose fetch the pass budget ended. The source did nothing wrong, so it is not a fault
#: of the pass (``source_ok``), but its health record still has to say that it did not answer.
BUDGET_CUT_ERROR = "the pass budget ended this fetch before the source answered; it is read again next pass"


def _stored_deferred(state: dict) -> list[str]:
    """The units the last pass's budget left for this pass, in the order it left them."""
    stored = state.get("fetch_deferred")
    return list(dict.fromkeys(item for item in stored if isinstance(item, str))) if isinstance(stored, list) else []


def _fetch_order(sources: Sequence[Source], state: dict) -> list[Source]:
    """The sources in the order this pass reads them: the ones the last pass's budget deferred first.

    A source the budget cut short, or that failed, is not in the list: it had its turn, so it goes behind the
    deferred ones and one slow source cannot keep the sources after it waiting for ever. The rest keep the
    configured order.
    """
    first = [source for identifier in _stored_deferred(state) for source in sources if source.id == identifier]
    return [*first, *(source for source in sources if source not in first)]


def _set_deferred(state: dict, identifiers: Sequence[str]) -> None:
    """Record which due units the pass budget left for the next pass; the key exists only while any are waiting."""
    if identifiers:
        state["fetch_deferred"] = list(identifiers)
    else:
        state.pop("fetch_deferred", None)


def _discard_pending(source: Source) -> None:
    """Forget the validators or cursors a dropped window staged on its source.

    A source stages them in ``fetch`` and writes them in ``commit``. Committing into a throwaway document empties
    that staging without advancing anything the state holds; a later ``commit`` for the same source (one that is
    only carrying candidates) would otherwise write the dropped window's validators.
    """
    commit = getattr(source, "commit", None)
    if commit is not None:
        commit({})


def _record_cut(state: dict, source: Source, now: int) -> None:
    """Note a source whose fetch the pass budget ended: its window is dropped whole, so no cursor or validator moves."""
    _discard_pending(source)
    LOG.warning("source %s: the pass budget ended its fetch; it is read again next pass", source.id)
    _record_health(state, source.id, now, ok=False, error=BUDGET_CUT_ERROR)


def _adobe_turn(
    upstream: BudgetedHttp,
    state: dict,
    kev: frozenset[str],
    kev_known: bool,
    kev_added: dict[str, int],
    now: int,
    **language_kwargs: str,
) -> tuple[bool, str]:
    """Run the Adobe Commerce pass inside the budget: ``(ok, status)`` with status ``ran``, ``deferred`` or ``cut``.

    Deferred means the budget was spent before it could start, so it is read first next pass. Cut means the budget
    ended one of its requests: the pass reads its bulletin list before anything else and records nothing when that
    fails, so a failure that came with a refused request is the budget's and not the source's. It is told when the
    budget is spent (``out_of_time``) so that a detail page the budget cut is not counted as one Adobe failed.
    """
    if upstream.expired():
        return True, "deferred"
    refused = upstream.refused
    ok = core.adobe_pass(
        state, upstream, kev, kev_known, now, out_of_time=upstream.expired, kev_added=kev_added, **language_kwargs
    )
    if upstream.refused > refused:
        return True, "cut"
    return ok, "ran"


def _adobe_window(state: Mapping) -> set[str]:
    """The bulletins of the last Adobe Commerce list that was read."""
    stored = state.get("adobe")
    window = stored.get("window") if isinstance(stored, dict) else None
    return {apsb for apsb in window if isinstance(apsb, str)} if isinstance(window, list) else set()


#: Top-level state maps owned per source id by ``source.commit(state)`` (feed validators and poll cursors).
_SOURCE_COMMIT_KEYS = ("feeds", "changedetection", "csaf", "kev", "nvd_recent")

#: Sources that list CVEs from a catalogue. Their cursor decides what is news, and a feed that names the same CVE goes
#: first.
_CATALOGUE_KINDS = ("kev", "nvd_recent")

#: How the health error of a source stopped by a window gap starts. Releases before the ``window_gaps`` key recorded
#: a gap only there, so ``in_window_gap`` still reads it.
GAP_ERROR_PREFIX = "window gap:"


def in_window_gap(state: Mapping, source_id: str) -> bool:
    """Whether the source has a window gap that is neither accepted nor ended by a window that could be adopted.

    ``window_gaps`` holds it apart from the health error, which any later outcome (an outage, a budget cut) replaces.
    """
    windows = state.get("windows")
    if not isinstance(windows, dict) or source_id not in windows:
        return False
    gaps = state.get("window_gaps")
    if isinstance(gaps, dict) and source_id in gaps:
        return True
    health = state.get("source_health")
    record = health.get(source_id) if isinstance(health, dict) else None
    return isinstance(record, dict) and str(record.get("error", "")).startswith(GAP_ERROR_PREFIX)


def _open_gaps(state: dict) -> dict:
    """The attached ``window_gaps`` map (source id -> epoch the gap was recorded); a damaged one is replaced."""
    gaps = state.get("window_gaps")
    if not isinstance(gaps, dict):
        gaps = state["window_gaps"] = {}
    return gaps


def accept_gap(store: Store, source_id: str, now: int) -> bool:
    """The operator accepts what one source's window gap lost; False, with nothing written, when it has no gap.

    The stored window is dropped, so the next pass adopts the current one and classifies it as usual. The feed
    record goes with it: a ``304`` against its validators would hide that window. Health stays, so what was
    published since the last successful read is still news. The caller holds the store's lock.
    """
    state = store.load()
    if state is None or not in_window_gap(state, source_id):
        return False
    state["windows"].pop(source_id)
    _open_gaps(state).pop(source_id, None)
    feeds_state = state.get("feeds")
    if isinstance(feeds_state, dict):
        feeds_state.pop(source_id, None)
    state.setdefault("accepted_gaps", {})[source_id] = now
    health = state.get("source_health")
    record = health.get(source_id) if isinstance(health, dict) else None
    if isinstance(record, dict) and str(record.get("error", "")).startswith(GAP_ERROR_PREFIX):
        record["error"] = "the window gap was accepted; the next pass reads the source"  # still red until it does
    store.save(state)
    LOG.info("source %s: window gap accepted; the next pass adopts the current window", log_safe(source_id))
    return True


def _drop_removed_sources(
    state: dict, declared_ids: Collection[str], enabled_ids: Collection[str], *, complete: bool
) -> None:
    """Discard a removed source's unclassified work, validators, cursors, window and health record.

    The first three have to go together. Dropping the carry while keeping the validators lets a re-added source
    with an unchanged feed answer ``304`` on its next read, so the candidates just discarded could not be
    recovered from the feed at all; a kept changedetection cursor does the same to a page whose
    ``last_changed`` has not moved again. ``carry`` is the source of truth for what is still owed.

    Removal is not disablement: a source still declared in the configuration with ``enabled: false`` is simply
    not polled, so its carry, validators and cursors stay. Only a source missing from ``declared_ids`` was
    discarded. Health is kept for a source that still runs only: a record for a source nobody polls would
    outlive the reason it existed.

    ``complete`` says every declared id could be resolved. When it is False one declared id is still an
    ``${NAME}`` reference, so the set cannot tell a removed source from stored work under the id that reference
    previously expanded to; nothing is pruned then, because removal is undecidable and keeping stored work is
    the safe direction. Health still follows the enabled sources.
    """
    carried = state.setdefault("carry", {})
    if not complete:
        LOG.info(
            "a declared source id cannot be resolved; keeping stored source work until the configuration resolves it"
        )
    else:
        for stale in [source_id for source_id in carried if source_id not in declared_ids]:
            carried.pop(stale, None)
        for stored in (state.get(key) for key in (*_SOURCE_COMMIT_KEYS, "windows", "window_gaps", "accepted_gaps")):
            if isinstance(stored, dict):
                for stale in [source_id for source_id in stored if source_id not in declared_ids]:
                    stored.pop(stale, None)
    health = state.get("source_health")
    if isinstance(health, dict):
        for stale in [source_id for source_id in health if source_id not in enabled_ids]:
            health.pop(stale, None)


def _fetch_due(record: object, now: int, interval: int) -> bool:
    """Whether a source is due for a fetch, given the last attempt the state recorded.

    The last *attempt* decides, not only the last success: a source whose fetch failed is due again on the very
    next pass, because waiting out its interval would turn one transient error into an outage for the whole
    window. A successful attempt becomes due once its age reaches the interval. One in the future was recorded while
    the clock was wrong, so it says nothing.
    """
    health = record if isinstance(record, dict) else {}
    if health.get("ok") is not True or health.get("off"):
        return True
    at = health.get("at")
    if not isinstance(at, int) or isinstance(at, bool):
        return True
    return at > now or now - at >= interval


def _epoch(value: object) -> int:
    """``value`` when it is a plain positive integer, the form a stored epoch has; else 0: damage counts as absent."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _record_health(
    state: dict,
    source_id: str,
    now: int,
    *,
    ok: bool,
    items: int = 0,
    error: str = "",
    answered: bool = False,
    off: str = "",
) -> None:
    """Record this window's outcome for one source; the last success survives a later failure.

    This answers the question the run history cannot: *which* feed is broken right now. ``ok_at`` is preserved
    so a source that answered an hour ago and fails now shows both facts rather than looking dead since boot.
    ``first_at`` is the pass at which the source first answered and it never moves. A clean window is an answer, and
    so is a window with problems (``answered``), which is red and so never sets ``ok_at``; a fetch that raised is
    neither. ``_last_success`` falls back to it for a source that has answered but never cleanly.
    The error text is the message a human needs, and the caller redacts it before it is stored.
    ``off`` is why the configuration leaves the source nothing to do: no fault, but no answer either, so it sets
    neither ``ok_at`` nor ``first_at``, and the reason is shown where an error would be.
    """
    health = state.setdefault("source_health", {})
    previous = health.get(source_id)
    previous = previous if isinstance(previous, dict) else {}
    succeeded = ok and not off
    ok_at = now if succeeded else previous.get("ok_at", 0)
    health[source_id] = {
        "at": now,
        "ok": ok,
        "ok_at": ok_at if isinstance(ok_at, int) and not isinstance(ok_at, bool) else 0,
        "first_at": _epoch(previous.get("first_at")) or (now if succeeded or answered else 0),
        "items": items,
        "error": off or error,
        **({"off": True} if off else {}),
    }


def _last_success(state: dict, source_id: str) -> int:
    """The epoch an outage of a source is measured from, or 0 when it has neither a success nor an answer on record.

    Read before ``_record_health`` writes this pass's outcome, so it is the success *before* the one now being
    classified: the point from which an outage is measured (see ``core.classify_new``). A source that answered but
    never read clean has no success, because a window with problems turns it red (a document it gave up on keeps it
    red for a month). The pass at which it first answered stands in: what was published after that cannot have been
    in a window an earlier pass read, and what was published before it is the history a first sight has always been.
    A removed or disabled source has no record, and neither has one that never answered, so the plain age rule
    applies to both.
    """
    health = state.get("source_health")
    record = health.get(source_id) if isinstance(health, dict) else None
    if not isinstance(record, dict):
        return 0
    return _epoch(record.get("ok_at")) or _epoch(record.get("first_at"))


def _reset_validators_on_policy_change(state: dict, policy: object) -> None:
    """Drop stored feed validators when the scope changed.

    A ``304`` means "the feed is unchanged", not "nothing in it is new to you": an entry outside the old
    policy was dropped before classification, so after a watchlist change the cached answer hides exactly the
    advisory that just became in scope. One full read per source after a change is the price of not missing it.
    """
    digest = hashlib.sha256(repr(policy).encode("utf-8")).hexdigest()
    if state.get("policy_digest") == digest:
        return
    state["feeds"] = {}
    state["policy_digest"] = digest


def _namespaced(item: core.Item, source_id: str) -> core.Item:
    """Give an item a source-scoped guid: two feeds may both publish guid ``1`` for unrelated advisories.

    The publisher's guid is kept exactly: a namespace is a scope, not a rewriting. Transforming the value here
    would let two distinct advisories share one identity, and the second would look already claimed and be
    dropped silently.
    """
    return replace(item, guid=f"{source_id}:{item.guid}")


def _adobe_follows(state: dict) -> tuple[frozenset[str], frozenset[str]]:
    """The CVEs for which the Adobe Commerce pass still owes a message when one enters KEV, and those it reported so.

    It writes one follow-up per bulletin: only while the bulletin is in Adobe's list and is on record as not exploited.
    """
    adobe = state.get("adobe")
    adobe = adobe if isinstance(adobe, dict) else {}
    seen, window = adobe.get("seen"), adobe.get("window")
    if not isinstance(seen, dict) or not isinstance(window, list):
        return frozenset(), frozenset()
    owed = frozenset(
        cve
        for apsb in window
        if isinstance(record := seen.get(apsb), dict) and record.get("exploited") is False
        for cve in record.get("cves") or ()
    )
    return owed, frozenset(core.adobe_kev_told(state))


def fetch_once(cfg: Config, source: Source, http: Http, now: int) -> SourceWindow:
    """One read of a source outside a pass, for ``sources test`` and the probe: empty state, nothing written."""
    if isinstance(source, KevSource):
        policy = watchlist.load_policy(watchlist.active_path(cfg.watchlist_path, cfg.state_path))
        today = now // core.DAY
        source.reading = KevReading(policy, today)
        if policy.products:
            added: dict[str, int] = {}
            rows: dict[str, dict[str, str]] = {}
            cves, known = load_kev(
                http,
                cfg.state_path.with_name(KEV_CACHE_NAME),
                save=False,
                added=added,
                rows=rows,
                since=today - core.KEV_SWEEP_DAYS,
            )
            source.reading = KevReading(policy, today, cves, known, added, rows, probe=True)
    elif isinstance(source, NvdRecentSource):
        policy = watchlist.load_policy(watchlist.active_path(cfg.watchlist_path, cfg.state_path))
        intel = core.Intel(http, {}, time.time, time.sleep, nvd_key=cfg.nvd_api_key)
        source.reading = NvdReading(policy, now, intel.nvd, probe=True)
    return source.fetch(http, {})


def _source_windows(state: dict) -> dict:
    return state.setdefault("windows", {})


def _classification_turns(
    units: list[tuple[object, object]], state: dict, sendable: Callable[[], int], out_of_time: Callable[[], bool]
) -> Iterator[tuple[object, object]]:
    """Every unit in rotation, and again the ones with carried items while the pass has room for more messages.

    A later turn is what the next pass would do with the items that this one carried: the same share and the same
    rotation. So a source that is alone with news gets the room that the others leave, and a CVE that two sources name
    is judged by the source that would have judged it in the next pass. A turn that queues nothing is the last one.
    """
    carried = state["carry"]
    while True:
        due = units
        if len(units) > 1:
            turn = int(state.get("classify_turn", 0)) % len(units)
            due = units[turn:] + units[:turn]
            state["classify_turn"] = turn + 1
            # A feed that names the same CVE in this pass says more than a catalogue row, so its item goes first. A row
            # an earlier pass had to carry keeps its place in the rotation: busy feeds must not hold it back again.
            due.sort(key=lambda unit: unit[0].kind in _CATALOGUE_KINDS and not carried.get(unit[0].id))
        before = sendable()
        yield from (unit for unit in due if unit[1] is not None or carried.get(unit[0].id))
        if not carried or not before < sendable() < core.DELIVERY_CAP or out_of_time():
            return
        units = [(source, None) for source, _ in units]  # a window is read once; what is left of it is carried


def _add_estimates(
    cfg: Config, state: dict, wanted: Sequence[tuple[str, str]], http: Http, remaining: Callable[[], float], now: int
) -> None:
    """Ask the decision model about this pass's warnings without a score, and keep each answer with the watched CVE.

    The delivery is over, so no message waits for it, and a failure changes no state.
    """
    due = [(state["watch"][cve], description) for cve, description in wanted if cve in state["watch"]]
    failures = 0
    for watched, description in due[: decide.MAX_CALLS]:
        if failures >= decide.MAX_FAILURES or remaining() <= 0:
            break
        answers, decide.last_error = decide.ask(cfg.decision_model, description, http, remaining)
        failures = failures + 1 if decide.last_error else 0
        if decide.last_error:
            LOG.warning("decision model: %s; the advisory has no estimate", decide.last_error)
        if answers:
            watched["estimate"] = {"at": now, "model": cfg.decision_model.model, "answers": answers}


def run_pass(
    cfg: Config,
    sources: list[Source],
    notifiers: list,
    *,
    http: Http = urllib_http,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    dry_run: bool = False,
    lock_blocking: bool = True,
    monotonic: Callable[[], float] = time.monotonic,
) -> int:
    """Run one pass under the state lock: exit 0 when every owed message landed, 1 on any fault.

    The lock is held for the whole read/classify/deliver/write transaction, so the scheduler, the web
    UI's "run now" and a CLI ``once`` can never deliver the same pending message twice or overwrite each
    other's state. ``lock_blocking=False`` returns :data:`PASS_BUSY` immediately when another pass holds it,
    so the web UI can say nothing ran.

    The time the pass spends waiting on upstream servers is bounded by ``cfg.pass_budget_seconds``, measured on
    ``monotonic`` so that a step of the wall clock cannot stretch or shorten it (see ``budget``). Work the budget
    leaves undone is deferred and recorded, and a pass that deferred some still exits 0: it is incomplete, not
    failed. Delivery is outside the budget.

    The blocking default has no timeout: every store waits for the holder however long that takes, so a pass
    that never finishes keeps each later blocking caller waiting. It returns 1 only when a store refuses the lock
    outright (``LockBusy`` on a blocking call) or cannot be used (``StoreUnavailable``), which is the failure the
    CLI and scheduler already report.
    """
    store = cfg.store()
    if dry_run:
        return _run_pass(
            cfg, store, sources, notifiers, http=http, clock=clock, sleep=sleep, monotonic=monotonic, dry_run=True
        )
    try:
        with store.lock(blocking=lock_blocking):
            return _run_pass(
                cfg, store, sources, notifiers, http=http, clock=clock, sleep=sleep, monotonic=monotonic, dry_run=False
            )
    except LockBusy:
        LOG.warning("another pass holds the state lock; skipped this run")
        return 1 if lock_blocking else PASS_BUSY
    except StoreUnavailable as exc:
        # A missing driver or an unreachable server is a deployment fault: the pass did not run, and saying so
        # with the code the caller already reports is better than a traceback out of the scheduler.
        LOG.error("%s; the pass did not run", exc)
        return 1


def _run_pass(
    cfg: Config,
    store: Store,
    sources: list[Source],
    notifiers: list,
    *,
    http: Http,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    monotonic: Callable[[], float],
    dry_run: bool,
) -> int:
    """The pass itself; ``run_pass`` owns the state lock around it."""
    now = int(clock())
    # Started with the lock held, so time spent waiting for the lock is not time spent upstream. Everything that
    # reads from another server goes through ``upstream``; delivery below is handed the plain ``http``.
    budget = PassBudget(cfg.pass_budget_seconds, monotonic)
    upstream = BudgetedHttp(http, budget)
    try:
        stored = store.load()
    except (SourceError, StoreUnavailable) as exc:
        # An unavailable store reads like an unreadable document here, and for the same reason: treating it
        # as absent would re-seed the state and replay history the moment the server came back.
        LOG.error("%s; not re-seeding", exc)
        return 1
    try:
        policy = watchlist.load_policy(watchlist.active_path(cfg.watchlist_path, cfg.state_path))
    except SourceError as exc:
        # /watchlist writes this document, so an unreadable one is a state the program can reach on its own. A
        # failed pass that says so, like an unreadable state document, beats an exception out of the scheduler.
        LOG.error("%s; the pass did not run", exc)
        return 1
    core.HIDDEN_SOURCE_HOSTS = cfg.hidden_source_hosts
    # The language of the text the four steps below write (``messages``).
    language_kwargs = {"language": cfg.language}

    state = core.new_state() if stored is None else stored
    # A pass may deliver or drop an entry written before ownership was recorded; settle that before anything
    # leaves a queue, so delivery writes the same history the inbox displays.
    core._ensure_ownership(state)
    if core.track_products(state, policy, now):
        state.pop("policy_digest", None)  # also after an upgrade: an unchanged feed may already name the product
    _reset_validators_on_policy_change(state, policy)
    state.setdefault("parked", [])
    # ``warnings: panel`` and ``daily``: a new warning is recorded and not queued. What is already queued is delivered
    # as before.
    panel = cfg.warnings != "immediately"
    if panel:
        state.setdefault("panel_since", now)  # For the dashboard's upgrade notice.
    else:
        state.pop("panel_since", None)
    core._prune(state, now)
    if not dry_run:
        # After ownership was settled above, which reads the snapshots it is about to move.
        retention.retire_deliveries(state, cfg.state_path, now)
    # An imported inventory only adds evidence to a page: it is read here so the OSV records fetched below can be
    # kept for it, and it never changes what is classified, queued, routed or delivered. A dry run writes nothing,
    # so it does not look at the drop directory either.
    watching = (
        None if dry_run else inventory.refresh(cfg.state_path, cfg.inventory_dir, state, now, mode=cfg.inventory_mode)
    )
    # Both of these must come from the state document that is actually written: a detached dict never
    # reaches disk, so the first window was lost and the 24h cache was never persisted.
    windows = _source_windows(state)
    stored_windows = dict(windows)  # what the previous pass observed, for the gap check
    # Before anything below can replace the health error, which is all an earlier release recorded of a gap.
    window_gaps = _open_gaps(state)
    for source_id in windows:
        if in_window_gap(state, source_id):
            window_gaps.setdefault(source_id, now)
    cache = state.setdefault("cache", {})
    live_guids: set[str] = set()
    source_ok = True
    # One request at the head of the refresh stage: left alone, one that trickles in would take the whole stage on
    # every pass and leave nothing for the re-scores and the drain behind it. It gets a share of what the stage has
    # left; a download that outlasts it is a failed fetch like any other, and ``load_kev`` uses the cached copy.
    kev_added: dict[str, int] = {}
    kev_sources = [source for source in sources if isinstance(source, KevSource)]
    kev_rows: dict[str, dict[str, str]] | None = {} if kev_sources and policy.products else None
    with upstream.at_most(KEV_SHARE):
        kev, kev_known = load_kev(
            upstream,
            cfg.state_path.with_name(KEV_CACHE_NAME),
            save=not dry_run,
            added=kev_added,
            rows=kev_rows,
            since=now // core.DAY - core.KEV_SWEEP_DAYS,
        )
    adobe_owed, adobe_told = _adobe_follows(state)
    covered = adobe_owed if cfg.adobe_commerce else frozenset()
    for source in kev_sources:
        source.reading = KevReading(
            policy, now // core.DAY, kev, kev_known, kev_added, kev_rows or {}, covered, adobe_told
        )
    intel = core.Intel(upstream, cache, clock, sleep, nvd_key=cfg.nvd_api_key, remaining=upstream.remaining)
    for source in sources:
        if isinstance(source, NvdRecentSource):
            source.reading = NvdReading(policy, now, intel.nvd)
    # Re-evaluate before classification: both share one NVD budget, and a busy news day must not starve a due
    # watch of the measurement that could escalate it. A watch created later this pass is evaluated next pass.
    # Every clause of the decision reads a source's own numbers, so both entry points take the resolved block:
    # the global one is the fallback, never a second opinion about a source that states its own.
    # The CVEs a delivered message left unmeasured are drained here, one source in turn, inside the same stage: the
    # refresh share of the pass budget bounds their time with the daily re-scores, ``enrichment.PER_PASS`` their count.
    work = enrichment.select(state, now)
    outcomes: dict[str, str] = {}
    core.reevaluate(
        state,
        intel,
        kev,
        kev_known,
        now,
        "",
        thresholds=cfg.thresholds,
        source_thresholds=cfg.source_thresholds,
        work=work,
        outcomes=outcomes,
        panel=panel,
        **language_kwargs,
    )
    enrichment.served(state, work, outcomes)
    # After the re-evaluation, so that what it queued for a listed CVE is in the queue and not queued twice.
    queued_before = len(state["pending"])
    core.sweep_kev(
        state,
        kev_added,
        now,
        thresholds=cfg.thresholds,
        source_thresholds=cfg.source_thresholds,
        policy=policy,
        **language_kwargs,
    )
    swept = len(state["pending"]) - queued_before
    if swept and not dry_run:
        store.save(state)  # an addition leaves the window: a crash later in the pass must not lose its message
    kev_room = core.KEV_SWEEP_PER_PASS - swept  # one bound for the whole pass

    fetched_ids: set[str] = set()
    answered: list[tuple[object, object]] = []
    # What the pass budget keeps from this pass. A unit it never started is deferred, and the next pass starts with
    # it. A source whose fetch it ended has had its turn: it is read again, but behind the deferred ones.
    deferred_ids: list[str] = []
    cut_short = 0
    adobe_ok, adobe_status = True, ""
    # The Adobe Commerce pass runs after classification, unless the budget deferred it last time: then it goes first.
    adobe_first = cfg.adobe_commerce and ADOBE_UNIT in _stored_deferred(state)
    adobe_before = _adobe_window(state)
    upstream.stage = FETCH_STAGE
    if adobe_first:
        adobe_ok, adobe_status = _adobe_turn(upstream, state, kev, kev_known, kev_added, now, **language_kwargs)
    for source in _fetch_order(sources, state):
        interval = cfg.source_intervals.get(source.id)
        health = state.get("source_health")
        record = health.get(source.id) if isinstance(health, dict) else None
        # The catalogue of a ``kev`` source was read above whatever its interval says, so a failure is known now and
        # must not wait to be recorded. The same holds for a watchlist without products, which turns both kinds off.
        off = source.kind in _CATALOGUE_KINDS and not policy.products
        overdue = off or (source.kind == "kev" and not kev_known)
        if interval and not overdue and not _fetch_due(record, now, interval):
            # Polling is throttled; re-evaluation, escalation and delivery still run for this source below, and
            # a source with carried candidates still joins the fairness rotation.
            LOG.debug("source %s: not due until %ds after its last fetch", source.id, interval)
            continue
        if source.kind not in ("webhook", "kev") and not off and upstream.expired():
            # The fetch stage is over. These two kinds read no network here, and neither does a source that is off, so
            # the budget cannot help them; this one is deferred whole, with no health recorded, and the next pass
            # reads it first.
            deferred_ids.append(source.id)
            continue
        refused = upstream.refused
        try:
            with upstream.at_most(NVD_SHARE if source.kind == "nvd_recent" else 1):
                window = source.fetch(upstream, state)
        except Exception as exc:  # a source fault fails the pass but keeps state
            if upstream.refused > refused:
                # The budget ended a request of this fetch, so the fault is the budget's and not the source's.
                _record_cut(state, source, now)
                cut_short += 1
                continue
            LOG.error("source %s: %s: %s; state kept", source.id, type(exc).__name__, exc)
            source_ok = False
            _record_health(
                state,
                source.id,
                now,
                ok=False,
                error=redact(f"{type(exc).__name__}: {exc}", secret_values(cfg)),
            )
            continue  # other sources still bootstrap; this one is seeded when it first answers
        if upstream.refused > refused:
            # A window that came back after a request of its fetch was refused may be partial, and a source need not
            # check: dropping it whole costs one read next pass, while adopting it could skip an advisory for ever.
            _record_cut(state, source, now)
            cut_short += 1
            continue
        window = SourceWindow(
            source.id,
            tuple(_namespaced(item, source.id) for item in window.items),
            window.truncated,
            window.host,
            window.problems,
            window.off,
        )
        previous = stored_windows.get(source.id)
        # Only a source that knows its own page size can prove it returned a complete window (a FreshRSS
        # export, a changedetection watch). An RSS/Atom feed is bounded by its publisher, so a rotation
        # there is undetectable; see docs/configuration.md#gap-detection.
        # An empty previous window proves nothing: the source had no entries, so "no overlap" is expected and a
        # gap there would reject every later full window forever.
        # A source already in a gap needs an overlap whatever its page size: a short window would otherwise end the gap
        # and nobody would learn that the entries of the refused ones may be lost.
        if (
            (window.truncated or source.id in window_gaps)
            and previous
            and not set(previous) & {item.guid for item in window.items}
        ):
            reason = "the window is full and" if window.truncated else "a later window also"
            LOG.error(
                "source %s: window gap: %s shares no entry with the last trusted one (%d entries read); items may have "
                "been missed. Keeping the last trusted window and deferring this source. "
                "To accept the loss, use Accept gap on /sources or run: advisory-radar accept-gap -- %s",
                source.id,
                reason,
                len(window.items),
                source.id,
            )
            # Fail closed: do not adopt a window we cannot trust. The next pass compares against the same
            # trusted window, so a genuinely recovered export clears the gap and a damaged one keeps failing.
            window_gaps.setdefault(source.id, now)
            _discard_pending(source)
            _record_health(
                state,
                source.id,
                now,
                ok=False,
                error=(
                    f"{GAP_ERROR_PREFIX} {reason} shares no entry with the previous pass; the source "
                    "is deferred until it shares one again. To accept the loss, use Accept gap on /sources or run: "
                    f"advisory-radar accept-gap -- {source.id}"
                ),
            )
            continue
        fetched_ids.add(source.id)
        live_guids.update(item.guid for item in window.items)
        # The window is written together with the results below: advancing it here would let a checkpoint
        # after another source persist this one's new window before its candidates were classified.
        answered.append((source, window))

    # Written with the first save below, so the next pass finds the deferral. Losing it would cost only the order:
    # a source that was never read is still due.
    _set_deferred(state, deferred_ids)
    # The fetch stage is over; what was captured is classified in the rest of the budget.
    upstream.stage = CLASSIFY_STAGE

    carried = state.setdefault("carry", {})
    enabled_ids = {source.id for source in sources}
    answered_now = {source.id for source, _ in answered}
    # Only a source removed from the configuration may have its stored work discarded; one that is merely
    # disabled is not polled, but it keeps its carry, validators and cursors for when it comes back.
    _drop_removed_sources(state, cfg.declared_source_ids, enabled_ids, complete=cfg.declared_source_ids_complete)
    carried = state["carry"]

    # One work list for fairness: freshly fetched sources and sources whose only remaining work is carried
    # candidates. A busy healthy source must not take every slot while a failed source's captured candidates
    # wait, so both kinds share the rotation and the per-source share.
    units: list[tuple[object, object]] = [(source, window) for source, window in answered]
    units += [(source, None) for source in sources if source.id not in answered_now and carried.get(source.id)]
    # What the state already owns, read once: an out-of-scope webhook retry must not record a disposition for
    # an identifier that a queued or parked message owns and will report itself.
    claimed_before = core._claimed(state)
    share = max(1, core.DELIVERY_CAP // max(1, len(units)))

    def sendable() -> int:
        return sum(core._sendable(entry, now, cfg.quiet_hours) for entry in state["pending"])

    budget_carried = 0
    unmeasured: list[tuple[str, str]] | None = [] if cfg.decision_model else None
    for source, window in _classification_turns(units, state, sendable, intel.out_of_time):
        was_seeded = source.id in (state.get("seeded") or {})
        pending_before = len(state["pending"])
        seen_before = len(state["seen"])
        watch_before = len(state.get("watch") or {})
        retry_before = dict(state.get("enrich_retry") or {})
        epending_before = dict(state.get("enrich_pending") or {})
        previous_window = windows.get(source.id)
        commit_before = {key: copy.deepcopy((state.get(key) or {}).get(source.id)) for key in _SOURCE_COMMIT_KEYS}
        inbox_before = len((state.get("webhook_inbox") or {}).get(source.id, []))
        if window is None:
            host = ""
            items = []
        else:
            host = window.host
            items = []
            read_before = {*(previous_window or ()), *(row.get("guid") for row in carried.get(source.id, []))}
            for item in window.items:
                matched = core.matched_products(item, policy)
                in_scope = core.passes_filter(item, policy, matched)
                # Recorded whatever the filter or the classification then decides: the source does carry the product.
                known = f"src:{item.guid}" in claimed_before or (
                    bool(item.explicit) and claimed_before.issuperset(item.explicit)
                )
                # An unchanged feed leaves an empty window, which cannot tell what was read before it: then an item that
                # classification has not recorded is new.
                new = bool(previous_window) or source.kind == "webhook" or (in_scope and not known)
                new = new and item.guid not in read_before
                core.record_matches(state, matched, item.published, now, new=new)
                if in_scope:
                    items.append(item)
                elif source.kind == "webhook":
                    # An out-of-scope webhook entry gets a terminal disposition, so the inbox can release it
                    # instead of letting irrelevant entries fill the capacity that real advisories need. The
                    # guid is already namespaced, and classification claims ``src:<namespaced guid>``; another
                    # prefix here would not match the identity the inbox cleanup looks for. A retry the sender
                    # makes after a scope change must not overwrite a queued message's own identifier.
                    identity = f"src:{item.guid}"
                    if identity not in claimed_before:
                        state["seen"].setdefault(identity, {"at": now, "outcome": "filtered"})
        # Items carried from an earlier pass come first: the window they arrived in is already gone.
        earlier = [core.item_from_state(row) for row in carried.pop(source.id, [])]
        # The policy may have changed while these waited: scope applies at classification time, not arrival.
        earlier = [item for item in earlier if core.passes_filter(item, policy)]
        if source.kind in _CATALOGUE_KINDS and not policy.products:
            earlier = []  # an empty list means every product elsewhere, but turns these sources off
        for item in earlier:  # the product can be newer in the list than the read of the item
            core.record_matches(state, core.matched_products(item, policy), item.published, now, new=False)
        trusted = {item.guid for item in earlier}
        if source.kind in _CATALOGUE_KINDS:
            trusted.update(item.guid for item in items)  # its cursor decided that they are news, not their age
        if earlier:
            known = {item.guid for item in items}
            items = [item for item in earlier if item.guid not in known] + items
        seeded = state.setdefault("seeded", {})
        if source.id not in seeded:
            # Bootstrap is per source: a source that failed on the first pass must still be seeded when it
            # recovers, or its history would be delivered as news.
            candidates = core.seed(state, items, now, kev if kev_known else frozenset())
            seeded[source.id] = True
            LOG.info(
                "first run on %s: %d older item(s) recorded as backlog, %d recent item(s) queued",
                source.id,
                len(items) - len(candidates),
                len(candidates),
            )
        else:
            candidates = items
        left = core.classify_new(
            state,
            candidates,
            intel,
            kev,
            kev_known,
            now,
            host,
            policy,
            share=share,
            trusted=trusted,
            # Recorded on every queued message so routing can match on the source and its products.
            source_id=source.id,
            # One source is classified at a time, so its own block is the whole rule set for these items.
            thresholds=cfg.thresholds_for(source.id),
            # Admission counts only what delivery may send now, so a queue held by quiet hours cannot block a
            # newly arrived critical advisory.
            quiet_hours=cfg.quiet_hours,
            **language_kwargs,
            # An item published while this source could not be read is news, however old it is by now.
            last_ok=_last_success(state, source.id),
            # Once the pass budget is spent the rest is carried to the next pass rather than looked up.
            out_of_time=intel.out_of_time,
            panel=panel,
            unmeasured=unmeasured,
        )
        if left and intel.out_of_time():
            budget_carried += len(left)  # carried either way; the spent budget makes the pass incomplete
        if source.kind == "kev":
            # A CVE already on record gets no item. The sweep above reports it, but not when the record is younger
            # than the addition (a new feed's backlog, or a row that was listed late): that is this call. Carried rows
            # count too, but not what another kind of source carried under this id: ``title_only`` marks a KEV row.
            # No ``policy`` here: the row itself was matched against the scope in force, which outweighs the products
            # an older message about the CVE named.
            rows = {item.explicit[0]: item for item in items if item.title_only}
            queued_before = len(state["pending"])
            waiting = core.sweep_kev(
                state,
                {cve: item.published // core.DAY for cve, item in rows.items()},
                now,
                thresholds=cfg.thresholds,
                source_thresholds=cfg.source_thresholds,
                fresh=True,
                limit=kev_room,
                **language_kwargs,
            )
            kev_room -= len(state["pending"]) - queued_before
            # The cursor moves past these rows, so the carry is what offers the ones over the bound again.
            left += [rows[cve] for cve in waiting if rows[cve] not in left]
        if left:
            carried[source.id] = [core.item_to_state(item) for item in left]
        new_window = [item.guid for item in window.items] if window is not None else None
        if window is not None:
            windows[source.id] = new_window
            window_gaps.pop(source.id, None)  # adopted, so there is a trusted window again
            # Health follows the same rule as the validators: recorded only once this window's candidates are
            # durable, so a crash between fetch and classification cannot report a source healthy for work it
            # never queued.
            if window.problems:
                # The window read what it could: its items were classified above and its cursor is committed
                # below. What it could not read turns the source red and fails the pass until it can.
                source_ok = False
                error = redact("; ".join(window.problems), secret_values(cfg))[:HEALTH_ERROR_LIMIT]
                LOG.error("source %s: %s", source.id, log_safe(error))
                _record_health(state, source.id, now, ok=False, items=len(window.items), error=error, answered=True)
            else:
                _record_health(state, source.id, now, ok=True, items=len(window.items), off=window.off)
        # A source that tracks a cursor advances it only now: the same write carries the candidates, so a crash
        # between fetch and classification cannot skip an advisory forever.
        commit = getattr(source, "commit", None)
        if commit is not None:
            commit(state)
        if source.kind == "webhook":
            # An entry is done once every identity it can be known by is claimed: the ids its text names, and the
            # source-scoped identity used for an entry that names none. Both namespaces must match what
            # classification records, or a delivered entry stays in the inbox forever.
            inbox = state.get("webhook_inbox", {}).get(source.id, [])
            claimed = core._claimed(state)
            kept = []
            for entry in inbox:
                # An entry is done when every identity it can be known by has been claimed: the ids its text
                # names, the structured ids it queued, or its source-scoped identity (filtered out of scope, or
                # delivered with no identifier at all). The scoped identity is built exactly as the source door
                # builds it -- the guid kept raw -- so a value no reader can spell still matches what
                # classification recorded.
                identities = list(
                    core.extract_ids(
                        str(entry.get("title", "")), str(entry.get("summary", "")), str(entry.get("link", ""))
                    )
                )
                structured = entry.get("explicit_ids")
                if isinstance(structured, list):
                    # Validated and normalised at intake by the payload mapper; classification claims an item's
                    # explicit ids when it has any, so the text-only set would never match a structured entry.
                    identities.extend(str(identifier) for identifier in structured if isinstance(identifier, str))
                identities = list(dict.fromkeys(identities))
                guid = str(entry.get("guid", ""))
                scoped = f"src:{source.id}:{guid}"
                done = scoped in claimed or (
                    bool(identities) and all(identifier in claimed for identifier in identities)
                )
                if not done:
                    kept.append(entry)
            if kept:
                state.setdefault("webhook_inbox", {})[source.id] = kept
            else:
                state.get("webhook_inbox", {}).pop(source.id, None)

        # Routine ``source_health`` timestamp updates (``at``/``ok_at``) are intentionally excluded so idle passes
        # do not write per source; ``window.problems`` still saves immediately, and routine timestamps persist on
        # the final run-record save.
        source_changed = (
            not was_seeded
            or bool(earlier)
            or bool(left)
            or len(state["pending"]) != pending_before
            or len(state["seen"]) != seen_before
            or len(state.get("watch") or {}) != watch_before
            or (state.get("enrich_retry") or {}) != retry_before
            or (state.get("enrich_pending") or {}) != epending_before
            or (window is not None and (bool(window.problems) or new_window != (previous_window or [])))
            or any((state.get(key) or {}).get(source.id) != commit_before[key] for key in _SOURCE_COMMIT_KEYS)
            or (source.kind == "webhook" and len((state.get("webhook_inbox") or {}).get(source.id, [])) != inbox_before)
        )
        if not dry_run and source_changed:
            store.save(state)

    if not carried:
        state.pop("carry", None)  # only after every source has written into the attached dict

    # Nothing was read, but only the pass budget is to blame: that is an incomplete pass like any other (the sources
    # are deferred, and the next one starts with them), not the failure the branch below reports.
    budget_only = source_ok and bool(deferred_ids or cut_short)
    if stored is None and not fetched_ids and not cfg.adobe_commerce and not budget_only:
        # Nothing was read, so nothing may be classified -- but a failed read is evidence, and a fresh install
        # whose every source fails would otherwise report "not polled yet" for each of them while this log line
        # said otherwise. Only health is added to a seeded-empty document: no validator moves and no source is
        # marked seeded, so the first pass that does read a feed still bootstraps that feed's history.
        if not dry_run and state.get("source_health"):
            store.save(state)
        LOG.error("no source could be read on the first pass; only the source health was recorded")
        return 1

    # Prune once, against every window fetched this pass, and only for sources that answered: a source
    # outage must not wipe that source's retry deadlines.
    # Carried candidates keep their retry clocks: they are no longer in any window but are still owed a pass.
    carried_guids = {
        str(row.get("guid"))
        for rows in (state.get("carry") or {}).values()
        if isinstance(rows, list)
        for row in rows
        if isinstance(row, dict)
    }
    # Compared exactly: an identity is never rewritten, so a document written before this version already
    # holds the publisher's raw guid and its clock key is the same value read back.
    live = live_guids | carried_guids
    for key in ("enrich_retry", "enrich_pending"):
        kept = {guid for guid in (state.get(key) or {}) if guid.split(":", 1)[0] not in fetched_ids or guid in live}
        core._prune_enrich_clock(state, key, kept)

    if cfg.adobe_commerce and not adobe_first:
        adobe_ok, adobe_status = _adobe_turn(upstream, state, kev, kev_known, kev_added, now, **language_kwargs)
    if adobe_status == "deferred":
        deferred_ids.append(ADOBE_UNIT)
    elif adobe_status == "cut":
        cut_short += 1
    elif adobe_status == "ran" and adobe_ok and (adobe_window := _adobe_window(state)):
        # Its bulletins are no window items and have no date here, so one that joined the list counts as new.
        names = core.Item("", "", "", "", None, (), names="Adobe Commerce\nMagento Open Source")
        joined = bool(adobe_window - adobe_before)
        core.record_matches(state, core.matched_products(names, policy), None, now, new=joined)
    _set_deferred(state, deferred_ids)
    # The new CVEs without a score come last, with the NVD requests that everything else left and a small share of the
    # time, because the messages already queued wait for them.
    with upstream.at_most(UNSCORED_SHARE):
        core.reevaluate(
            state,
            intel,
            kev,
            kev_known,
            now,
            "",
            thresholds=cfg.thresholds,
            source_thresholds=cfg.source_thresholds,
            unscored=True,
            panel=panel,
            **language_kwargs,
        )
    core.record_kev(state, kev, kev_known, kev_added, now)
    if cfg.warnings == "daily":
        # Last, so that a CVE that became critical in this pass is told by its own message and not listed.
        core.queue_summary(
            state,
            kev,
            now,
            at=cfg.warnings_at,
            thresholds=cfg.thresholds,
            source_thresholds=cfg.source_thresholds,
            **language_kwargs,
        )
    else:
        state.pop("daily_summary", None)

    # Also a gap that an earlier pass found: the source is broken until it ends, even when this pass did not read it.
    gap = any(source.id in window_gaps for source in sources)
    if dry_run:
        for entry in core.delivery_window(state, now, cfg.quiet_hours, kev):
            print(f"[dry-run] tag={entry['tag']}\n{entry['title']}\n{entry['body']}")
        LOG.info("dry run: nothing sent, no state written")
        return 0 if source_ok and adobe_ok and not gap else 1

    if watching is not None:
        applicability.record_facts(state, intel.affected, now)
    if state["pending"] and notifiers:
        for entry in state["pending"]:
            if not (entry.get("queued_at") or entry.get("first_attempt_at")):
                # From a release without ``queued_at``. The ``matrix`` notifier derives its transaction id from the
                # clock, so a retry after a crash needs the clock of the first try.
                entry |= {"queued_at": now, "queued_late": True}
        store.save(state)  # pending is durable before the first POST
    queued, parked_before = len(state["pending"]), len(state["parked"])
    if not notifiers and state["pending"]:
        LOG.error(
            "no enabled notifiers: %d message(s) stay pending until one is configured",
            len(state["pending"]),
        )
        delivered = False
    else:
        delivered = core.deliver(
            state,
            notifiers,
            http,
            now,
            persist=lambda: store.save(state),
            routes=cfg.routes,
            default=cfg.default_notifiers,
            digest=cfg.digest,
            quiet_hours=cfg.quiet_hours,
            inventory_status=(
                (
                    lambda e: (
                        applicability.evidence_for(
                            state, watching, e.get("ids") or (), now, cfg.inventory_max_age_days
                        ).status
                        if e.get("kind") != "summary"  # It is about no advisory, so it has no evidence to match.
                        else None
                    )
                )
                if watching is not None
                else None
            ),
            kev=kev,
            **language_kwargs,
        )
    if unmeasured:
        # What was delivered is on record before the calls, which can take longer than a stop waits.
        store.save(state)
        _add_estimates(cfg, state, unmeasured, http, upstream.remaining, now)
    newly_parked = len(state["parked"]) - parked_before
    sent = queued - len(state["pending"]) - newly_parked
    LOG.info("pass: %d sent, %d parked, %d pending", sent, newly_parked, len(state["pending"]))
    if state["parked"]:
        LOG.warning(
            "%d message(s) parked, newest %s; run release-parked or drop-parked",
            len(state["parked"]),
            core._audit_ids(state["parked"][-1]),
        )
    code = 0 if delivered and not state["parked"] and not gap and adobe_ok and source_ok else 1
    # Kept across passes until NVD answers the key again: most passes ask NVD nothing.
    if not cfg.nvd_api_key or intel.nvd_key_rejected is False:
        state.pop("nvd_key_rejected", None)
    elif intel.nvd_key_rejected:
        state["nvd_key_rejected"] = True
    runs = state.setdefault("runs", [])
    record = {
        # ``at`` is the pass start, which is what the record has always held; ``finished_at`` is what
        # readiness and the metric must measure, or a slow pass reports itself stale on completion.
        "at": now,
        "finished_at": int(clock()),
        "sent": sent,
        "parked": newly_parked,
        "pending": len(state["pending"]),
        "code": code,
    }
    left_over = len(deferred_ids) + cut_short + budget_carried
    if left_over:
        # Incomplete is an outcome beside the code, not a failure: the budget did what it is for, and the work it
        # left is stored. A pass that left none writes neither key, as a record has always looked.
        record["outcome"] = "incomplete"
        record["deferred"] = left_over
        LOG.warning(
            "pass incomplete: the %d s budget left %d unit(s) of work (%d deferred, %d cut short, %d candidate(s))",
            cfg.pass_budget_seconds,
            left_over,
            len(deferred_ids),
            cut_short,
            budget_carried,
        )
    runs.append(record)
    del runs[:-200]
    store.save(state)  # the run record is part of the state, so it must be saved
    return code


def state_cache(stored: dict | None) -> dict:
    return stored["cache"] if stored is not None else {}


def _with_stand_ins(entry: Mapping) -> dict:
    """The entry with a well-formed value for each missing stored secret, because a builder may check its form."""
    return {
        key: ("https://stand-in.invalid" if key == "url" else "stand-in") if value == STORED_SECRET_MARKER else value
        for key, value in entry.items()
    }


def build_plugins(cfg: Config, env: Mapping[str, str]):
    sources = [build_source(dict(entry), env) for entry in cfg.sources]
    # An entry whose stored secret is missing is built too, and thrown away: a bad value in its other fields must be
    # refused now, not on the day the secret is back.
    built = [build_notifier(_with_stand_ins(entry), env) for entry in cfg.notifiers]
    notifiers = [
        UnavailableNotifier(notifier.id, cfg.missing_secrets[notifier.id])
        if notifier.id in cfg.missing_secrets
        else notifier
        for notifier in built
    ]
    return sources, notifiers


def attach_redaction(secrets: list[str]) -> RedactFilter:
    redactor = RedactFilter(secrets)
    LOG.addFilter(redactor)
    return redactor


def redact(text: str, secrets: Sequence[str]) -> str:
    """The log filter's replacement applied to text that is about to be rendered or logged.

    ``RedactFilter`` owns the replacement, including the percent-encoded form of a token in a URL;
    routing a rendered error through it keeps a page and the log from disagreeing about what is a
    secret.
    """
    record = logging.LogRecord(LOG.name, logging.INFO, __file__, 0, text, None, None)
    RedactFilter(secrets).filter(record)
    return record.getMessage()
