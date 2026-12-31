"""Command line: run | once | dry-run | test-notify | release-parked | drop-parked | accept-gap | sources | healthcheck
| check | check-update.
"""

from __future__ import annotations

import argparse
import datetime
import http.client
import json
import logging
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path

import yaml

from . import __version__, core, notifiers, pipeline, routing, updates, watchlist
from .catalogue import SOURCE_SPECS
from .config import (
    MIN_SECRET_LENGTH,
    Config,
    ConfigError,
    _expand,
    _int_option,
    env_secret,
    forwarded_allow_ips,
    load_config,
    root_path,
    secret_values,
)
from .delivery import QuietHours
from .http import Http, log_safe, urllib_http
from .runtime import Runtime, read_config
from .state import LockBusy, SourceError
from .storage import JsonStore, PostgreSqlStore, SqliteStore, StoreUnavailable, store_for

LOG = logging.getLogger("advisory_radar")
DEFAULT_CONFIG = Path("config/config.yml")
#: How long the container probe waits for ``/healthz``. The image's ``HEALTHCHECK --timeout`` is 5 s, so a probe
#: that cannot connect reports why before the runtime gives up on it.
HEALTHCHECK_TIMEOUT = 3.0
#: The port the web UI binds when ``web.port`` is not set: the default ``config_from_document`` applies.
DEFAULT_WEB_PORT = 8080


def _non_negative(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be zero or greater")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="advisory-radar",
        description="Watch configurable security sources and deliver deduplicated, "
        "severity-scored alerts to configured notifiers.",
    )
    import os

    default_config = Path(os.environ.get("ADVISORY_RADAR_CONFIG", DEFAULT_CONFIG))
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--config",
        type=Path,
        default=default_config,
        help="YAML config path (default $ADVISORY_RADAR_CONFIG or config/config.yml)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", help="poll sources on the configured interval until stopped")
    sub.add_parser("once", help="run one pass")
    sub.add_parser("dry-run", help="run one pass, print what would be sent, write nothing")
    sub.add_parser("test-notify", help="send one test message through every notifier")
    sub.add_parser("release-parked", help="queue the parked messages again and exit")
    sub.add_parser("drop-parked", help="record the parked messages as handled and discard them")
    accept = sub.add_parser("accept-gap", help="accept what one source's window gap lost, so it is read again")
    accept.add_argument("id", help="the id of the configured source")
    migrate = sub.add_parser("migrate", help="copy the state document from the configured store to another one")
    # Both spellings of the global option work for this command, and a default here would overwrite a
    # ``--config`` given before the subcommand: SUPPRESS leaves the namespace as the global parser set it.
    migrate.add_argument(
        "--config", type=Path, default=argparse.SUPPRESS, help="YAML config path (default: the global --config)"
    )
    migrate.add_argument(
        "--to",
        required=True,
        help="target store: sqlite:///path/to/state.db or postgresql://host/database",
    )
    sources = sub.add_parser("sources", help="inspect the built-in source catalogue, or test one configured source")
    sources_sub = sources.add_subparsers(dest="sources_command", required=True)
    sources_sub.add_parser("list", help="print every built-in kind with its keys (no config file needed)")
    test = sources_sub.add_parser("test", help="fetch one configured source and print its items; nothing is sent")
    test.add_argument("id", help="the id of the configured source")
    test.add_argument("--limit", type=_non_negative, default=10, metavar="N", help="items to print (default 10)")
    sub.add_parser(
        "healthcheck",
        help="probe /healthz on this instance's own web port and exit 0 when it answers 200 (container probe)",
    )
    check = sub.add_parser(
        "check",
        help="validate config, overlay, watchlist, and environment secrets offline (no network, no state writes)",
    )
    check.add_argument(
        "--config", type=Path, default=argparse.SUPPRESS, help="YAML config path (default: the global --config)"
    )
    check_update = sub.add_parser(
        "check-update",
        help="check GitHub Releases for a newer version (no config, secret, or state needed)",
    )
    check_update.add_argument("--json", action="store_true", help="emit deterministic single-line JSON output")
    return parser


def _terminal(value: object) -> str:
    """One source-controlled field made safe for a tab-separated terminal line.

    A feed's ``guid``, title and link are remote input: an embedded ``ESC`` sequence would drive the
    operator's terminal, and a tab or newline would forge another field or another record. Control
    characters are shown as their escapes rather than dropped, so a surprising source stays visible in
    the output instead of silently changing it.
    """
    out: list[str] = []
    for char in str(value):
        if char == "\t":
            out.append("\\t")
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char.isprintable():
            out.append(char)
        elif ord(char) <= 0xFF:
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(f"\\u{ord(char):04x}")
    return "".join(out)


def _list_sources() -> int:
    """The catalogue without a config file or any secret, so it is dispatched before ``load_config``."""
    for kind, spec in SOURCE_SPECS.items():
        print(f"{kind}: {spec.summary}")
        print(f"  required: {', '.join(spec.required) or '(none)'}")
        print(f"  optional: {', '.join(spec.optional) or '(none)'}")
        print(f"  docs: {spec.docs_anchor}")
    return 0


def _check_update(args: argparse.Namespace, http: Http) -> int:
    """Compare the running version with the newest GitHub release, without reading config or state."""
    try:
        result = updates.check_for_update(http)
    except updates.UpdateCheckError as exc:
        LOG.error("check-update: %s", exc)
        return 1
    if args.json:
        print(json.dumps(result, ensure_ascii=True, separators=(",", ":"), sort_keys=True))
        return 0
    current = result["current_version"]
    latest = result["latest_version"]
    if result["status"] == "update_available":
        print(f"update available: {current} -> {latest}")
        print(f"release: {result['release_url']}")
        print("upgrade: see docs/deployment.md#image-tags-updates-and-rollback")
    elif result["status"] == "dev_build":
        print(f"dev build: {current} (latest release {latest})")
        print(f"release: {result['release_url']}")
    else:
        print(f"up to date: {current} (latest {latest})")
    return 0


def _web_port(config_path: Path, env: Mapping[str, str] | None = None) -> int:
    """The port the web UI binds, expanding ``${NAME}``, ``${NAME:-default}``, and ``${NAME_FILE}`` on ``web.port``.

    No overlay is merged and no other key is validated. Shares :func:`_int_option` with ``config_from_document``.
    Raises ``ConfigError``, with a message of one line, when the file cannot be read or holds no usable port.
    """
    import os

    try:
        document = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        # A parser error spans several lines, and a container runtime shows this text as one line of health output.
        raise ConfigError(f"cannot read {config_path}: {' '.join(str(exc).split())}") from exc
    if not isinstance(document, dict):
        raise ConfigError(f"{config_path} is not a mapping")
    web = document.get("web") or {}
    if not isinstance(web, dict):
        raise ConfigError("web must be a mapping")
    port = web.get("port", DEFAULT_WEB_PORT)
    if isinstance(port, str):
        port = _expand(port, os.environ if env is None else env)
    return _int_option(port, "web.port", 1, 65535)


def _healthcheck(config_path: Path, env: Mapping[str, str] | None = None) -> int:
    """The container probe: ask this instance's own web UI for ``/healthz`` on the loopback address.

    The image, the compose file and the quadlet all run this one command, so the probe has no shell, quoting or
    interpreter to get wrong. Only ``web.port`` is read, from the YAML file alone (:func:`_web_port`), so the
    probe fails for two reasons and no other: it cannot tell which port to ask, or ``/healthz`` does not answer
    200. ``/healthz`` is unauthenticated by design, so the request carries no credential, and it bypasses any
    proxy in the container's environment, which would otherwise carry a loopback request somewhere else. Exit 0 is
    an HTTP 200; every other outcome is 1 with one line saying why, which is the text a container runtime shows as
    the health output.
    """
    try:
        port = _web_port(config_path, env)
    except ConfigError as exc:
        LOG.error("healthcheck: config: %s", exc)
        return 1
    url = f"http://127.0.0.1:{port}/healthz"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=HEALTHCHECK_TIMEOUT) as response:
            status = response.status
    except urllib.error.HTTPError as exc:
        exc.close()
        LOG.error("healthcheck: %s answered %d", url, exc.code)
        return 1
    except (OSError, http.client.HTTPException) as exc:
        LOG.error("healthcheck: %s: %s", url, exc)
        return 1
    if status != 200:
        LOG.error("healthcheck: %s answered %d", url, status)
        return 1
    print(f"ok: {url} answered 200")
    return 0


def _storage_backend(cfg: Config) -> str:
    """The storage backend type name without any URL, path, host, or credential."""
    store = cfg.store()
    if isinstance(store, JsonStore):
        return "json"
    if isinstance(store, SqliteStore):
        return "sqlite"
    if isinstance(store, PostgreSqlStore):
        return "postgresql"
    return type(store).__name__.lower()


def _format_duration(seconds: int) -> str:
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def _format_quiet_hours(window: QuietHours | None) -> str:
    if window is None:
        return "disabled"
    start_hour, start_minute = divmod(window.start, 60)
    end_hour, end_minute = divmod(window.end, 60)
    return f"{start_hour:02d}:{start_minute:02d}-{end_hour:02d}:{end_minute:02d}"


def _summary_note(cfg: Config) -> str:
    """When the daily summary is built and where it goes, for ``check``: it matches by its tag, or not at all."""
    enabled = [str(entry["id"]) for entry in cfg.notifiers]
    chosen, rule = routing.select({"tag": "warning"}, cfg.routes, cfg.default_notifiers, enabled)
    note = (
        f"note: the daily summary is built at {cfg.warnings_at // 60:02d}:{cfg.warnings_at % 60:02d} local time and "
        f"goes to: {', '.join(chosen) or 'no enabled notifier'} ({rule})"
    )
    return note if cfg.panel_url else f"{note}; without panel_url it has no link"


def _local_timezone_label(now: float) -> str:
    """The process's local timezone name and UTC offset at ``now``, so operators can verify ``TZ`` for quiet hours."""
    moment = datetime.datetime.fromtimestamp(now).astimezone()
    name = moment.tzname() or "local"
    offset = moment.utcoffset()
    if offset is None:
        return name
    sign = "+" if offset >= datetime.timedelta(0) else "-"
    hours, minutes = divmod(int(abs(offset).total_seconds()) // 60, 60)
    return f"{name}, UTC{sign}{hours:02d}:{minutes:02d}"


def _check_watchlist(cfg: Config) -> str:
    """Validate the configured watchlist, or a watchlist beside ``state_path`` if one exists."""
    if cfg.watchlist_path is not None:
        policy = watchlist.load_policy(watchlist.active_path(cfg.watchlist_path, cfg.state_path))
        return f"configured ({len(policy.products)} product(s))"
    beside, exists = watchlist.resolve_document(cfg.state_path.with_name(watchlist.WATCHLIST_NAME))
    if exists:
        policy = watchlist.load_policy(beside)
        return f"saved ({len(policy.products)} product(s))"
    return "default"


def _check(config_path: Path, runtime: Runtime, environment: Mapping[str, str], *, clock: Callable[[], float]) -> int:
    """Validate watchlist, proxy allowlist, and optional environment secrets offline, then print a summary."""
    cfg = runtime.cfg
    try:
        watchlist_status = _check_watchlist(cfg)
        forwarded_allow_ips(environment)
        root_path(environment)
        env_secret(environment, "ADVISORY_RADAR_AUTH_TOKEN", minimum=MIN_SECRET_LENGTH)
        env_secret(environment, "ADVISORY_RADAR_WEBHOOK_SECRET", minimum=MIN_SECRET_LENGTH)
    except (ConfigError, SourceError) as exc:
        reason = log_safe(pipeline.redact(str(exc), secret_values(cfg)))
        LOG.error("check: %s", reason)
        return 1
    total_sources = len(runtime.document.get("sources") or [])
    total_notifiers = len(runtime.document.get("notifiers") or [])
    print(f"ok: config valid ({config_path})")
    print(f"overlay revision: {int(runtime.overlay['revision'])}")
    print(f"storage backend: {_storage_backend(cfg)}")
    print(f"poll interval: {_format_duration(cfg.poll_interval_seconds)}")
    print(f"pass budget: {_format_duration(cfg.pass_budget_seconds)}")
    print(f"quiet hours: {_format_quiet_hours(cfg.quiet_hours)} (local timezone: {_local_timezone_label(clock())})")
    print(f"sources: {len(runtime.sources)}/{total_sources} enabled")
    print(f"notifiers: {len(runtime.notifiers)}/{total_notifiers} enabled")
    print(f"watchlist: {watchlist_status}")
    print(f"level rule: {cfg.thresholds.level_rule}")
    print(f"include login required: {'true' if cfg.thresholds.include_login_required else 'false'}")
    print(f"warnings: {cfg.warnings}")
    if cfg.warnings == "panel" and any(route["match"].get("tag") == "warning" for route in cfg.routes):
        print("note: a route with tag warning gets only the few warnings that `warnings: panel` still sends")
    if cfg.warnings == "daily":
        print(_summary_note(cfg))
    return 0


def _test_source(cfg: Config, args: argparse.Namespace, http: Http, environment: Mapping[str, str], now: int) -> int:
    """Fetch one source with empty state, print what it returns, and touch nothing else.

    The empty state makes the fetch unconditional (no stored ``ETag``/cursor) and nothing is committed: no
    ``save_state``, no ``source.commit``, not even the state lock. A fault or a truncated window is the exit
    code, because a full window proves the source held more than it returned, and so is a window that reports
    documents it could not read.
    """
    from .sources import build_source

    entry = next((dict(candidate) for candidate in cfg.sources if candidate["id"] == args.id), None)
    if entry is None:
        LOG.error("sources test: no enabled source has id %r", args.id)
        return 1
    try:
        source = build_source(entry, environment)
    except (ValueError, KeyError) as exc:
        LOG.error("sources test: %s: %s", type(exc).__name__, exc)
        return 1
    try:
        window = pipeline.fetch_once(cfg, source, http, now)
    except Exception as exc:  # the command reports a source fault as its exit code, not a traceback
        LOG.error("sources test: %s: %s: %s", args.id, type(exc).__name__, exc)
        return 1
    if window.off:  # nothing was read, so this is not a source that works
        print(f"{args.id}: {_terminal(window.off)}")
        return 1
    for item in window.items[: args.limit]:
        print(f"{_terminal(item.guid)}\t{_terminal(item.title)}\t{_terminal(item.link)}")
    for problem in window.problems:  # what the source could not read; the items above are real
        print(f"problem: {_terminal(problem)}")
    print(f"{args.id}: {len(window.items)} item(s); truncated: {'yes' if window.truncated else 'no'}")
    return 1 if window.truncated or window.problems else 0


def _accept_gap(args: argparse.Namespace, environment: Mapping[str, str], *, now: int) -> int:
    """State-only, like the parked commands; the overlay is read because a source may be declared only there."""
    try:
        cfg, _, _ = read_config(args.config, environment, lenient=True)
    except (ConfigError, SourceError) as exc:
        LOG.error("config: %s", exc)
        return 1
    redactor = pipeline.attach_redaction(secret_values(cfg))
    store = cfg.store()
    try:
        if args.id not in cfg.declared_source_ids:
            LOG.error("accept-gap: no configured source has id %r", args.id)
            return 1
        with store.lock():
            if pipeline.accept_gap(store, args.id, now):
                return 0
        LOG.error("accept-gap: source %r is not in a window gap; nothing was changed", args.id)
        return 1
    except (SourceError, StoreUnavailable) as exc:
        LOG.error("%s; nothing was changed", exc)
        return 1
    finally:
        LOG.removeFilter(redactor)


def _reload_blocking(runtime: Runtime) -> None:
    """The SIGHUP action: rebuild off to the side and swap under the lock.

    A refused reload is logged and the process keeps running with the configuration it has: a
    typo in a mounted file must not turn a signal into an outage.
    """
    try:
        runtime.reload(blocking=True)
    except Exception as exc:  # a reload must be able to fail without taking the process down
        # The redaction filter removes exc_info from a record, so the reason is put into the message itself:
        # a refusal the operator cannot diagnose is barely better than a crash.
        reason = pipeline.redact(f"{type(exc).__name__}: {exc}", secret_values(runtime.cfg))
        LOG.error("reload refused; keeping the running configuration: %s", reason)
    else:
        LOG.info("reload applied: overlay revision %s", runtime.overlay["revision"])


def sighup_handler(runtime: Runtime) -> Callable[[int, object], threading.Thread]:
    """The SIGHUP handler: reload in a background thread and return it.

    A signal handler must not run a whole pass, and the thread it starts waits for the state lock.
    Returning the thread is harmless when a signal delivers it and lets a test join the work.
    """

    def handle(signum: int, frame: object) -> threading.Thread:
        LOG.info("SIGHUP: reloading the configuration")
        worker = threading.Thread(target=_reload_blocking, args=(runtime,), daemon=True)
        worker.start()
        return worker

    return handle


def install_sighup(runtime: Runtime) -> bool:
    """Register the reload handler on SIGHUP where the platform has one; returns whether it did."""
    if not hasattr(signal, "SIGHUP"):
        return False
    try:
        signal.signal(signal.SIGHUP, sighup_handler(runtime))
    except ValueError:  # a caller that runs main() off the main thread cannot own signal handlers
        LOG.warning("SIGHUP reload is unavailable outside the main thread")
        return False
    return True


def _migrate(cfg: Config, target_value: str) -> int:
    """Copy the state document from the configured store to ``--to``, refusing to overwrite a document.

    The source is only read, so no lock is taken: every store's save is atomic, which makes one ``load()`` a
    consistent snapshot even while a pass runs. The target is locked across the emptiness check *and* the
    save, because two migrations -- or a running instance -- could otherwise both see an empty target and the
    second would replace the first's document, destroying the only record of what had already been sent. The
    lock is what makes the check meaningful: no other writer can create the document between the two calls.
    """
    if target_value == cfg.storage:
        LOG.error("--to is the configured store, so a migration would move nothing")
        return 1
    try:
        target = store_for(target_value, cfg.state_path)
    except ValueError as exc:
        LOG.error("%s", exc)
        return 1
    source = cfg.store()
    try:
        document = source.load()
    except (SourceError, StoreUnavailable) as exc:
        LOG.error("%s", exc)
        return 1
    if document is None:
        LOG.error("%s holds no state document yet; nothing to migrate", source)
        return 1
    try:
        with target.lock():
            if target.load() is not None:
                LOG.error("%s already holds a state document; refusing to overwrite it", target)
                return 1
            target.save(document)
    except LockBusy:
        LOG.error("%s is locked by another writer; nothing was written", target)
        return 1
    except (SourceError, StoreUnavailable, OSError) as exc:
        LOG.error("%s", exc)
        return 1
    # Only the stores' reprs are shown: a PostgreSQL locator carries a password, and this line is output an
    # operator may paste into an issue.
    print(f"migrated the state document from {source} to {target}")
    return 0


def run_scheduler(
    runtime: Runtime,
    stopping: threading.Event,
    *,
    http: Http = urllib_http,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """One pass at a time, then wait the interval the live runtime reports.

    The configuration and the plugins are read together at the start of each pass, so a reload
    between two passes applies to the next one; a pass that already started keeps the plugins it
    was given, because swapping mid-pass could deliver one advisory through two configurations.
    """
    while not stopping.is_set():
        cfg, sources, notifiers = runtime.snapshot()
        try:
            code = pipeline.run_pass(cfg, sources, notifiers, http=http, clock=clock, sleep=sleep)
            if code:
                LOG.warning("pass exited %d; continuing on schedule", code)
        except Exception as exc:  # the schedule must survive any single bad pass
            # RedactFilter removes exc_info, so the class, frame and redacted reason go in the message itself.
            tb = exc.__traceback__
            while tb is not None and tb.tb_next is not None:
                tb = tb.tb_next
            if tb is not None:
                where = f" at {log_safe(Path(tb.tb_frame.f_code.co_filename).name)}:{tb.tb_lineno}"
            else:
                where = ""
            text = log_safe(pipeline.redact(str(exc), secret_values(cfg)))
            reason = f"{type(exc).__name__}{where}: {text}" if text else f"{type(exc).__name__}{where}"
            LOG.error("pass raised; continuing on schedule: %s", reason)
        _wait_for_next_pass(runtime, stopping)


def _wait_for_next_pass(runtime: Runtime, stopping: threading.Event) -> None:
    """Wait for the next pass, restarting the wait when a reload lands.

    The wait follows the *live* interval, not the one the finished pass ran under: shortening the interval
    and then sleeping out the old one would leave the scheduler idle while /readyz judges by the new
    interval and reports a healthy instance unready. The wake event is also what shutdown sets, so a stop is
    seen without waiting for the interval to expire.
    """
    while not stopping.is_set():
        # ``Event.wait`` raises ``OverflowError`` past ``TIMEOUT_MAX``, and this call sits outside the
        # scheduler's ``try``: the thread would end while the web process stayed up and ``/readyz`` stayed
        # green. A configuration cannot name such a pace (see ``MAX_INTERVAL_SECONDS``), but a ``Config``
        # built in code can, so the wait is clamped here as well.
        if runtime.wake.wait(min(runtime.cfg.poll_interval_seconds, threading.TIMEOUT_MAX)):
            runtime.wake.clear()
            continue
        return


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    http: Http = urllib_http,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    import os

    environment = os.environ if env is None else env
    args = _parser().parse_args(argv)
    if not LOG.handlers and not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="advisory-radar: %(levelname)s: %(message)s", stream=sys.stderr)
    # The catalogue is static and needs neither the config file nor a secret: listing it must not require
    # either, so it is dispatched before load_config.
    if args.command == "sources" and args.sources_command == "list":
        return _list_sources()
    if args.command == "check-update":
        return _check_update(args, http)
    if args.command == "healthcheck":
        # A probe needs the web port only: no source or notifier is built, only web.port's env/file reference is
        # read, no state is read and no lock is taken, so it can neither disturb a running pass nor be blocked.
        return _healthcheck(args.config, environment)
    if args.command == "migrate":
        try:
            cfg = load_config(args.config, environment, lenient=True)
        except ConfigError as exc:
            LOG.error("config: %s", exc)
            return 1
        redactor = pipeline.attach_redaction(secret_values(cfg))
        try:
            return _migrate(cfg, args.to)
        finally:
            LOG.removeFilter(redactor)
    if args.command in {"release-parked", "drop-parked"}:
        # State-only recovery. It needs the state path and nothing else: no source or notifier is built,
        # so an unrelated plugin with a missing credential cannot block recovery; the overlay cannot
        # change the state path, and an unreadable one must not block releasing a queue.
        try:
            cfg = load_config(args.config, environment, lenient=True)
        except ConfigError as exc:
            LOG.error("config: %s", exc)
            return 1
        redactor = pipeline.attach_redaction(secret_values(cfg))
        store = cfg.store()
        try:
            with store.lock():
                return core.manage_parked(store, release=args.command == "release-parked", now=int(clock()))
        except StoreUnavailable as exc:
            LOG.error("%s; the queue was not changed", exc)
            return 1
        finally:
            LOG.removeFilter(redactor)
    if args.command == "accept-gap":
        return _accept_gap(args, environment, now=int(clock()))
    if args.command == "sources":
        # `sources test` builds only the source it tests: an unrelated plugin with a missing
        # credential or an unbuildable field must not block inspecting one feed.
        try:
            cfg, _, _ = read_config(args.config, environment)
        except ConfigError as exc:
            LOG.error("config: %s", exc)
            return 1
        redactor = pipeline.attach_redaction(secret_values(cfg))
        try:
            return _test_source(cfg, args, http, environment, int(clock()))
        finally:
            LOG.removeFilter(redactor)
    try:
        runtime = Runtime.build(args.config, environment, clock=clock)
    except ConfigError as exc:
        LOG.error("config: %s", exc)
        return 1
    try:
        if args.command == "check":
            return _check(args.config, runtime, environment, clock=clock)
        if args.command == "test-notify":
            entry = notifiers.delivery_test_entry(runtime.cfg.language)
            statuses = []
            for notifier in runtime.notifiers:
                try:
                    status = notifier.send(entry, http)
                except Exception as exc:  # report a failed test without skipping later destinations
                    LOG.error("notifier %s raised %s: %s", notifier.id, type(exc).__name__, exc)
                    status = 0
                statuses.append(status)
            LOG.info(
                "test-notify: %s", ", ".join(f"{n.id}={s}" for n, s in zip(runtime.notifiers, statuses, strict=True))
            )
            return 0 if runtime.notifiers and all(200 <= s < 300 for s in statuses) else 1
        if args.command == "run":
            from .web import create_app

            def one_pass(lock_blocking: bool = True) -> int:
                """The web UI's "run now", from the same live snapshot the schedule uses."""
                cfg, sources, notifiers = runtime.snapshot()
                return pipeline.run_pass(
                    cfg, sources, notifiers, http=http, clock=clock, sleep=sleep, lock_blocking=lock_blocking
                )

            try:
                app = create_app(runtime, environment, run_pass=one_pass)
                forwarded = forwarded_allow_ips(environment)
                prefix = root_path(environment)
            except ConfigError as exc:
                # A missing, short or unreadable auth token or webhook secret, or a proxy list that trusts every
                # client, is a startup error like a bad configuration file: one line, exit 1, and no scheduler or
                # server was started.
                LOG.error("config: %s", exc)
                return 1
            stopping = threading.Event()
            thread = threading.Thread(
                target=run_scheduler,
                args=(runtime, stopping),
                kwargs={"http": http, "clock": clock, "sleep": sleep},
                daemon=True,
            )
            install_sighup(runtime)
            thread.start()
            import uvicorn

            LOG.info("web UI on http://%s:%d", runtime.cfg.web_host, runtime.cfg.web_port)
            try:
                uvicorn.run(
                    app,
                    host=runtime.cfg.web_host,
                    port=runtime.cfg.web_port,
                    log_level="warning",
                    forwarded_allow_ips=forwarded,
                    root_path=prefix,
                )
            finally:
                # Shutdown is not a reason to fetch and notify again: stop the schedule and leave. The wake
                # event ends the wait between passes so the thread is not joined while asleep.
                stopping.set()
                runtime.wake.set()
                thread.join(timeout=5)
            return 0
        return pipeline.run_pass(
            runtime.cfg,
            runtime.sources,
            runtime.notifiers,
            http=http,
            clock=clock,
            sleep=sleep,
            dry_run=args.command == "dry-run",
        )
    finally:
        runtime.detach_redaction()
