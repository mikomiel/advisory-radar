"""The settings overlay: a small JSON document applied over the YAML configuration.

``settings.json`` lives beside the state file (the writable volume), not beside the YAML
(``/config`` is mounted read-only), and holds only the thirteen keys the UI may change. The
overlay is merged into the YAML *before* ``config.load_config`` validates, so a value the
YAML would refuse is refused with the same message.

Storage and the overlay-specific shape rules live here; the merge and the configuration
validator own everything else. A secret-bearing notifier key may only be a ``${NAME}`` or
``${NAME_FILE}`` reference, ``headers`` cannot be written at all, and a source's
``secret_keys`` are references: a credential the validator knows how to name never reaches
this file. A notifier key that holds the stored-secret marker has its value in ``secrets.json``
(``secrets_store``), which :func:`save_settings` updates in the same transaction.

A reference in the overlay reads any variable of the process, and the overlay is written from
a browser session, so the YAML decides which variables it may name: ``overlay_references``
(see ``config.unlisted_overlay_references``), empty by default. That check needs the YAML, so
it runs where the two meet, when the overlay is merged; a source ``url`` is the one value that
is also shaped here, because a reference spliced into a URL is sent to a host the session chose:
the overlay may store only one whole reference there, and any other ``$`` is refused.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import re
import threading
from collections.abc import Mapping
from pathlib import Path

from .catalogue import SOURCE_SPECS
from .config import NOTIFIER_SECRET_KEYS, ConfigError, unlisted_overlay_references
from .secrets_store import read_records, secrets_path, updated_records, write_records
from .state import LockBusy, describe_schema, save_json, serialize_json, state_lock

LOG = logging.getLogger("advisory_radar")

#: The schema tag the stored document declares.
#: One form's read-check-write at a time in this process. The save itself is serialised across processes by
#: the sidecar lock :func:`save_settings` takes; this keeps two requests in one process from building the same
#: section twice. It is deliberately independent of the state lock, so a save still lands while a pass is running.
SETTINGS_LOCK = threading.RLock()
SETTINGS_SCHEMA = "advisory-radar-settings.v1"
#: The filename beside the state file; see :func:`settings_path`.
SETTINGS_NAME = "settings.json"
#: A file larger than this is refused before it is parsed.
MAX_SETTINGS_BYTES = 64 * 1024
#: The only keys the overlay may carry. Everything else stays in the YAML.
OVERLAY_KEYS = frozenset(
    {
        "notifiers",
        "sources",
        "sources_added",
        "poll_interval",
        "hidden_source_hosts",
        "routes",
        "default",
        "thresholds",
        "digest",
        "quiet_hours",
        "level_rule",
        "include_login_required",
        "warnings",
    }
)
#: Notifier keys that carry a credential: only a whole-value environment reference is accepted. One owner:
#: ``config`` lists them, and an id may not be composed from a variable that supplies one.
SECRET_KEYS = NOTIFIER_SECRET_KEYS
#: Exactly one ``${NAME}`` (optionally ``${NAME_FILE}``), with no surrounding text: a value with
#: ``https://host/${TOKEN}`` in it would still put the rest of a credential-bearing URL in the file.
SECRET_REFERENCE = re.compile(r"\$\{[A-Z_][A-Z0-9_]*(?:_FILE)?\}")


def is_reference(value: object) -> bool:
    """Whether a value is exactly one environment reference, e.g. ``${DISCORD_WEBHOOK_URL}``."""
    return isinstance(value, str) and SECRET_REFERENCE.fullmatch(value) is not None


def _url_reference_error(url: object) -> str | None:
    """Why an overlay-added source url may not carry a ``$``; ``None`` when it may.

    A url is sent wherever it points, so a reference inside one (``https://host/c?k=${NAME}``) is a variable
    the browser session chose to send to a host it chose, whether or not the variable is allowed: allowing
    ``FEED_TOKEN`` for a ``token`` field is not allowing it in someone else's query string. The overlay may
    store one whole reference as the url, which ``overlay_references`` then judges; a url that embeds one is
    written in the YAML. A literal ``$`` is refused with it, because nothing can tell it from a reference
    that failed to match and a feed address can write it as ``%24``.
    """
    if isinstance(url, str) and "$" in url and not is_reference(url):
        return (
            "a url may contain '$' only as one whole ${NAME} reference that overlay_references lists; "
            "write any other '$' as %24, or add the source in the YAML"
        )
    return None


def added_source_reference_error(entry: dict, allowed: frozenset[str]) -> str | None:
    """Why a source entry the overlay would add may not use the references it carries; ``None`` when it may.

    For the callers that act on an entry *before* it is saved -- a probe fetches it, a duplicate check resolves
    its host -- and so must refuse before the reference is expanded: a saved overlay is judged when it is merged,
    but a fetch or a DNS lookup of ``https://${SECRET}.attacker.example`` has already left by then. Names only,
    never a value.
    """
    message = _url_reference_error(entry.get("url"))
    if message is not None:
        return message
    unlisted = unlisted_overlay_references({"sources_added": [entry]}, {}, allowed)
    if unlisted:
        return "it references variables the YAML does not list under overlay_references: " + ", ".join(unlisted)
    return None


def validate_settings(settings: object) -> dict:
    """Refuse an overlay the runtime could not apply, without repeating the config validator.

    Only rules specific to the overlay live here: the thirteen-key allowlist, the reference-only secret
    rule, the shape of a YAML source's ``enabled``/``tag``/``thresholds``/``interval`` edit, and the shape of
    a complete source the overlay adds, whose url may embed no reference. Values the YAML validator checks --
    a poll interval, a per-source interval, a hidden-host list, a threshold number, a notifier's keys and its
    ``enabled`` boolean, a source's remaining keys, a route's match keys, whether a selected notifier is
    enabled, and the delivery policy -- are merged and left to it, so both sources of truth fail with one
    message.
    """
    if not isinstance(settings, dict):
        raise ConfigError("settings: the overlay must be a mapping")
    unknown = set(settings) - OVERLAY_KEYS
    if unknown:
        raise ConfigError(f"settings: unknown overlay keys {sorted(unknown)}")
    # ``routes`` and ``default`` are only type-checked here: their shape and the notifier membership are
    # judged by ``config._routing`` after the merge, where an overlay-added notifier is finally known.
    if "routes" in settings and not isinstance(settings["routes"], list):
        raise ConfigError("settings: routes must be a list of {match, notifiers} rules")
    if "default" in settings and not isinstance(settings["default"], list):
        raise ConfigError("settings: default must be a list of notifier ids")
    # The threshold numbers are judged by ``config._thresholds`` after the merge; here only the shape, so a
    # saved block is never a mapping the merge would have to guess at.
    if "thresholds" in settings and not isinstance(settings["thresholds"], dict):
        raise ConfigError("settings: thresholds must be a mapping of threshold name to number")
    if "notifiers" in settings:
        entries = settings["notifiers"]
        if not isinstance(entries, list):
            raise ConfigError("sources/notifiers must be lists")
        for entry in entries:
            if not isinstance(entry, dict):
                continue  # not a mapping: the config validator refuses it with its own message
            if "headers" in entry:
                raise ConfigError(
                    f"settings: notifier {entry.get('id')!r}: headers cannot be written by the overlay; "
                    "a mapping can carry a credential"
                )
            for key in SECRET_KEYS:
                if key in entry and not is_reference(entry[key]):
                    raise ConfigError(
                        f"settings: notifier {entry.get('id')!r}: {key} must be a ${{NAME}} or ${{NAME_FILE}} "
                        "reference; a literal secret is never stored"
                    )
    if "sources" in settings:
        sources = settings["sources"]
        if not isinstance(sources, dict):
            raise ConfigError("settings: sources must be a mapping of source id to enabled/tag/interval")
        for identifier, changes in sources.items():
            if not isinstance(changes, dict):
                raise ConfigError(f"settings: source {identifier!r} must map to enabled/tag/thresholds/interval")
            extra = set(changes) - {"enabled", "tag", "thresholds", "interval"}
            if extra:
                raise ConfigError(f"settings: source {identifier!r}: unknown keys {sorted(extra)}")
            if "tag" in changes and not isinstance(changes["tag"], str):
                raise ConfigError(f"settings: source {identifier!r}: tag must be a string")
            # The numbers are judged by ``config._thresholds`` after the merge, over the YAML's own block;
            # only the mapping shape is checked here, so a malformed saved block never reaches the merge.
            if "thresholds" in changes and not isinstance(changes["thresholds"], dict):
                raise ConfigError(
                    f"settings: source {identifier!r}: thresholds must be a mapping of threshold name to number"
                )
            # ``interval`` is format-checked by the merged configuration validator, where the YAML's own
            # ``interval`` is checked too: one owner for what a valid interval is.
    if "sources_added" in settings:
        _validate_added_sources(settings["sources_added"])
    return settings


def _validate_added_sources(added: object) -> None:
    """A complete source the overlay adds: a mapping with a literal id, a built-in type and its required keys.

    Credentials this module can recognise -- a kind's ``secret_keys`` -- must be references. A ``url`` is not
    one of them, but it is where those credentials are sent, so it may not embed a reference: see
    :func:`_url_reference_error`. Which variables a reference may name is judged by the merge, which has the YAML.

    A non-mapping is refused rather than skipped: ``config._merge_added_sources`` skips one it cannot read, so
    the entry would vanish between the two owners and the operator would see a saved source that never ran.
    """
    if not isinstance(added, list):
        raise ConfigError("settings: sources_added must be a list of complete source entries")
    seen: set[str] = set()
    for entry in added:
        if not isinstance(entry, dict):
            raise ConfigError("settings: every added source must be a mapping")
        identifier = entry.get("id")
        if not isinstance(identifier, str) or not identifier:
            raise ConfigError("settings: every added source needs a string id")
        if identifier in seen:
            raise ConfigError(f"settings: added source {identifier!r} is defined twice")
        if "$" in identifier:
            # The id is rendered on `/sources`, kept in the state's health map and used as a metric label on the
            # unauthenticated `/metrics` endpoint, so a reference here would publish the value it expands to.
            # A YAML-composed id stays allowed: that file is written by whoever runs the host.
            raise ConfigError(
                f"settings: added source {identifier!r}: the id must be literal text, not a ${{NAME}} reference"
            )
        seen.add(identifier)
        kind = entry.get("type")
        if not isinstance(kind, str) or kind not in SOURCE_SPECS:
            raise ConfigError(
                f"settings: added source {identifier!r} has no built-in type (want one of {sorted(SOURCE_SPECS)})"
            )
        missing = [
            key
            for key in SOURCE_SPECS[kind].required
            if not isinstance(entry.get(key), str) or not str(entry.get(key)).strip()
        ]
        if missing:
            # A complete entry, not a shape that only looks like one: a source missing a required key would be
            # stored and then fail the very build that saves it, with a bare KeyError from the builder.
            raise ConfigError(f"settings: added source {identifier!r} ({kind}) needs {', '.join(missing)}")
        for key in SOURCE_SPECS[kind].secret_keys:
            if key in entry and not is_reference(entry[key]):
                raise ConfigError(
                    f"settings: added source {identifier!r}: {key} must be a ${{NAME}} or ${{NAME_FILE}} "
                    "reference; a literal secret is never stored"
                )
        url_error = _url_reference_error(entry.get("url"))
        if url_error is not None:
            raise ConfigError(f"settings: added source {identifier!r}: {url_error}")
        # A per-source threshold block is ordinary numbers, but its shape is checked here too: the entry is
        # stored whole, so a stored block the merge cannot read would be written and only refused on reload.
        if "thresholds" in entry and not isinstance(entry["thresholds"], dict):
            raise ConfigError(
                f"settings: added source {identifier!r}: thresholds must be a mapping of threshold name to number"
            )


def fingerprint(settings: dict) -> str:
    """A stable hash of an overlay's settings, so an applied marker can name what it applied."""
    canonical = json.dumps(settings, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_settings_document(path: Path) -> dict:
    """The stored document, or an empty revision 0 when there is no file yet.

    An unreadable, oversized, non-JSON or wrong-schema file raises ``ConfigError`` naming it: a
    hand-edited overlay is never treated as absent and silently ignored.
    """
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return {"schema": SETTINGS_SCHEMA, "revision": 0, "updated_at": 0, "settings": {}}
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if size > MAX_SETTINGS_BYTES:
        raise ConfigError(f"{path} is larger than {MAX_SETTINGS_BYTES} bytes; refusing to parse it")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    try:
        document = json.loads(text)
    except (ValueError, RecursionError) as exc:
        # A hand-edited overlay can nest arrays past the decoder's limit: the page and the reload report an
        # unreadable overlay, and a save refuses instead of replacing the damaged file.
        raise ConfigError(f"{path} is not JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ConfigError(f"{path} is not a settings document")
    schema = document.get("schema")
    if schema != SETTINGS_SCHEMA:
        raise ConfigError(f"{path} declares {describe_schema(schema)}, not {SETTINGS_SCHEMA!r}")
    revision = document.get("revision")
    settings = document.get("settings")
    if not isinstance(revision, int) or isinstance(revision, bool) or not isinstance(settings, dict):
        raise ConfigError(f"{path} is not a settings document: revision and settings are missing")
    updated_at = document.get("updated_at", 0)
    return {
        "schema": SETTINGS_SCHEMA,
        "revision": revision,
        "updated_at": updated_at if isinstance(updated_at, int) and not isinstance(updated_at, bool) else 0,
        "settings": settings,
    }


def load_settings(path: Path) -> dict:
    """The overlay settings themselves; a missing file is an empty overlay."""
    return load_settings_document(path)["settings"]


class StaleSettings(ConfigError):
    """The overlay changed between the revision a save was rendered from and the save itself."""


def save_settings(
    path: Path,
    settings: dict,
    *,
    now: int,
    expected_revision: int | None = None,
    secrets: Mapping[str, Mapping[str, str]] | None = None,
) -> dict:
    """Validate, then atomically write the overlay; returns the stored document.

    The shape is checked first, so a literal secret cannot be written even by a caller that skipped
    the full merge. The read, the revision comparison, the increment and the replacement are one
    transaction under the sidecar lock beside ``path``: two processes that share the overlay cannot both
    read revision 0 and then both write revision 1. ``expected_revision`` is the revision the form was
    rendered from; a document that has moved on raises :class:`StaleSettings` and is left byte-identical.
    ``None`` keeps the unconditional write, still serialised by the lock. The lock is independent of the
    state lock, so a save still lands while a pass is running.

    ``secrets`` holds the credentials entered with this save, by notifier id and key; the overlay carries the marker
    in their place. ``secrets.json`` is written first. After a crash between the two writes the new record names a later
    revision than the overlay, so it counts as missing. The other order would leave an overlay pointing at a new
    destination beside the old values. When the overlay cannot be written, the earlier records are put back. Every save
    also removes the records no notifier uses, after the overlay is written, so a failed write loses no credential that
    is still in use. The overlay is the commit: a failure of that removal is logged, and the next save or start repeats
    it (:func:`remove_unused_secrets`). The first write drops the records of an unfinished save, because the revision of
    this one would make them count. A ``secrets.json`` that cannot be read as this program's own file is never
    replaced: a save that enters a credential is refused then.
    """
    validate_settings(settings)
    with state_lock(path):
        previous = load_settings_document(path)
        if expected_revision is not None and previous["revision"] != expected_revision:
            raise StaleSettings(
                f"the overlay changed since this page was loaded: revision {previous['revision']} is stored, "
                f"this save expected {expected_revision}"
            )
        document = {
            "schema": SETTINGS_SCHEMA,
            "revision": previous["revision"] + 1,
            "updated_at": int(now),
            "settings": settings,
        }
        # The reader refuses a file over the limit, so writing one would brick the next start. Check the
        # exact text that is about to be written, not the form body: JSON escaping can double a value.
        payload = serialize_json(document)
        if len(payload.encode("utf-8")) > MAX_SETTINGS_BYTES:
            raise ConfigError(
                f"the overlay would be {len(payload.encode('utf-8'))} bytes, more than the {MAX_SETTINGS_BYTES} "
                "the reader accepts; shorten a value"
            )
        secrets_file = secrets_path(path)
        records, damage = read_records(secrets_file)
        if damage and secrets:
            raise ConfigError(f"{damage}, so nothing was saved; move that file away and enter the credentials again")
        updated = updated_records(records, settings, secrets or {}, now=now, revision=document["revision"])
        first = {key: record for key, record in records.items() if record["revision"] <= previous["revision"]}
        first |= {key: updated[key] for key in secrets or {} if key in updated}
        if not damage and first != records:
            write_records(secrets_file, first)
        try:
            save_json(path, document)
        except OSError:
            if not damage and first != records:
                with contextlib.suppress(OSError):
                    write_records(secrets_file, records)
            raise
        if not damage and updated != first:
            try:
                write_records(secrets_file, updated)
            except OSError as exc:
                LOG.warning("settings saved, but a removed credential is still on the data volume: %s", exc)
        return document


def remove_unused_secrets(path: Path) -> None:
    """At a start, remove the credentials that no notifier of the overlay at ``path`` uses.

    A save that was cut short after the overlay was written leaves them, and nobody may ever save again. One that was
    cut short while it wrote ``secrets.json`` leaves its temporary file, which is never the live one: every writer
    holds this lock. Without an overlay file no record is removed: the file may be missing by mistake. A start does
    not wait for a save of another process.
    """
    secrets_file = secrets_path(path)
    try:
        temporary = f".{secrets_file.stem}-????????"  # the names that save_json gives
        if not secrets_file.exists() and not any(path.parent.glob(temporary)):
            return
        with state_lock(path, blocking=False):
            for left in path.parent.glob(temporary):
                left.unlink()
            if not path.exists():
                return
            records, damage = read_records(secrets_file)
            if damage:
                raise ConfigError(damage)
            newest = max((record["revision"] for record in records.values()), default=0)
            used = updated_records(records, load_settings(path), {}, now=0, revision=newest + 1)
            if used != records:
                write_records(secrets_file, used)
                LOG.info("removed the stored credentials that no notifier uses")
    except LockBusy:
        LOG.warning("a removed credential may still be on the data volume: another process is saving the settings")
    except (OSError, ConfigError) as exc:
        LOG.warning("a removed credential may still be on the data volume: %s", exc)


def settings_path(state_path: Path) -> Path:
    """The overlay sits beside the state file: ``/data`` is writable, ``/config`` is read-only."""
    return state_path.with_name(SETTINGS_NAME)
