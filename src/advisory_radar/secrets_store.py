"""``secrets.json``: notifier credentials the program stores for itself, beside ``settings.json``.

``settings.json`` never holds a credential. Where one is stored here, its key in the overlay holds the fixed marker
``${ADVISORY_RADAR_STORED_SECRET}`` (``config.STORED_SECRET_MARKER``), so a value that is expected but missing is
told apart from one nobody configured: without it, an ntfy notifier with no ``token`` would build and send
unauthenticated. Only a notifier that the overlay alone defines may use it; ``config`` enforces that.

Each record names the destination its values were entered for (:data:`DESTINATION_KEYS`). The overlay is written
from a browser session and can be edited by hand, so a value whose destination no longer matches counts as missing:
changing a host never sends an existing password to it.

A destination can be a stored value itself, so each record also names the overlay revision of the save that entered it.
The two files cannot be replaced in one step. A record from a later revision than the overlay beside it belongs to a
save that did not finish, or to an overlay that was restored without this file, and counts as missing.

The file is not encrypted. A key on the same volume would be read by whoever reads the file, and a key kept
elsewhere needs the same step from the operator as ``${NAME_FILE}``, which already keeps the value off the volume.

Nothing here raises for a missing, damaged or switched-off store. The notifier that needs a value becomes a
``notifiers.UnavailableNotifier``, which keeps its messages queued. No message in this module contains a value.
"""

from __future__ import annotations

import contextlib
import json
import re
import socket
import stat
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .catalogue import NOTIFIER_SPECS
from .config import STORED_SECRET_MARKER, ConfigError, _bool_option, stored_secret_keys
from .http import private_destination
from .notifiers import _bool, non_public_name
from .state import save_json, serialize_json

SECRETS_NAME = "secrets.json"
SCHEMA = "advisory-radar-secrets.v1"
MAX_SECRETS_BYTES = 64 * 1024
#: On unless this variable says otherwise. An environment variable, because a browser session cannot change it.
SWITCH_VARIABLE = "ADVISORY_RADAR_WEB_SECRETS"
#: The log filter and the pages replace every occurrence of a secret, so a very short one would mangle both.
MIN_VALUE_LENGTH = 8
MAX_VALUE_LENGTH = 4096

#: Per notifier type, every key that decides which connection or request URL receives the credentials, plus the
#: login name a password is paired with. ``matrix`` includes ``room``: it is part of the URL the token is presented
#: to, and the token may post in every room its account has joined. ``apprise`` includes ``key`` for both reasons.
#: A key that only shapes the message body (ntfy ``topic``, smtp ``to``) sends no credential elsewhere. Pushover has a
#: fixed endpoint, and its user key is a credential of its own.
DESTINATION_KEYS: dict[str, tuple[str, ...]] = {
    "apprise": ("url", "key"),
    "discord_webhook": ("url",),
    "webhook": ("url",),
    "matrix_webhook": ("url",),
    "matrix": ("url", "room"),
    "ntfy": ("url", "username"),
    "gotify": ("url",),
    "pushover": (),
    "slack_webhook": ("url",),
    "smtp": ("host", "port", "use_tls", "implicit_tls", "username"),
    "log": (),
}


def secrets_path(settings_path: Path) -> Path:
    """The file beside the overlay (and therefore beside the state file)."""
    return settings_path.with_name(SECRETS_NAME)


def enabled(env: Mapping[str, str]) -> bool:
    """Whether stored values may be used. An empty variable counts as unset, as a compose file passes one."""
    return _bool_option(env.get(SWITCH_VARIABLE, "").strip() or True, SWITCH_VARIABLE)


def _literal_address(host: str) -> tuple[str, ...]:
    """The address ``host`` spells without a lookup, so :func:`private_destination` can judge it offline."""
    host = host.rstrip(".")
    try:
        return (socket.inet_ntoa(socket.inet_aton(host)),)  # 127.1 and 0x7f000001 are addresses too
    except (OSError, UnicodeError):
        return (host,)


def clean_value(kind: str, key: str, value: object) -> str:
    """One entered value as it is stored: outer whitespace dropped, everything else unchanged, or ``ConfigError``.

    A ``url`` must be https and may not name a private address or a name that is never public. No host is resolved
    here, because this also runs when the file is read; the form that accepts a url resolves its host as the source
    forms do. A token goes into a header and an smtp password into ``AUTH``, which take ASCII only; ntfy encodes its
    password itself.
    """
    if not isinstance(value, str):
        raise ConfigError(f"{kind} {key}: the value must be text")
    text = value.strip()
    if not MIN_VALUE_LENGTH <= len(text) <= MAX_VALUE_LENGTH:
        raise ConfigError(f"{kind} {key}: the value must have {MIN_VALUE_LENGTH} to {MAX_VALUE_LENGTH} characters")
    if not text.isprintable():
        raise ConfigError(f"{kind} {key}: the value contains a control character")
    if text == STORED_SECRET_MARKER:
        raise ConfigError(f"{kind} {key}: enter the value itself, not the marker for a stored one")
    if not text.isascii() and (kind, key) != ("ntfy", "password"):
        raise ConfigError(f"{kind} {key}: the value may contain ASCII characters only")
    if key == "url":
        try:
            parts = urllib.parse.urlsplit(text)
            host = parts.hostname or ""
            valid = parts.scheme == "https" and parts.port != 0  # ``port`` raises on a bad one
            # The HTTP client would look up ``user:password@host`` as a name, and readers disagree about a backslash.
            valid = valid and "@" not in parts.netloc and not set(text) & {" ", "\\"}
        except ValueError:
            valid = False
        if not valid:
            raise ConfigError(f"{kind} {key}: the value must be an https URL without a user name in it")
        # Other spellings of an address (percent-encoding) reach the resolver as one.
        if "%" in host:
            raise ConfigError(f"{kind} {key}: write the host in ASCII letters, digits, dots and hyphens")
        if (":" not in host and non_public_name(host)) or private_destination(text, _literal_address):
            raise ConfigError(f"{kind} {key}: the URL points to a private or local address")
    return text


def without_tls(entry: Mapping[str, object]) -> bool:
    """Whether this smtp entry would send its password over a plain connection."""
    try:
        return not (_bool(entry.get("use_tls", True), "use_tls") or _bool(entry.get("implicit_tls", False), "tls"))
    except ValueError:
        return True


def _destination(entry: Mapping[str, object]) -> dict:
    """The destination as the overlay names it, in one spelling; a key that is absent or empty there is absent here.

    The notifier form writes every value back as text, so port 587 and "587", or true and "True", must be the same
    destination: an unchanged row that is saved again changes nothing.
    """
    found: dict[str, object] = {}
    for key in DESTINATION_KEYS[str(entry["type"])]:
        value = entry.get(key)
        if value is None or value == "":
            continue
        found[key] = str(value)
        if key in ("use_tls", "implicit_tls"):
            with contextlib.suppress(ValueError):  # a ``${NAME}`` reference is compared as written
                found[key] = _bool(value, key)
    return found


def destination_changed(before: Mapping[str, object], after: Mapping[str, object], record: Mapping | None) -> bool:
    """Whether an edit gives a notifier a new destination; going back to the one its values are stored for is none."""
    moved = _destination(after)
    return moved != _destination(before) and (record is None or record["dest"] != moved)


def _valid_record(identifier: str, record: object) -> bool:
    if re.fullmatch(r"[A-Za-z0-9._-]+", identifier) is None or not isinstance(record, dict):
        return False
    if set(record) != {"type", "dest", "values", "set_at", "revision"}:
        return False
    kind, dest, values, set_at = record["type"], record["dest"], record["values"], record["set_at"]
    if not isinstance(kind, str) or kind not in DESTINATION_KEYS or type(set_at) is not int:
        return False
    if type(record["revision"]) is not int:
        return False
    if not isinstance(dest, dict) or not set(dest) <= set(DESTINATION_KEYS[kind]):
        return False
    if not all(isinstance(value, str | int | float | None) for value in dest.values()):
        return False
    if not isinstance(values, dict) or not values or not set(values) <= set(NOTIFIER_SPECS[kind].secret_keys):
        return False
    try:
        return all(clean_value(kind, key, value) == value for key, value in values.items())
    except ConfigError:
        return False


def read_records(path: Path) -> tuple[dict[str, dict], str]:
    """The stored records and, when the file cannot be used, a fixed sentence that says so.

    One invalid record makes the whole file unusable: the program writes only valid ones, so the file is damaged or
    was edited by hand, and no part of it is evidence of what was entered. A file that does not exist is empty.
    """
    try:
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            return {}, ""
        if not stat.S_ISREG(mode):  # a link too: the save replaces the link and not what it leads to
            return {}, f"{SECRETS_NAME} is not a regular file"
        with path.open("rb") as stream:
            raw = stream.read(MAX_SECRETS_BYTES + 1)
    except OSError:
        return {}, f"{SECRETS_NAME} cannot be read"
    if len(raw) > MAX_SECRETS_BYTES:
        return {}, f"{SECRETS_NAME} is larger than {MAX_SECRETS_BYTES} bytes"
    try:
        document = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        document = None  # the decoder's own message can quote the content
    if isinstance(document, dict) and set(document) == {"schema", "notifiers"}:
        records = document["notifiers"]
        if (
            document["schema"] == SCHEMA
            and isinstance(records, dict)
            and all(_valid_record(identifier, record) for identifier, record in records.items())
        ):
            return records, ""
    return {}, f"{SECRETS_NAME} is damaged or was edited by hand"


def write_records(path: Path, records: dict[str, dict]) -> None:
    """Replace the file atomically with mode 0600, refusing one the reader would not accept."""
    document = {"schema": SCHEMA, "notifiers": records}
    if len(serialize_json(document).encode("utf-8")) > MAX_SECRETS_BYTES:
        raise ConfigError(f"{SECRETS_NAME} would be larger than {MAX_SECRETS_BYTES} bytes; remove a stored secret")
    save_json(path, document)


def updated_records(
    records: Mapping[str, dict],
    overlay: Mapping[str, object],
    entered: Mapping[str, Mapping[str, str]],
    *,
    now: int,
    revision: int,
) -> dict[str, dict]:
    """The records that belong to ``overlay`` once the ``entered`` values (notifier id, then key) are added.

    ``revision`` is the one this save gives the overlay. A record that already names it or a later one is left out: the
    save it came from did not finish. So is a record whose notifier is gone, has another type or no longer uses a
    stored value. For a notifier with entered values, the values not entered again are kept only while every
    destination key is unchanged, otherwise all of them must be entered: a kept value must never follow a destination
    it was not entered for.
    """
    entries = overlay.get("notifiers")
    users = {
        entry["id"]: entry
        for entry in (entries if isinstance(entries, list) else [])
        if isinstance(entry, dict) and isinstance(entry.get("id"), str) and stored_secret_keys(entry)
    }
    unused = sorted(set(entered) - set(users))
    if unused:
        raise ConfigError(f"no notifier uses the secret entered for: {', '.join(unused)}")
    result: dict[str, dict] = {}
    for identifier, entry in users.items():
        kind, keys = entry["type"], stored_secret_keys(entry)
        previous = records.get(identifier)
        if previous is not None and (previous["type"] != kind or previous["revision"] >= revision):
            previous = None
        kept = {key: value for key, value in previous["values"].items() if key in keys} if previous else {}
        new = entered.get(identifier)
        if not new:
            if previous and kept:
                result[identifier] = {**previous, "values": kept}
            continue
        where = f"notifier {identifier!r}"
        extra = sorted(set(new) - set(keys))
        if extra:
            raise ConfigError(f"{where}: {', '.join(extra)} is not marked as a stored secret")
        destination = _destination(entry)
        if not previous or previous["dest"] != destination or set(new) & set(DESTINATION_KEYS[kind]):
            kept = {}
        values = {**kept, **{key: clean_value(kind, key, value) for key, value in new.items()}}
        lacking = [key for key in keys if key not in values]
        if lacking:
            raise ConfigError(f"{where}: enter {', '.join(lacking)} too; the destination is new or has changed")
        # A ``${NAME}`` flag cannot be judged without the environment; :meth:`StoredSecrets.lookup` judges it.
        if kind == "smtp" and "$" not in f"{entry.get('use_tls')}{entry.get('implicit_tls')}" and without_tls(entry):
            raise ConfigError(f"{where}: a stored smtp password needs use_tls or implicit_tls")
        record = {"type": kind, "dest": destination, "values": values, "set_at": int(now), "revision": revision}
        if not _valid_record(identifier, record):
            raise ConfigError(f"{where}: its id or destination cannot be stored")
        result[identifier] = record
    return result


@dataclass(frozen=True)
class StoredSecrets:
    """What one configuration load may use from the store."""

    records: Mapping[str, dict] = field(default_factory=dict, repr=False)
    #: Why no record can be used, or empty. ``damaged`` is false when the operator switched the store off.
    problem: str = ""
    damaged: bool = False
    #: The revision of the overlay that the records are used with.
    revision: int = 0

    def all_values(self) -> list[str]:
        """Every stored value, used or not, for redaction."""
        return [value for record in self.records.values() for value in record["values"].values()]

    def lookup(self, entry: Mapping[str, object], expanded: Mapping[str, object]) -> tuple[dict[str, str], str]:
        """The values for the entry's marked keys, or none of them and the reason.

        The destination is compared as written (``entry``), because that is what a session can change. TLS is judged
        on ``expanded``, because that is what the connection will use.
        """
        if self.problem:
            return {}, self.problem
        record = self.records.get(str(entry["id"]))
        if record is None or record["type"] != entry["type"]:
            return {}, "no value is stored for this notifier"
        if record["revision"] > self.revision:
            return {}, "the save that stored the secret did not finish, or settings.json is older than it"
        if record["dest"] != _destination(entry):
            return {}, "the destination changed after the secret was stored"
        keys = stored_secret_keys(entry)
        lacking = [key for key in keys if key not in record["values"]]
        if lacking:
            return {}, f"no value is stored for {', '.join(lacking)}"
        if entry["type"] == "smtp" and without_tls(expanded):
            return {}, "a stored smtp password needs use_tls or implicit_tls"
        return {key: record["values"][key] for key in keys}, ""


def load(path: Path, env: Mapping[str, str], revision: int) -> StoredSecrets:
    """The store at ``path`` for the overlay with that ``revision``; switched off, the file is not opened."""
    if not enabled(env):
        return StoredSecrets(problem=f"stored secrets are switched off by {SWITCH_VARIABLE}")
    records, problem = read_records(path)
    return StoredSecrets(records, problem, damaged=bool(problem), revision=revision)
