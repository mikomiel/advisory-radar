"""Built-in notifier plugins: Apprise gateway, Discord webhook, generic webhook, log.

A generic ``webhook`` notifier may carry a ``secret``. With one set, every request is signed so a receiver
can tell a message this instance sent from one an attacker composed against the same URL:

``X-ADR-Timestamp``
    The Unix time the request was signed, as decimal seconds (the integer part of the clock).
``X-ADR-Signature``
    ``sha256=`` followed by the lowercase hex HMAC-SHA256 of ``timestamp + "." + body``, keyed with the
    secret. ``body`` is the exact byte string POSTed, never a re-serialisation of it.

The body is serialised once, signed, and sent as that same byte string. JSON has more than one spelling of
the same document (spacing, escaping, key order), so signing a second serialisation would produce a signature
the receiver could not reproduce from the bytes it received.

Verification recipe for a receiver:

1. Read ``X-ADR-Timestamp`` and ``X-ADR-Signature`` and refuse the request when either is missing.
2. Parse the timestamp as decimal integer seconds and refuse it when ``abs(now - timestamp) > 300`` (five
   minutes). The signature itself stays valid forever, so the timestamp is the replay bound; a receiver may
   use a smaller window, but it must allow enough for network and queueing delay.
3. Read the raw request body as bytes, exactly as received. Do not parse and re-encode it, and do not sign a
   field parsed out of it: either would compare over different bytes.
4. Compute ``hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body,
   hashlib.sha256).hexdigest()`` and compare ``"sha256=" + digest`` with the header using
   ``hmac.compare_digest``. Never compare with ``==``: a byte-by-byte comparison leaks timing information.
5. Refuse the request when the comparison fails.

With no secret nothing above applies: no signature headers are sent, and the request is the same bytes and
headers as before signing existed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import re
import socket
import time
import urllib.parse
import uuid
from collections.abc import Callable

from . import messages
from .http import Http, log_safe, parse_json

#: The application logger: ``pipeline.attach_redaction`` installs the secret filter on it, and a logger
#: filter does not reach records created on a child logger, so a notifier must not log through its own.
LOG = logging.getLogger("advisory_radar")

#: The request headers a configured ``headers`` mapping may not spoof: the notifier writes them after merging
#: that mapping, case-insensitively, so a receiver can rely on the one value the code computed.
_SIGNATURE_HEADERS = frozenset({"x-adr-timestamp", "x-adr-signature"})


def _post(http: Http, url: str, headers: dict[str, str], body: bytes) -> int:
    status, _, _ = http("POST", url, {"Content-Type": "application/json", **headers}, body)
    return status


def _post_json(http: Http, url: str, headers: dict[str, str], payload: dict) -> int:
    return _post(http, url, headers, json.dumps(payload).encode())


def _signature(secret: str, timestamp: str, body: bytes) -> str:
    """``sha256=`` and the lowercase hex HMAC of ``timestamp + "." + body`` over the exact bytes sent.

    The secret is UTF-8 and the timestamp ASCII, which is the encoding the module docstring's recipe names:
    a receiver written in another language must be able to reproduce this byte for byte.
    """
    material = timestamp.encode("ascii") + b"." + body
    return "sha256=" + hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()


#: One token of the Markdown ``core.render`` writes: an escaped URL scheme, a lone backslash left where a digest
#: line was cut, an escaped character, our own ``<https://…>`` autolink, whole or cut, or a bold marker.
_MARKUP = re.compile(r"\\://|\\(?=(?::/?)?…)|\\([\\`*_\[\]()<>#|~!&+.-])|<((?i:https)://[^<>\s\\]*)(>?)|\*\*")


def to_plain(text: str) -> str:
    """The queued Markdown as plain text, for a channel that shows it raw.

    One left-to-right pass, so an escaped character is never read again as markup. A feed-supplied scheme gets a
    zero-width space, so a client that links bare URLs does not make a vendor's URL live; our own autolink becomes
    a normal URL. It is left out when ``_safe_click_url`` refuses the address, such as an IP address or an internal
    name, and when ``core.render`` cut it. The ``> `` quote prefix and the zero-width space after ``@`` stay.
    """

    def plain(match: re.Match) -> str:
        if match[0] == "\\://":
            return ":\u200b//"
        if match[2] and (not match[3] or _safe_click_url(match[2]) is None):
            return "…"
        return match[1] or match[2] or ""

    return _MARKUP.sub(plain, text)


class AppriseNotifier:
    """An Apprise API gateway: POST /notify/<key> as the key's login."""

    def __init__(self, notifier_id: str, url: str, key: str, password: str) -> None:
        self.id = notifier_id
        self.url = url.rstrip("/")
        self.key = key
        self.password = password

    def send(self, entry: dict, http: Http) -> int:
        credential = base64.b64encode(f"{self.key}:{self.password}".encode()).decode()
        url = f"{self.url}/notify/{urllib.parse.quote(self.key, safe='')}"
        status = _post_json(
            http,
            url,
            {"Authorization": f"Basic {credential}"},
            {"title": entry["title"], "body": entry["body"], "tag": entry["tag"], "format": "markdown"},
        )
        if status == 204:
            raise RuntimeError("Apprise reports no saved notification configuration (HTTP 204)")
        return status


class DiscordWebhookNotifier:
    """A Discord channel webhook; the message fits one 2000-character message."""

    def __init__(self, notifier_id: str, url: str) -> None:
        self.id = notifier_id
        self.url = url

    def send(self, entry: dict, http: Http) -> int:
        content = f"**{entry['title']}**{entry['body']}"
        # The zero-width space after ``@`` already breaks mentions; this tells Discord to parse none at all.
        return _post_json(http, self.url, {}, {"content": content[:1900], "allowed_mentions": {"parse": []}})


class LogNotifier:
    """Writes each message to the application log and delivers nothing, so a shadow run can record deliveries."""

    def __init__(self, notifier_id: str) -> None:
        self.id = notifier_id

    def send(self, entry: dict, http: Http) -> int:
        # Title and body are feed text. ``log_safe`` keeps the record on one line and is the escaped spelling
        # ``RedactFilter`` knows; ``%r`` would quote-escape a credential into a spelling it does not.
        title, body = to_plain(entry["title"]), to_plain(entry["body"])
        LOG.info("log notifier %s: [%s] %s %s", self.id, entry["tag"], log_safe(title), log_safe(body))
        return 200


class UnavailableNotifier:
    """Stands in for a notifier whose stored secret cannot be used: it sends nothing and is never a success.

    It is built, not left out: the delivery code takes its targets from the built notifiers, so without it a route
    that names two channels would drop this one's copy once the other accepts.
    """

    def __init__(self, notifier_id: str, reason: str) -> None:
        self.id = notifier_id
        self.reason = reason

    def send(self, entry: dict, http: Http) -> int:
        LOG.warning("notifier %s: nothing sent, secret missing: %s", self.id, self.reason)
        return 0


class WebhookNotifier:
    """Any JSON webhook: the full structured message is POSTed, signed when a secret is configured.

    ``clock`` is injectable so a test can pin the timestamp header; a deployment keeps the system clock. The
    body is encoded once here -- not by ``_post_json`` -- because the signature and the request must cover the
    very same bytes.
    """

    def __init__(
        self,
        notifier_id: str,
        url: str,
        headers: dict[str, str] | None = None,
        secret: str | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.id = notifier_id
        self.url = url
        self.headers = headers or {}
        self.secret = secret or None
        self.clock = clock

    def send(self, entry: dict, http: Http) -> int:
        payload = {
            "title": entry["title"],
            "body": entry["body"],
            "tag": entry["tag"],
            "kind": entry["kind"],
            "ids": entry["ids"],
            "link": entry.get("link", ""),
            "source": entry.get("source", ""),
        }
        body = json.dumps(payload).encode()
        headers = self.headers
        if self.secret:
            timestamp = str(int(self.clock()))
            # A configured header cannot shadow the computed pair: two spellings of one header would leave
            # which value the receiver reads to the HTTP stack.
            headers = {name: value for name, value in self.headers.items() if name.lower() not in _SIGNATURE_HEADERS}
            headers["X-ADR-Timestamp"] = timestamp
            headers["X-ADR-Signature"] = _signature(self.secret, timestamp, body)
        return _post(http, self.url, headers, body)


class MatrixWebhookNotifier:
    """A Matrix Hookshot/Element webhook: JSON ``{msgtype, text}`` (Markdown rendered by the bridge)."""

    def __init__(self, notifier_id: str, url: str) -> None:
        self.id = notifier_id
        self.url = url

    def send(self, entry: dict, http: Http) -> int:
        text = f"**{entry['title']}**\n{entry['body']}"
        payload = {"msgtype": "m.text", "text": text[:4000]}
        return _post_json(http, self.url, {}, payload)


_NON_PUBLIC_NAMES = frozenset({"localhost", "local", "internal", "home.arpa"})
_NON_PUBLIC_SUFFIXES = tuple(f".{name}" for name in _NON_PUBLIC_NAMES)


def non_public_name(host: str) -> bool:
    """Whether ``host`` is a name that cannot be on the public internet: a single label or a special-use suffix."""
    name = host.rstrip(".").lower()
    return "." not in name or name.endswith(_NON_PUBLIC_SUFFIXES) or name in _NON_PUBLIC_NAMES


def _safe_click_url(link: object) -> str | None:
    """Return ``link`` only when it is safe to send to ntfy as a ``click`` URL.

    Reuses ``core._public_https`` and ``core.HIDDEN_SOURCE_HOSTS`` so ``click`` obeys the same
    notification privacy guard as the rendered message body, and additionally rejects percent-encoded
    authorities, single-label hosts, IP literals (including shorthand/hex/octal IPv4 via
    ``socket.inet_aton``), and non-public names or suffixes.
    """
    from . import core

    if not isinstance(link, str) or not core._public_https(link):
        return None
    if "%" in urllib.parse.urlsplit(link).netloc:
        return None
    host = core._host(link)
    normalized = host.rstrip(".")
    if non_public_name(normalized):
        return None
    if host in core.HIDDEN_SOURCE_HOSTS or normalized in core.HIDDEN_SOURCE_HOSTS:
        return None
    try:
        ipaddress.ip_address(normalized)
        return None
    except ValueError:
        pass
    try:
        socket.inet_aton(normalized)
        return None
    except OSError:
        return link


#: ntfy's documented message limit is in bytes; the character limit is the older, narrower cap.
_NTFY_MESSAGE_CHARS = 3500
_NTFY_MESSAGE_BYTES = 4096
_LIVE_URL = re.compile(r"https?://\S+", re.IGNORECASE)


def _fit_message(text: str, link: object, chars: int = _NTFY_MESSAGE_CHARS, size: int = _NTFY_MESSAGE_BYTES) -> str:
    """``text`` within ``chars`` characters and ``size`` bytes, keeping the link it printed.

    The cut never splits a character or a URL: a URL that does not fit is left out whole.
    """

    def cut(count: int, room: int) -> str:
        kept = text[:count].encode()[:room].decode(errors="ignore")
        for url in _LIVE_URL.finditer(text):
            if url.start() < len(kept) <= url.end():  # also a whole one: the ellipsis behind it would join it
                return text[: url.start()]
        return kept

    if len(text) <= chars and len(text.encode()) <= size:
        return text
    head = cut(chars - 1, size - 3)
    url = link.replace("@", "%40") if isinstance(link, str) else ""  # the spelling ``core._autolink`` prints
    tail = f"…\n{url}"
    if not url or url not in text or url in head or len(tail) > chars or len(tail.encode()) > size:
        return head + "…"
    return cut(chars - len(tail), size - len(tail.encode())) + tail


def _non_blank_optional(value: str | None, name: str, notifier_id: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"ntfy notifier {notifier_id!r}: {name} must not be blank")
    return value


class NtfyNotifier:
    """An ntfy topic: POST to the JSON publish endpoint, with optional Bearer or Basic auth."""

    def __init__(
        self,
        notifier_id: str,
        url: str,
        topic: str,
        priority: int = 3,
        token: str | None = None,
        username: str | None = None,
        password: str | None = None,
    ) -> None:
        self.id = notifier_id
        # The structured publish API posts to the server root with the topic in the document; posting the JSON
        # to /<topic> would publish it as message text.
        self.url = url.rstrip("/")
        self.topic = topic
        self.priority = priority
        self.token = _non_blank_optional(token, "token", notifier_id)
        self.username = _non_blank_optional(username, "username", notifier_id)
        self.password = _non_blank_optional(password, "password", notifier_id)
        has_basic = self.username is not None or self.password is not None
        if self.token is not None and has_basic:
            raise ValueError(f"ntfy notifier {notifier_id!r}: configure either token or username/password, not both")
        if (self.username is None) != (self.password is None):
            raise ValueError(f"ntfy notifier {notifier_id!r}: username and password must both be set")
        if self.token is not None:
            self._authorization: str | None = f"Bearer {self.token}"
        elif self.username is not None and self.password is not None:
            credential = base64.b64encode(f"{self.username}:{self.password}".encode()).decode("ascii")
            self._authorization = f"Basic {credential}"
        else:
            self._authorization = None

    def send(self, entry: dict, http: Http) -> int:
        # JSON publishing, not Title/X-Title headers: http.client encodes header values as Latin-1, so an em
        # dash or CJK title in a header fails on every retry and the message parks. The JSON body is UTF-8.
        headers = {"Authorization": self._authorization} if self._authorization is not None else {}
        title = to_plain(entry["title"])
        payload = {
            "topic": self.topic,
            "title": title[:250],
            "message": _fit_message(to_plain(entry["body"]).lstrip("\n") or title, entry.get("link")),
            "priority": self.priority,
            "tags": [entry["tag"]],
        }
        if (click := _safe_click_url(entry.get("link"))) is not None:
            payload["click"] = click
        return _post_json(http, self.url, headers, payload)


class GotifyNotifier:
    """A Gotify server: POST /message with the application token in X-Gotify-Key."""

    def __init__(self, notifier_id: str, url: str, token: str, priority: int = 5) -> None:
        self.id = notifier_id
        self.url = f"{url.rstrip('/')}/message"
        self.token = token
        self.priority = priority

    def send(self, entry: dict, http: Http) -> int:
        return _post_json(
            http,
            self.url,
            {"X-Gotify-Key": self.token},
            {
                "title": to_plain(entry["title"]),
                "message": entry["body"],
                "priority": self.priority,
                "extras": {"client::display": {"contentType": "text/markdown"}},
            },
        )


class PushoverNotifier:
    """Pushover's message API: the application token and the user or group key travel in the JSON body."""

    _URL = "https://api.pushover.net/1/messages.json"

    def __init__(self, notifier_id: str, token: str, key: str, priority: object = 0) -> None:
        self.id = notifier_id
        self.token = token
        self.key = key
        # Compared as text: an environment expansion yields a string, and ``int()`` would accept 1.5 and ``true``.
        # The value is not echoed, because it may come from the environment.
        if str(priority).strip() not in {"-2", "-1", "0", "1"}:
            raise ValueError(
                f"pushover notifier {notifier_id!r}: priority must be an integer from -2 to 1 "
                "(2 is emergency priority, which needs receipt handling and is not supported)"
            )
        self.priority = int(str(priority))

    def send(self, entry: dict, http: Http) -> int:
        title = to_plain(entry["title"])
        link = _safe_click_url(entry.get("link"))
        payload = {
            "token": self.token,
            "user": self.key,
            "title": title[:250],
            # The API refuses an empty message.
            "message": _fit_message(to_plain(entry["body"]).strip() or title, link, 1024),
            "priority": self.priority,
        }
        if link is not None and len(link) <= 512:
            payload["url"] = link
            payload["url_title"] = "Advisory"
        status, _, body = http("POST", self._URL, {"Content-Type": "application/json"}, json.dumps(payload).encode())
        # A 200 whose body was lost or is not JSON still counts: sending again would repeat the alert.
        answer = parse_json(body) if status == 200 else None
        if isinstance(answer, dict) and answer.get("status") != 1:
            raise RuntimeError("Pushover did not accept the message (HTTP 200 without status 1)")
        return status


class SlackWebhookNotifier:
    """A Slack incoming webhook: vendor text goes only into ``plain_text`` objects and the escaped fallback."""

    def __init__(self, notifier_id: str, url: str) -> None:
        self.id = notifier_id
        self.url = url
        if url and not str(url).lower().startswith("https://"):
            raise ValueError(f"slack_webhook notifier {notifier_id!r}: url must be an https URL")

    def send(self, entry: dict, http: Http) -> int:
        def plain(text: str, limit: int) -> dict:
            return {"type": "plain_text", "text": text[:limit], "emoji": False}

        title = to_plain(entry["title"])
        body = to_plain(entry["body"]).strip() or title
        blocks = [
            {"type": "header", "text": plain(title, 150)},
            {"type": "section", "text": plain(_fit_message(body, entry.get("link"), 3000, 12000), 3000)},
        ]
        if (link := _safe_click_url(entry.get("link"))) is not None:
            # The guard already refuses ``<``, ``>`` and ``|``, so the URL cannot end the link early.
            text = f"<{html.escape(link, quote=False)}|Advisory>"
            if len(text) <= 3000:  # Slack refuses the whole message for an oversized block
                blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": text}})
        payload = {"text": html.escape(title, quote=False), "mrkdwn": False, "blocks": blocks}
        return _post_json(http, self.url, {}, payload)


#: Characters of one Matrix message. ``_fit_message`` also caps it at 4096 UTF-8 bytes, so even with every byte
#: JSON-escaped the request stays far below the 64 KiB event limit.
_MATRIX_MESSAGE_CHARS = 4000


def _matrix_txn_id(entry: dict) -> str:
    """The transaction id of one message: the same on every retry, so a lost answer does not post it twice.

    Only what delivery never rewrites goes in, not the attempt bookkeeping. The queue time separates equal texts
    queued at different times. A message with no queue clock, such as a test send, is never the same message
    twice, so it gets a random part instead.
    """
    stamp = entry.get("queued_at") or entry.get("first_attempt_at") or uuid.uuid4().hex
    identity = [stamp, entry.get("kind"), entry.get("ids"), entry["title"], entry["body"]]
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


class MatrixNotifier:
    """A Matrix room through the client-server API: ``PUT .../rooms/{room}/send/m.room.message/{txnId}``."""

    def __init__(self, notifier_id: str, url: str, token: str, room: str) -> None:
        # The value is not echoed, because it may come from the environment.
        if str(room).startswith("#"):
            raise ValueError(
                f"matrix notifier {notifier_id!r}: room is an alias; use the room id, which starts with '!'"
            )
        if not str(room).startswith("!"):
            raise ValueError(f"matrix notifier {notifier_id!r}: room must be a room id, which starts with '!'")
        self.id = notifier_id
        self.url = f"{url.rstrip('/')}/_matrix/client/v3/rooms/{urllib.parse.quote(str(room), safe='')}"
        self.token = token

    def send(self, entry: dict, http: Http) -> int:
        text = f"{to_plain(entry['title'])}\n{to_plain(entry['body']).strip()}".strip()
        payload = {
            "msgtype": "m.text",
            "body": _fit_message(text, entry.get("link"), _MATRIX_MESSAGE_CHARS),
            # An empty object says that nobody is mentioned, so "@room" in vendor text does not notify the room
            # (Client-Server API, "User and room mentions").
            "m.mentions": {},
        }
        status, _, _ = http(
            "PUT",
            f"{self.url}/send/m.room.message/{_matrix_txn_id(entry)}",
            {"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"},
            json.dumps(payload).encode(),
        )
        return status


def _smtp_header_value(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"smtp {name} must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"smtp {name} must not be empty")
    if "\r" in cleaned or "\n" in cleaned:
        raise ValueError(f"smtp {name} must not contain newline characters")
    return cleaned


def _smtp_recipients(raw: object) -> list[str]:
    if isinstance(raw, list):
        if not all(isinstance(item, str) for item in raw):
            raise ValueError("smtp to must be a comma-separated string or list of addresses")
        parts = raw
    elif isinstance(raw, str):
        parts = raw.split(",")
    else:
        raise ValueError("smtp to must be a comma-separated string or list of addresses")
    recipients = [_smtp_header_value(item, "to") for item in parts if item.strip()]
    if not recipients:
        raise ValueError("smtp to must contain at least one recipient")
    return recipients


class SmtpNotifier:
    """Email via SMTP (stdlib smtplib; runs in the caller's thread)."""

    def __init__(
        self,
        notifier_id: str,
        host: str,
        port: int,
        from_addr: str,
        to: list[str],
        username: str | None,
        password: str | None,
        starttls: bool,
        implicit_tls: bool,
    ) -> None:
        self.id = notifier_id
        self.host = host
        self.port = port
        self.from_addr = _smtp_header_value(from_addr, "from")
        if not to:
            raise ValueError("smtp to must contain at least one recipient")
        self.to = [_smtp_header_value(addr, "to") for addr in to]
        self.username = username
        self.password = password
        self.starttls = starttls
        self.implicit_tls = implicit_tls

    def send(self, entry: dict, http: Http) -> int:
        import email.utils
        import smtplib
        import ssl
        from email.message import EmailMessage

        message = EmailMessage()
        message["Subject"] = to_plain(entry["title"])
        message["From"] = self.from_addr
        message["To"] = ", ".join(self.to)
        message["Date"] = email.utils.formatdate(localtime=True)
        message["Message-ID"] = email.utils.make_msgid()
        message.set_content(to_plain(entry["body"]))

        # A validating context: without it smtplib does not check the server's certificate, and an
        # interception would hand over the configured credentials and silently swallow the message.
        context = ssl.create_default_context()
        try:
            if self.implicit_tls:  # port 465: TLS from the first byte
                with smtplib.SMTP_SSL(self.host, self.port, timeout=30, context=context) as smtp:
                    self._login(smtp)
                    refused = smtp.send_message(message)
            else:
                with smtplib.SMTP(self.host, self.port, timeout=30) as smtp:
                    if self.starttls:  # port 587: plain greeting, then an upgrade
                        smtp.starttls(context=context)
                        smtp.ehlo()
                    self._login(smtp)
                    refused = smtp.send_message(message)
            # send_message returns {} on full success and a refusal per rejected recipient: a partial send is
            # not a delivery, and acknowledging it would drop the alert from pending.
            if refused:
                count = len(refused) if isinstance(refused, dict) else 1
                LOG.warning("smtp: %d recipient(s) refused the message", count)
                return 0
            return 200
        except (OSError, smtplib.SMTPException) as exc:
            code = getattr(exc, "smtp_code", None)
            if isinstance(code, int):
                LOG.warning("smtp %s: delivery failed (%s, code %d)", log_safe(self.id), type(exc).__name__, code)
            elif isinstance(exc, OSError) and exc.errno is not None:
                LOG.warning("smtp %s: delivery failed (%s, errno %d)", log_safe(self.id), type(exc).__name__, exc.errno)
            else:
                LOG.warning("smtp %s: delivery failed (%s)", log_safe(self.id), type(exc).__name__)
            return 0

    def _login(self, smtp) -> None:
        if self.username:
            smtp.login(self.username, self.password or "")


def _bool(value: object, name: str) -> bool:
    """A YAML boolean, accepting the documented string spellings an environment expansion produces.

    ``bool("false")`` is ``True`` and an unrecognised spelling would otherwise silently mean "off" - which for
    ``use_tls`` would authenticate over a plaintext connection, so an unknown value is rejected.
    """
    if isinstance(value, bool):
        return value
    lowered = str(value).strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off", ""}:
        return False
    raise ValueError(f"{name} must be true or false")


#: Config ``type`` -> builder(config dict, env) -> Notifier. Secret fields are
#: ``${VAR}`` placeholders resolved by config.load_config at load time.
NOTIFIER_BUILDERS = {
    "apprise": lambda cfg, env: AppriseNotifier(cfg["id"], cfg["url"], cfg.get("key", "alerts"), cfg["password"]),
    "discord_webhook": lambda cfg, env: DiscordWebhookNotifier(cfg["id"], cfg["url"]),
    "webhook": lambda cfg, env: WebhookNotifier(cfg["id"], cfg["url"], cfg.get("headers") or {}, cfg.get("secret")),
    "matrix_webhook": lambda cfg, env: MatrixWebhookNotifier(cfg["id"], cfg["url"]),
    "matrix": lambda cfg, env: MatrixNotifier(cfg["id"], cfg["url"], cfg["token"], cfg["room"]),
    "ntfy": lambda cfg, env: NtfyNotifier(
        cfg["id"],
        cfg["url"],
        cfg["topic"],
        int(cfg.get("priority", 3)),
        token=cfg.get("token"),
        username=cfg.get("username"),
        password=cfg.get("password"),
    ),
    "gotify": lambda cfg, env: GotifyNotifier(cfg["id"], cfg["url"], cfg["token"], int(cfg.get("priority", 5))),
    "pushover": lambda cfg, env: PushoverNotifier(cfg["id"], cfg["token"], cfg["key"], cfg.get("priority", 0)),
    "slack_webhook": lambda cfg, env: SlackWebhookNotifier(cfg["id"], cfg["url"]),
    "smtp": lambda cfg, env: SmtpNotifier(
        cfg["id"],
        cfg["host"],
        int(cfg.get("port", 587)),
        cfg["from"],
        _smtp_recipients(cfg["to"]),
        cfg.get("username"),
        cfg.get("password"),
        # `use_tls: true` is STARTTLS on the submission port (587); implicit TLS (465) is `implicit_tls: true`.
        starttls=_bool(cfg.get("use_tls", True), "use_tls"),
        implicit_tls=_bool(cfg.get("implicit_tls", False), "implicit_tls"),
    ),
    "log": lambda cfg, env: LogNotifier(cfg["id"]),
}


def build_notifier(cfg: dict, env: dict[str, str]):
    kind = cfg.get("type")
    builder = NOTIFIER_BUILDERS.get(kind or "")
    if builder is None:
        builtins = ", ".join(sorted(NOTIFIER_BUILDERS))
        # No value in the message: `type` is expanded from the environment too, and the CLI logs this error.
        raise ValueError(f"unknown notifier type (id {cfg.get('id')!r}); built-ins: {builtins}")
    return builder(cfg, env)


def delivery_test_entry(language: str) -> dict:
    """The message a delivery test sends, in the configured language.

    ``advisory-radar test-notify`` and the web UI's "send test message" send this one message, so what a person sees
    on the confirmation page is what arrives. It is a ``warning``, so a route that selects on the tag treats it as
    any other warning, and it names no source or advisory: ``TEST`` stands where an identifier would.
    """
    return {
        "kind": "test",
        "tag": "warning",
        "title": messages.level_title(language, "warning", messages.text(language, "test.title")),
        "body": "\n" + messages.text(language, "test.body"),
        "ids": ["TEST"],
        "cves": [],
        "levels": {},
        "source": "advisory-radar",
        "link": "",
    }
