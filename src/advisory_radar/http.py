"""HTTP transport, JSON parsing, log hygiene and message limits."""

from __future__ import annotations

import contextlib
import contextvars
import functools
import http.client
import io
import ipaddress
import json
import logging
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping

LOG = logging.getLogger("advisory_radar")
USER_AGENT = "advisory-radar (+https://github.com/mikomiel/advisory-radar)"
#: One Discord message holds 2000 characters; titles and bodies are capped below it.
MESSAGE_LIMIT = 2000

#: ``http(method, url, headers, body) -> (status, headers, body)``; status 0 is any network error. A GET reads a
#: document, so a body that cannot be received in full is an error: a truncated document is not the document. Any
#: other method is read for its status alone, so an answer whose status line arrived keeps that status when its
#: body is lost: reporting 0 for it would make the caller send the same request again.
Http = Callable[[str, str, Mapping[str, str], bytes | None], tuple[int, dict[str, str], bytes]]

#: urllib buffers at most this many bytes plus one, so no response exhausts memory.
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
#: The longest one socket operation (connect, send, a single receive) may wait.
HTTP_TIMEOUT = 30
#: How long a request may take, counted from just before the connection attempt. The timeout above bounds one
#: operation, so a peer that sends a byte every few seconds never trips it, and a name with several unreachable
#: addresses would take it once per address: either could hold a pass, and the state lock around it, for as long as
#: it likes. The connect to each address and the TLS handshake (``_create_connection``) and every receive of the
#: answer, whichever part of it: the status line, a header, a chunk-size line, a trailer or the body
#: (``_DeadlineReader``), are therefore capped at the time that is left. The send keeps ``HTTP_TIMEOUT`` alone, and
#: resolving the name cannot be capped at all.
HTTP_DEADLINE = 120
#: What the pass budget leaves for a request: set by ``request_ceiling`` around the calls a pass makes upstream, read
#: when a request starts. A context variable, so ``urllib_http`` keeps the four-argument ``Http`` shape every
#: plugin and test double is written against, and one thread's pass cannot cap another thread's request.
_CEILING: contextvars.ContextVar[Callable[[], float] | None] = contextvars.ContextVar(
    "advisory_radar_http_ceiling", default=None
)


@contextlib.contextmanager
def request_ceiling(remaining: Callable[[], float]) -> Iterator[None]:
    """Cap every request made inside the block at ``remaining()`` seconds, read as each request starts.

    The request then ends ``min(HTTP_DEADLINE, remaining())`` after it starts: the connect to each address, the TLS
    handshake and every wait for the answer are cut there, and none of them waits longer than ``min(HTTP_TIMEOUT,
    remaining())``. None is started once nothing remains.
    """
    token = _CEILING.set(remaining)
    try:
        yield
    finally:
        _CEILING.reset(token)


def ceiling_left() -> float | None:
    """The seconds the innermost ``request_ceiling`` allows now, or ``None`` outside one."""
    ceiling = _CEILING.get()
    return None if ceiling is None else ceiling()


#: One read of a body. Small enough that the deadline is checked often, large enough not to cost many calls.
_READ_CHUNK = 64 * 1024


def _arm(sock: socket.socket, deadline: float, timeout: float) -> None:
    """Let the socket's next operation wait ``timeout`` seconds or what is left before ``deadline``, if less.

    A socket timeout is relative: it starts again with every operation, so a deadline holds only if the timeout is set
    again before each one. Raises ``TimeoutError`` when nothing is left.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("the request did not finish before the deadline")
    sock.settimeout(min(timeout, remaining))


#: Longest message one finished log record may carry. Identities come from a feed, so a publisher can otherwise
#: hand this process a multi-megabyte line that nobody can read and a log pipeline has to store. The bound is
#: applied to the record *after* redaction, because that is the last point that sees it whole: shortening first
#: would leave the prefix of a configured credential where ``RedactFilter`` can no longer recognise and replace
#: it.
LOG_RECORD_LIMIT = 4096


def resolve_host(host: str) -> tuple[str, ...]:
    """Every address a host resolves to, as text; empty when it cannot be resolved."""
    return tuple(info[4][0] for info in socket.getaddrinfo(host, None))


#: IPv6 ranges that are a wrapper around an IPv4 address: the address the connection finally reaches is the
#: embedded one, so the embedded one is what the rule has to judge. ``::/96`` is the deprecated IPv4-compatible
#: form, ``64:ff9b::/96`` the well-known NAT64 prefix and ``64:ff9b:1::/48`` its local-use variant, ``2002::/16``
#: 6to4, ``2001::/32`` Teredo and ``::ffff:0:0:0/96`` the IPv4-translated form. IPv4-mapped ``::ffff:0:0/96``
#: already reports the embedded address's own class.
_EMBEDDED_IPV4 = tuple(
    ipaddress.ip_network(prefix)
    for prefix in ("::/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "::ffff:0:0:0/96")
)


def _host_of(url: str) -> str | None:
    """The host the transport will dial: the authority is unquoted, then userinfo and port are removed.

    ``urllib.request.Request`` unquotes the whole authority *before* ``http.client`` splits it into host and
    port, so ``http://127.0.0.1%3A8080/`` dials loopback on port 8080. Extracting the hostname first and
    unquoting afterwards would judge ``127.0.0.1:8080`` as one unresolvable name and let it through.
    """
    try:
        authority = urllib.parse.unquote(urllib.parse.urlsplit(url).netloc)
    except ValueError:
        return None
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    try:
        return urllib.parse.urlsplit(f"//{authority}").hostname
    except ValueError:
        return None


def private_destination(url: str, resolve: Callable[[str], Iterable[str]] = resolve_host) -> bool:
    """Whether this URL's host is, or resolves to, an address that is not on the public internet.

    It is a guard rail against pointing this instance at a router page or a metadata service by mistake, not
    an isolation boundary: the pass resolves the name again when it fetches, so a name whose answer changes is
    followed, and the operator token can reach whatever the host can reach anyway. It answers a question about
    a *form* -- checked when a source is added from the settings overlay and when a new source is probed -- and
    a configured YAML source is never subject to it.
    """
    host = _host_of(url)
    if not host:
        return True  # a URL nobody can parse must not be fetched either
    try:
        addresses = tuple(resolve(host))
    except (OSError, UnicodeError):
        # Unresolvable is not private: the fetch fails and reports that, which is the more useful message.
        return False
    for address in addresses:
        try:
            parsed = ipaddress.ip_address(address.split("%", 1)[0])  # an IPv6 zone id is not part of the address
        except ValueError:
            continue
        # ``is_global`` is the shortest statement of "routable on the public internet", and it is not enough on
        # its own: IPv6 site-local ``fec0::/10`` and IPv4 multicast both report ``is_global`` true, and only an
        # ``IPv6Address`` has ``is_site_local`` at all.
        if not parsed.is_global or parsed.is_multicast or getattr(parsed, "is_site_local", False):
            return True
        if parsed.version == 6 and any(parsed in network for network in _EMBEDDED_IPV4):
            return True
    return False


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect is a final status, not a hop: a login page answering 200 must never count as delivery,
    and an Authorization header must never be forwarded to another origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102 - urllib hook
        return None


class _Request(urllib.request.Request):
    """A request that carries the monotonic time by which its whole response has to have arrived."""

    def __init__(self, *args, deadline: float, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.deadline = deadline


class _DeadlineReader(io.RawIOBase):
    """The raw side of a response's socket file: no single receive waits past the request's deadline.

    ``HTTPResponse`` reads the status line, the headers, every chunk-size line and the trailer with ``readline``,
    which keeps receiving until it has a whole line. A peer that sends one byte inside every socket timeout stays
    in one such call for as long as it likes, and no check between two ``read1`` calls ever runs. The receive is
    the one place all of those reads share, so the limit is applied there: the socket's timeout is set to
    ``HTTP_TIMEOUT`` or to the time that is left, whichever is shorter, and a receive that finds none left fails.
    """

    def __init__(self, raw: io.RawIOBase, sock: socket.socket, deadline: float) -> None:
        super().__init__()
        self._raw, self._sock, self._deadline = raw, sock, deadline

    def readable(self) -> bool:
        return True

    def fileno(self) -> int:
        return self._raw.fileno()

    def readinto(self, buffer) -> int | None:
        _arm(self._sock, self._deadline, HTTP_TIMEOUT)
        return self._raw.readinto(buffer)

    def close(self) -> None:
        try:
            self._raw.close()
        finally:
            super().close()


class _DeadlineResponse(http.client.HTTPResponse):
    """An ``HTTPResponse`` whose socket file receives under the request's deadline."""

    def __init__(self, sock, *args, deadline: float, **kwargs) -> None:
        super().__init__(sock, *args, **kwargs)
        # The base class has just opened the socket's file and read nothing from it. ``detach`` hands back its raw
        # stream without closing it, so the socket keeps the reference that holds it open as long as the response.
        self.fp = io.BufferedReader(_DeadlineReader(self.fp.detach(), sock, deadline))


def _create_connection(
    deadline: float, address: tuple[str, int], timeout: float, source_address: tuple[str, int] | None = None
) -> socket.socket:
    """``socket.create_connection`` whose attempts share the request's deadline instead of one timeout each.

    The standard one gives every address the name resolves to the whole ``timeout``, so a name with several
    unreachable addresses holds a request for that long once per address. Here an attempt waits for the time that is
    left if that is less, and none is made once nothing is. The socket that comes back is armed with what is left
    again, because the TLS handshake takes its time from the socket's timeout, and the connect has used some of it.
    Resolving the name is the one step this cannot bound: ``getaddrinfo`` has no timeout.
    """
    host, port = address
    failure: OSError | None = None
    for family, kind, protocol, _, target in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
        sock = None
        try:
            sock = socket.socket(family, kind, protocol)
            _arm(sock, deadline, timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(target)
            _arm(sock, deadline, timeout)
            return sock
        except OSError as exc:
            failure = exc
            if sock is not None:
                sock.close()
    if failure is None:
        raise OSError("getaddrinfo returns an empty list")
    raise failure


class _BoundedConnection:
    """Mixin for ``HTTPConnection`` and ``HTTPSConnection``: connecting and the response it reads keep the deadline."""

    def __init__(self, *args, deadline: float, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.response_class = functools.partial(_DeadlineResponse, deadline=deadline)
        # ``http.client`` keeps how it connects as an instance attribute so that a test can replace it; ``__init__``
        # has just set it to ``socket.create_connection``.
        self._create_connection = functools.partial(_create_connection, deadline)


class _Connection(_BoundedConnection, http.client.HTTPConnection):
    pass


class _SecureConnection(_BoundedConnection, http.client.HTTPSConnection):
    pass


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):  # noqa: D102 - urllib hook
        return self.do_open(_Connection, req, deadline=req.deadline)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):  # noqa: D102 - urllib hook
        return self.do_open(_SecureConnection, req, context=self._context, deadline=req.deadline)


#: Built once: the opener owns no per-call state, and building it per request would leak connections.
_OPENER = urllib.request.build_opener(_NoRedirects, _HTTPHandler, _HTTPSHandler)


def _read_within(response, limit: int, deadline: float) -> bytes:
    """At most ``limit`` bytes of a response body, or ``TimeoutError`` once the monotonic ``deadline`` has passed.

    ``read(n)`` keeps reading until it has ``n`` bytes or the peer closes, however many socket operations that
    takes, so a peer that dribbles bytes is never stopped by the per-operation timeout. ``read1`` returns after
    at most one underlying read, which is what lets the deadline be checked between reads.
    """
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        if time.monotonic() >= deadline:
            raise TimeoutError("the response body did not finish before the deadline")
        chunk = response.read1(min(_READ_CHUNK, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class _GzipError(Exception):
    """A response claiming ``Content-Encoding: gzip`` was corrupt or truncated."""


def _is_gzip(headers: Mapping[str, str]) -> bool:
    tokens = [token.strip().lower() for token in header(headers, "Content-Encoding").split(",") if token.strip()]
    return tokens == ["gzip"]


def _read_gzip_within(response, limit: int, deadline: float) -> bytes:
    """Read and stream-decompress a gzip body, capping decompressed output at ``limit`` bytes."""
    chunks: list[bytes] = []
    remaining = limit
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    saw_bytes = False
    while remaining > 0:
        if time.monotonic() >= deadline:
            raise TimeoutError("the response body did not finish before the deadline")
        chunk = response.read1(_READ_CHUNK)
        if not chunk:
            break
        saw_bytes = True
        pending = chunk
        while pending and remaining > 0:
            if time.monotonic() >= deadline:
                raise TimeoutError("the response body did not finish before the deadline")
            if decompressor.eof:
                decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            try:
                piece = decompressor.decompress(pending, remaining)
            except zlib.error:
                raise _GzipError("corrupt gzip response") from None
            if piece:
                chunks.append(piece)
                remaining -= len(piece)
            pending = decompressor.unused_data if decompressor.eof else decompressor.unconsumed_tail
    if remaining > 0 and saw_bytes and not decompressor.eof:
        raise _GzipError("corrupt gzip response")
    return b"".join(chunks)


def _read_body(response, headers: Mapping[str, str], limit: int, deadline: float) -> bytes:
    if _is_gzip(headers):
        return _read_gzip_within(response, limit, deadline)
    return _read_within(response, limit, deadline)


def _safe_origin(url: str) -> str:
    """Return ``scheme://host[:port]`` without userinfo, path, query or fragment."""
    try:
        parts = urllib.parse.urlsplit(url)
        scheme, host, port = parts.scheme.lower(), parts.hostname, parts.port
    except ValueError:
        return "<invalid url>"
    if not scheme or not host:
        return "<invalid url>"
    if ":" in host:
        host = f"[{host}]"
    origin = f"{scheme}://{host}" if port is None else f"{scheme}://{host}:{port}"
    return log_safe(origin)


def _transport_failure_reason(exc: BaseException) -> str:
    """Map a transport exception to a fixed category label without echoing exception text."""
    cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(cause, ssl.SSLCertVerificationError):
        return "TLS certificate verification failed"
    if isinstance(cause, ssl.SSLError):
        return "TLS handshake failed"
    if isinstance(cause, socket.gaierror):
        return "DNS lookup failed"
    if isinstance(cause, TimeoutError):
        return "timed out"
    if isinstance(cause, ConnectionRefusedError):
        return "connection refused"
    if isinstance(cause, _GzipError):
        return "corrupt gzip response"
    if isinstance(cause, http.client.HTTPException):
        return "malformed HTTP response"
    return "network error"


def urllib_http(
    method: str, url: str, headers: Mapping[str, str], body: bytes | None
) -> tuple[int, dict[str, str], bytes]:
    try:
        scheme = urllib.parse.urlsplit(url).scheme
    except ValueError:
        # A malformed URL (an unclosed IPv6 bracket) is a refused request, exactly as it was when the
        # ``Request`` built it and raised inside the guard below.
        return 0, {}, b""
    if scheme not in ("http", "https"):
        # ``urllib`` opens its other handlers too -- ``file://`` would read a local file as a feed. Every source
        # and notifier this program talks to is HTTP(S), so any other scheme is a refused request, not a fetch.
        return 0, {}, b""
    allowance, timeout = HTTP_DEADLINE, HTTP_TIMEOUT
    left = ceiling_left()
    if left is not None:
        if left <= 0:
            return 0, {}, b""  # the pass budget is spent: a request that could not finish is not started
        allowance, timeout = min(allowance, left), min(timeout, left)
    # Taken before the connection is opened, so the time spent connecting counts against it; every receive after
    # that is capped at what is left of it (``_DeadlineReader``).
    deadline = time.monotonic() + allowance
    try:
        # Built inside the guard: a malformed URL raises a ValueError whose text carries the URL, and a URL
        # can carry a token.
        request_headers = {"User-Agent": USER_AGENT, **headers}
        if not any(key.lower() == "accept-encoding" for key in headers):
            request_headers["Accept-Encoding"] = "gzip"
        request = _Request(url, data=body, headers=request_headers, method=method, deadline=deadline)
        with _OPENER.open(request, timeout=timeout) as response:
            status, response_headers = response.status, dict(response.headers)
            try:
                payload = _read_body(response, response_headers, MAX_RESPONSE_BYTES + 1, deadline)
            except (OSError, http.client.HTTPException, _GzipError):
                # A body that outlasts the deadline, ends in a reset, or carries corrupt gzip is a network error
                # like any other (``TimeoutError`` is an ``OSError``) for a GET: no partial body is returned,
                # because a truncated document is not the document. Any other method is read for its status alone,
                # and the receiver has answered: dropping its 200 would make the caller send the same message again.
                if method.upper() == "GET":
                    raise
                payload = b""
            return status, response_headers, payload
    except urllib.error.HTTPError as exc:
        response_headers = dict(exc.headers or {})
        try:
            payload = _read_body(exc, response_headers, MAX_RESPONSE_BYTES + 1, deadline)
        except (OSError, http.client.HTTPException, _GzipError):
            payload = b""  # the refusal's status is still the answer; only its body was lost
        return exc.code, response_headers, payload
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException, _GzipError) as exc:
        # The exception text and URL path/query/userinfo may carry a token: log only the origin and a fixed label.
        LOG.warning("http: %s %s failed: %s", log_safe(method), _safe_origin(url), _transport_failure_reason(exc))
        return 0, {}, b""


def json_text(body: bytes) -> str | None:
    """A JSON body as text, or None when it is not valid UTF-8.

    JSON text exchanged between systems is UTF-8. ``json.loads`` on bytes instead decodes with
    ``surrogatepass``: the malformed bytes ``ED A0 80 ED B0 80`` become a high/low surrogate pair rather than
    failing, and ``json.dumps(ensure_ascii=True)`` spells that pair exactly like the single scalar ``U+10000``.
    A value taken from such a document would stop being the same identity after a save and reload, so a caller
    that takes one must refuse the body here. A body this returns None for is not a JSON document to read.
    """
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return None


def parse_json(body: bytes | str) -> object | None:
    """Untrusted body parsed as JSON; invalid JSON is None (a failed lookup), never an exception."""
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        # RecursionError: a few thousand nested arrays defeat the decoder with a tiny body.
        return None


def log_safe(value: str) -> str:
    """The spelling a log record gives ``value``: one line, ASCII-only, and every character accounted for.

    ``unicode_escape`` writes a newline as ``\\n`` and an unpaired surrogate as ``\\ud800`` instead of dropping
    either, so the record stays one line and a log handler can always encode it. The identity is unchanged;
    only its spelling is. ``RedactFilter`` must know this spelling too, because a log argument is escaped
    before the filter sees the finished record, and a credential must not become invisible to redaction.
    """
    return value.encode("unicode_escape").decode("ascii")


def header(headers: Mapping[str, str], name: str) -> str:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return ""


#: How many saves of typed values, and how many reloaded configurations, the log filter remembers.
RECENT_SAVES = 16


class RedactFilter(logging.Filter):
    """Replace any secret in a fully formatted record with a placeholder."""

    def __init__(self, secrets) -> None:
        super().__init__()
        self._lock = threading.Lock()  # Two saves at once: the later list must hold the values of both.
        self._raw: set[str] = set()
        self._recent: deque[tuple[str, ...]] = deque(maxlen=RECENT_SAVES)
        self._reloaded: deque[tuple[str, ...]] = deque(maxlen=RECENT_SAVES)
        self.secrets: list[str] = []
        self.add(secrets)

    @property
    def raw(self) -> list[str]:
        """The secret values themselves, without the encoded variants."""
        return list(self._raw.union(*self._recent, *self._reloaded))

    def add_recent(self, secrets) -> None:
        """Know the values of one save for as long as it can still be logged.

        A save may be refused, and then nothing uses its values: only the newest saves are kept, so refused ones
        cannot fill the memory. What a save stored comes back through ``add_reloaded``.
        """
        with self._lock:
            self._recent.append(tuple(secret for secret in secrets if secret))
            self._rebuild()

    def add_reloaded(self, secrets) -> None:
        """Know the values of a configuration that is now live, and those of the ones before it.

        A pass may still be using an older configuration. It would have to outlast ``RECENT_SAVES`` reloads before its
        values are forgotten; without a bound, every rotation of a credential would stay in memory.
        """
        with self._lock:
            self._reloaded.append(tuple(secret for secret in secrets if secret))
            self._rebuild()

    def add(self, secrets) -> None:
        """Merge more secrets into this filter, longest first.

        A reload keeps the values an older configuration referenced (a pass may still be using it), and one
        cumulative filter must know all of them: chained filters would let a short old value replace its part
        of a longer new secret before the new filter could match it. Longest first is what makes that order
        safe, including for the percent-encoded form a token takes inside a URL.

        The escaped spelling matters as much as the raw one: ``log_safe`` changes a backslash or a non-ASCII
        character before the filter sees the record, so a credential that only knew its raw spelling would
        pass through. A percent-encoded form is ASCII and carries no backslash, so ``log_safe`` leaves it
        unchanged and it needs no separate escaped variant.
        """
        with self._lock:
            self._raw.update(secret for secret in secrets if secret)
            self._rebuild()

    def _rebuild(self) -> None:
        known = set(self.raw)
        encoded = {urllib.parse.quote(secret, safe="") for secret in known}
        escaped = {log_safe(secret) for secret in known}
        self.secrets = sorted({*known, *encoded, *escaped}, key=len, reverse=True)

    def filter(self, record: logging.LogRecord) -> bool:
        text = record.getMessage()
        for secret in self.secrets:
            text = text.replace(secret, "[redacted]")
        # Bound the finished record only now: a cut before the replacements could split a credential, and the
        # remaining prefix would no longer match anything this filter knows how to redact.
        text = text[:LOG_RECORD_LIMIT]
        record.msg, record.args, record.exc_info, record.exc_text = text, None, None, None
        return True


def inert(line: str) -> str:
    """``line`` with every ``@`` followed by a zero-width space, so no renderer acts on a mention."""
    return line.replace("@", "@\u200b")
