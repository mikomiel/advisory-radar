"""Manual release-availability check: ``advisory-radar check-update [--json]``.

The service never calls this module. It asks GitHub only when an operator or an
update agent runs the command, reads no configuration, secret or state, and
prints only the comparison it was asked for.
"""

from __future__ import annotations

import re

from . import __version__
from .http import Http, parse_json, request_ceiling

RELEASE_API_URL = "https://api.github.com/repos/mikomiel/advisory-radar/releases/latest"
RELEASE_TAG_PREFIX = "https://github.com/mikomiel/advisory-radar/releases/tag/"
MAX_RESPONSE_BYTES = 1 << 20
CHECK_UPDATE_TIMEOUT = 10.0
CURRENT_VERSION = __version__

_SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
_TAG = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
_SAFE_VERSION = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")


class UpdateCheckError(Exception):
    """A failed update check with a message that carries no response text or URL."""


def _semver_key(version: str) -> tuple[int, int, int] | None:
    match = _SEMVER.fullmatch(version)
    if match is None:
        return None
    return tuple(int(part) for part in match.groups())


def _safe_version(value: str) -> str:
    """A displayable current version, with a leading ``v`` dropped from an exact release version."""
    cleaned = value.strip()
    release = cleaned.removeprefix("v")
    if _SEMVER.fullmatch(release):
        return release
    if _SAFE_VERSION.fullmatch(cleaned):
        return cleaned
    return "dev"


def _release_url(value: object, latest: str) -> str:
    """The canonical release page for ``latest``; missing is derived, anything else must match it."""
    canonical = f"{RELEASE_TAG_PREFIX}v{latest}"
    if value is None or value == "":
        return canonical
    if not isinstance(value, str) or value != canonical:
        raise UpdateCheckError("release URL has unexpected host or prefix")
    return canonical


def check_for_update(http: Http, *, current_version: str | None = None) -> dict[str, object]:
    """Compare the running version with GitHub's newest stable release.

    Raises :class:`UpdateCheckError` for any transport, status, size, JSON or validation failure.
    The request uses the same redirect refusal and bounded transport as every other outbound call.
    """
    current = _safe_version(CURRENT_VERSION if current_version is None else current_version)
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"advisory-radar/{current}",
    }
    try:
        with request_ceiling(lambda: CHECK_UPDATE_TIMEOUT):
            status, _, body = http("GET", RELEASE_API_URL, headers, None)
    except Exception:  # the command reports one failed line, never a traceback or transport text
        raise UpdateCheckError("request failed") from None
    if status == 0:
        raise UpdateCheckError("request failed")
    if status != 200:
        raise UpdateCheckError(f"unexpected HTTP status {status}")
    if len(body) > MAX_RESPONSE_BYTES:
        raise UpdateCheckError("response body exceeds 1 MiB limit")

    payload = parse_json(body)
    if not isinstance(payload, dict):
        raise UpdateCheckError("invalid JSON response")
    tag = payload.get("tag_name")
    if not isinstance(tag, str):
        raise UpdateCheckError("invalid release tag format")
    tag = tag.strip()
    match = _TAG.fullmatch(tag)
    if match is None:
        raise UpdateCheckError("invalid release tag format")
    latest = tag[1:]
    release_url = _release_url(payload.get("html_url"), latest)

    current_key = _semver_key(current)
    if current_key is None:
        status_name, available = "dev_build", False
    elif _semver_key(latest) > current_key:
        status_name, available = "update_available", True
    else:
        status_name, available = "up_to_date", False
    return {
        "current_version": current,
        "latest_version": latest,
        "status": status_name,
        "update_available": available,
        "release_url": release_url,
    }
