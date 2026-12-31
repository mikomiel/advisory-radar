"""The CISA KEV catalog, cached with ETag/Last-Modified and a fallback copy."""

from __future__ import annotations

import datetime
import logging
import re
from pathlib import Path

from .http import Http, header, parse_json
from .state import SourceError, load_state_document, save_state

LOG = logging.getLogger("advisory_radar")
#: A CVE id in a KEV row: the year and at least four digits.
KEV_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
KEV_CACHE_SCHEMA = "advisory-radar-kev.v1"
#: What a catalogue row keeps in the cache for the ``kev`` source, and the most characters of each.
KEV_ROW_FIELDS = ("vendorProject", "product", "vulnerabilityName", "shortDescription", "requiredAction")
MAX_KEV_FIELD = 500
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# --------------------------------------------------------------------------
# KEV catalog


def _catalog_is_usable(rows: list) -> bool:
    """Every row must name a CVE: a reshaped response must fail closed, not wipe the cache to empty."""
    if not rows:
        return False
    return all(
        isinstance(row, dict)
        and isinstance(row.get("cveID"), str)
        and KEV_ID_RE.fullmatch(row["cveID"].upper()) is not None
        for row in rows
    )


def _day_number(value: object) -> int | None:
    """A ``YYYY-MM-DD`` calendar day as days since 1970-01-01, the unit of ``epoch // 86400``; None if it is none."""
    try:
        return (datetime.date.fromisoformat(value) - datetime.date(1970, 1, 1)).days if isinstance(value, str) else None
    except ValueError:
        return None


def _row_fields(row: dict) -> dict[str, str]:
    return {key: row[key][:MAX_KEV_FIELD] for key in KEV_ROW_FIELDS if isinstance(row.get(key), str)}


def load_kev(
    http: Http,
    cache_path: Path,
    *,
    save: bool,
    added: dict[str, int] | None = None,
    rows: dict[str, dict[str, str]] | None = None,
    since: int = 0,
) -> tuple[frozenset[str], bool]:
    """(CVE ids in the catalog, whether the catalog is known). A failed fetch falls back to the cached copy.

    ``added`` receives the day each CVE was added (``dateAdded``, as ``_day_number``), from the document or from the
    cached copy. A CVE whose day is not known is absent from it, never guessed. The cache keeps the days under a key
    of their own, which an earlier release ignores; a cache without that key is not revalidated but fetched whole.

    ``rows`` receives the ``KEV_ROW_FIELDS`` of each row added on or after the day ``since``; the cache keeps those
    rows, and only while a caller asks for them. A cache that lacks one of them is fetched whole as well.
    """
    if added is None:
        added = {}
    try:
        cached = load_state_document(cache_path, KEV_CACHE_SCHEMA, "kev cache") or {}
    except (OSError, SourceError):
        cached = {}  # A cache is rebuilt, never trusted over a fresh fetch.
    cached_cves = cached.get("cves")
    if (
        not isinstance(cached_cves, list)
        or not cached_cves
        or any(not isinstance(cve, str) or KEV_ID_RE.fullmatch(cve.upper()) is None for cve in cached_cves)
    ):
        cached = {}  # a damaged or empty cache must not masquerade as a known empty catalog
    headers = {"Accept": "application/json"}
    days = cached.get("added")
    if isinstance(days, dict) and all(_day_number(day) is not None for day in days.values()):
        added.update({cve: _day_number(day) for cve, day in days.items()})
        recent = [cve for cve, day in added.items() if day >= since] if rows is not None else []
        if rows is not None:
            kept = cached.get("rows")
            kept = kept if isinstance(kept, dict) else {}
            rows.update({cve: _row_fields(kept[cve]) for cve in recent if isinstance(kept.get(cve), dict)})
        if all(cve in rows for cve in recent):
            if cached.get("etag"):
                headers["If-None-Match"] = cached["etag"]
            if cached.get("last_modified"):
                headers["If-Modified-Since"] = cached["last_modified"]
    # Otherwise no validator is sent: a 304 would keep the days (or rows) unknown while the catalog stays unchanged.
    status, response_headers, body = http("GET", KEV_URL, headers, None)
    if status == 304 and cached:
        return frozenset(cached.get("cves", [])), True
    document = parse_json(body) if status == 200 else None
    vulnerabilities = document.get("vulnerabilities") if isinstance(document, dict) else None
    if isinstance(vulnerabilities, list) and _catalog_is_usable(vulnerabilities):
        cves = sorted({row["cveID"].upper() for row in vulnerabilities})
        dated = {
            row["cveID"].upper(): row["dateAdded"]
            for row in vulnerabilities
            if _day_number(row.get("dateAdded")) is not None
        }
        if len(dated) < len(cves):
            LOG.warning(
                "kev: %d of %d entries carry no usable dateAdded; a late addition among them is not reported",
                len(cves) - len(dated),
                len(cves),
            )
        added.clear()
        added.update({cve: _day_number(day) for cve, day in dated.items()})
        if rows is not None:
            rows.clear()
            for row in vulnerabilities:
                cve = row["cveID"].upper()
                if cve in added and added[cve] >= since:
                    rows[cve] = _row_fields(row)
        if save:
            try:
                save_state(
                    cache_path,
                    {
                        "schema": KEV_CACHE_SCHEMA,
                        "etag": header(response_headers, "ETag"),
                        "last_modified": header(response_headers, "Last-Modified"),
                        "catalog_version": document.get("catalogVersion") if isinstance(document, dict) else None,
                        "cves": cves,
                        "added": dated,
                        **({} if rows is None else {"rows": rows}),
                    },
                )
            except OSError as exc:
                # The cache only saves a later download and backs a failed fetch. Losing the write must not
                # lose the catalog that was just validated: the fresh set is returned and the next pass fetches
                # again, exactly as it does when no cache exists.
                LOG.warning("kev: the cache at %s could not be written (%s); using the fresh catalog", cache_path, exc)
        return frozenset(cves), True
    if cached:
        # The cached CVEs still promote (a hit is a hit), but an unvalidated catalog may simply be missing a
        # new entry, so its silence must not authorize suppression: known stays False.
        LOG.warning(
            "kev: fetch failed or returned an unusable catalog (HTTP %s); using the cached one for promotion only",
            status,
        )
        return frozenset(cached.get("cves", [])), False
    LOG.warning("kev: fetch failed (HTTP %s) and no cached catalog exists; nothing is promoted by KEV", status)
    return frozenset(), False
