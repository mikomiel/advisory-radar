"""The NVD CVE API 2.0 read by publication date, for the ``nvd_recent`` source.

Only structured data decides what a record is about: the vendor, product and package names of its ``affected`` list.
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from .csaf import _clean
from .http import header, parse_json
from .kev import KEV_ID_RE
from .state import SourceError

#: One paced request to the API (``core.Intel.nvd``): the query string -> (status, headers, body).
Ask = Callable[[str], tuple[int, Mapping[str, str], bytes]]

#: The most records the API puts on one page.
PAGE_SIZE = 2000
#: The longest vendor, product or package name kept (the CVE record format allows a product of 2048 characters).
MAX_NAME = 2048
MAX_DESCRIPTION = 500


@dataclass(frozen=True)
class Record:
    """One CVE of the answer. ``affected`` holds (heading, names to match) for each affected product."""

    cve: str
    published: int
    description: str
    affected: tuple[tuple[str, str], ...]
    #: False while NVD names no product for the CVE: it cannot be judged, which is not the same as out of scope.
    named: bool
    rejected: bool


def _stamp(moment: int) -> str:
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def read_published(ask: Ask, start: int, end: int) -> tuple[list[Record], int]:
    """(the CVEs published from ``start`` to ``end``, how many rows had no usable id or date).

    All pages or nothing: a refused, damaged or missing page raises, so a part is never taken for the whole.
    """
    records: list[Record] = []
    unusable = index = 0
    total: int | None = None
    while total is None or index < total:
        query = {
            "pubStartDate": _stamp(start),
            "pubEndDate": _stamp(end),
            "resultsPerPage": PAGE_SIZE,
            "startIndex": index,
        }
        status, headers, body = ask(urllib.parse.urlencode(query))
        if status != 200:
            # NVD says why in a header, and answers 404 to a rejected key or a bad query.
            reason = _clean(header(headers, "message"), 200)
            answer = f"HTTP {status}" if status else "no answer"
            raise SourceError(f"the NVD API could not be read: {answer}{f' ({reason})' if reason else ''}")
        document = parse_json(body)
        page = document.get("vulnerabilities") if isinstance(document, dict) else None
        if (
            not isinstance(document, dict)
            or not isinstance(page, list)
            or type(document.get("totalResults")) is not int
            or document.get("startIndex") != index
            or index + len(page) > document["totalResults"]
            or (not page and index < document["totalResults"])
        ):
            raise SourceError("the NVD API sent an unusable page")
        if total is not None and document["totalResults"] != total:
            # The pages are offsets into a list that has just changed, so a record may lie between two of them.
            raise SourceError("the NVD result changed while its pages were read")
        total = document["totalResults"]
        index += len(page)
        for row in page:
            record = _record(row)
            if record is None:
                unusable += 1
            else:
                records.append(record)
    return records, unusable


def _record(row: object) -> Record | None:
    cve = row.get("cve") if isinstance(row, dict) else None
    identifier = cve.get("id") if isinstance(cve, dict) else None
    if not isinstance(cve, dict) or not isinstance(identifier, str) or not KEV_ID_RE.fullmatch(identifier):
        return None
    try:
        published = datetime.fromisoformat(cve["published"])
        moment = int((published if published.tzinfo else published.replace(tzinfo=UTC)).timestamp())
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    affected, named = _affected(cve.get("affected"))
    return Record(
        identifier, moment, _description(cve.get("descriptions")), affected, named, cve.get("vulnStatus") == "Rejected"
    )


def _description(rows: object) -> str:
    for row in rows if isinstance(rows, list) else ():
        if isinstance(row, dict) and row.get("lang") == "en" and isinstance(row.get("value"), str):
            return _clean(row["value"], MAX_DESCRIPTION)
    return ""


def _affected(containers: object) -> tuple[tuple[tuple[str, str], ...], bool]:
    """The products a record names, without the Linux kernel, and whether it names any at all."""
    found: dict[tuple[str, str], None] = {}
    named = False
    for container in containers if isinstance(containers, list) else ():
        rows = container.get("affectedData") if isinstance(container, dict) else None
        for row in rows if isinstance(rows, list) else ():
            if not isinstance(row, dict):
                continue
            vendor, product, package = (_name(row.get(key)) for key in ("vendor", "product", "packageName"))
            if not (vendor or product or package):
                continue
            named = True
            if _is_kernel(vendor, product):
                continue
            title = product if product.casefold().startswith(vendor.casefold()) else f"{vendor} {product}".strip()
            # One line per name: an alias may span the vendor and the product, never two products. The colon ends the
            # name as in a KEV title, so an alias that ends with one matches this name only, not a longer one.
            name = f"{vendor} {product}".strip()
            found[title or package, "\n".join(part for part in (name and f"{name}:", package) if part)] = None
    return tuple(found), named


def _name(value: object) -> str:
    name = _clean(value, MAX_NAME) if isinstance(value, str) else ""
    return "" if name.casefold() in ("n/a", "unknown") else name  # what a CNA writes when it names none


def _is_kernel(vendor: str, product: str) -> bool:
    """Whether a row is the Linux kernel itself. "Linux" alone is, but not as the product of another vendor."""
    whole, own = (set(re.split(r"[ _-]+", text.casefold())) for text in (f"{vendor} {product}".strip(), product))
    return {"linux"} <= whole <= {"linux", "kernel"} or own == {"linux", "kernel"}
