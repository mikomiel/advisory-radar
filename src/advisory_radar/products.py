"""The product catalogue: names, watchlist rows and feeds the picker offers and the weekly check reads.

``products.json`` is data that ships with the package. The picker copies what a user chooses into the watchlist
and the settings overlay; a later catalogue change never rewrites a saved row. The source *types* are owned by
``catalogue.py``, which this module does not touch.
"""

from __future__ import annotations

import fnmatch
import json
import urllib.parse
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from . import watchlist
from .state import SourceError

CATALOGUE = Path(__file__).with_name("products.json")
SCHEMA = "product-catalogue.v1"
#: Every audience a row may name, with the label the picker shows.
AUDIENCES = {
    "selfhosting": "Self-hosting",
    "ai": "AI applications",
    "magento": "Magento development",
    "devops": "DevOps",
    "ecommerce": "Online shops",
}
_PRODUCT_KEYS = {"id", "name", "aliases", "domains", "debian_packages", "audiences", "feeds"}
_FEED_KEYS = {"url", "type", "security_only", "max_age_days"}


@dataclass(frozen=True)
class Feed:
    url: str
    type: str
    #: True when every item the reader keeps is about security. nginx.org and php.net also publish other news, which
    #: ``core`` drops, so their feeds count as security-only.
    security_only: bool
    #: The oldest the newest entry may be before the weekly check reports the feed; None when entries carry no date.
    max_age_days: int | None


@dataclass(frozen=True)
class CatalogueProduct:
    id: str
    name: str
    aliases: tuple[str, ...]
    domains: tuple[str, ...]
    debian_packages: tuple[str, ...]
    audiences: tuple[str, ...]
    feeds: tuple[Feed, ...]

    def row(self) -> dict:
        """The ordinary ``security-watchlist.v1`` row this product is saved as."""
        return {
            "id": self.id,
            "aliases": list(self.aliases),
            "domains": list(self.domains),
            "metadata_only": False,
        }


@dataclass(frozen=True)
class Catalogue:
    #: One feed about many products: it helps the products that have no feed of their own.
    broad_feed: Feed
    products: tuple[CatalogueProduct, ...]


def _texts(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        raise SourceError(f"product catalogue: {where} must be a list of nonempty strings")
    if len(set(value)) != len(value):
        raise SourceError(f"product catalogue: {where} repeats a value")
    return tuple(value)


def _feed(value: object, where: str) -> Feed:
    if not isinstance(value, dict) or set(value) != _FEED_KEYS:
        raise SourceError(f"product catalogue: {where} has a feed with the wrong keys")
    url, age = value["url"], value["max_age_days"]
    try:
        parts = urllib.parse.urlsplit(url) if isinstance(url, str) else None
    except ValueError:
        parts = None
    if parts is None or parts.scheme != "https" or not parts.hostname or "@" in parts.netloc or "$" in url:
        raise SourceError(f"product catalogue: {where} has a feed that is not a plain https url")
    if value["type"] != "rss":
        raise SourceError(f"product catalogue: {where} has a feed of an unsupported type")
    if type(value["security_only"]) is not bool or not (age is None or (type(age) is int and age > 0)):
        raise SourceError(f"product catalogue: {where} has an invalid security_only or max_age_days")
    return Feed(url, "rss", value["security_only"], age)


def parse_catalogue(document: object) -> Catalogue:
    """Validate the whole document; the watchlist rules for a row stay ``watchlist.parse_policy``'s answer."""
    if (
        not isinstance(document, dict)
        or set(document) != {"schema", "broad_feed", "products"}
        or document["schema"] != SCHEMA
        or not isinstance(document["products"], list)
    ):
        raise SourceError("product catalogue: the schema is invalid")
    products = []
    for row in document["products"]:
        if not isinstance(row, dict) or set(row) != _PRODUCT_KEYS:
            raise SourceError("product catalogue: a product has the wrong keys")
        where = f"product {row['id']!r}"
        if not isinstance(row["name"], str) or not row["name"].strip():
            raise SourceError(f"product catalogue: {where} has no name")
        audiences = _texts(row["audiences"], f"{where} audiences")
        if not audiences or set(audiences) - set(AUDIENCES):
            raise SourceError(f"product catalogue: {where} has no audience or an unknown one")
        if not isinstance(row["feeds"], list):
            raise SourceError(f"product catalogue: {where} feeds must be a list")
        products.append(
            CatalogueProduct(
                id=row["id"],
                name=row["name"],
                aliases=_texts(row["aliases"], f"{where} aliases"),
                domains=_texts(row["domains"], f"{where} domains"),
                debian_packages=_texts(row["debian_packages"], f"{where} debian_packages"),
                audiences=audiences,
                feeds=tuple(_feed(feed, where) for feed in row["feeds"]),
            )
        )
    packages = {package for product in products for package in product.debian_packages}
    watchlist.parse_policy(
        {
            "schema": watchlist.SCHEMA,
            "debian_source_packages": sorted(packages) or ["*"],
            "excluded_products": [],
            "products": [product.row() for product in products],
        }
    )
    return Catalogue(_feed(document["broad_feed"], "broad_feed"), tuple(products))


def load_catalogue(path: Path = CATALOGUE) -> Catalogue:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise SourceError("product catalogue: the file cannot be read") from exc
    return parse_catalogue(document)


def missing_packages(product: CatalogueProduct, patterns: Iterable[str]) -> list[str]:
    """The Debian packages of ``product`` that no pattern keeps, so a Debian source drops their advisories."""
    patterns = tuple(patterns)
    return [
        name for name in product.debian_packages if not any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)
    ]


def extend_scope(
    document: Mapping | None,
    chosen: Iterable[CatalogueProduct],
    *,
    listed: Iterable[CatalogueProduct] = (),
    narrow_packages: bool = False,
) -> dict:
    """``document`` with a row for each chosen product it lacks, and the Debian packages those products need.

    ``None`` means that no list is saved, so the packaged default is the start. Nothing already there is changed,
    except a ``*`` package pattern when ``narrow_packages`` asks for it: the first Debian source comes with this save,
    or the reader ticked it. It would keep every Debian advisory. It gives way to the packages of the
    chosen products and of the ``listed`` ones, the catalogue products already in the list. It stays when neither has
    a package, because the document needs a pattern, and when the list has a product that is not in the catalogue,
    because nobody but the reader knows its packages.
    """
    chosen = tuple(chosen)
    base = watchlist.read_watchlist(watchlist.DEFAULT_DOCUMENT) if document is None else document
    present = {row["id"] for row in base["products"]}
    known = present <= {product.id for product in (*listed, *chosen)}
    replaced = narrow_packages and known and "*" in base["debian_source_packages"]
    needing = (*listed, *chosen) if replaced else chosen
    replaced = replaced and any(product.debian_packages for product in needing)
    packages = [name for name in base["debian_source_packages"] if not (replaced and name == "*")]
    for product in needing:
        packages += missing_packages(product, packages)
    return {
        **base,
        "debian_source_packages": packages,
        "products": [*base["products"], *(product.row() for product in chosen if product.id not in present)],
    }
