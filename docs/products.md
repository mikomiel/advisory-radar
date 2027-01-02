# Products

The product catalogue is a list of products that ships with the program, each with its watchlist
row and its feeds. The picker on `/watchlist/products` copies what you tick into your own
watchlist and sources, so you do not have to look up aliases and feed addresses.

## Choose your products

Open `/watchlist` and press **Add products from the catalogue**. Nothing is ticked when the page
opens. Filter by audience, tick the products you run and press **Add to my list**. An audience is
only a filter: a product can belong to several, and you can save once per audience.

| Audience | For whom | Start with |
|---|---|---|
| Self-hosting | You run applications at home or for a small team. | The applications and the NAS or hypervisor you run, then Docker, the web server and OpenSSH. |
| AI applications | You run models, agents or AI workflows. | The tools you run yourself. Most of them have no feed of their own, so add the broad source too. |
| Magento development | You build or maintain Magento, Adobe Commerce or Mage-OS shops. | Magento, PHP, Composer and the services your shops use, and the Sansec research feed. |
| DevOps | You operate servers, clusters and pipelines. | The base system (Linux kernel, OpenSSH, OpenSSL), then your platform and databases. |
| Online shops | You run a shop, perhaps with an agency. | The shop platform you use and the research feed about shop attacks. |

Tick what you run and not everything in an audience: each product you do not run only adds noise.

## What a tick adds

- **The product** becomes an ordinary watchlist row, with the Debian source packages it needs.
- **Its security feeds** become ordinary `rss` sources. The Debian security feed is one source for
  many products; the package list decides which of its advisories you see.
- **A feed marked `release news, noisy`** is added only when you tick it. It announces every
  release, and a release that names no CVE becomes a warning of unknown severity.
- **The broad source**, `https://github.com/security-advisories.atom`, is added only when you tick
  it. It covers packages from npm, PyPI, Composer and other ecosystems. It has no product filter,
  so your watchlist does the filtering. It does not cover appliances, or advisories that a project
  publishes only on its own pages.

After saving, the rows and the sources belong to you. Edit them on `/watchlist` and
`/config#sources`; a later version of the program does not change them. A product or a feed that
you already have is shown as present and is not added again. Products are compared by id and feeds
by address. A source that you switched off stays off, and the picker says so.

Adobe's own Magento and Adobe Commerce bulletins come from a built-in reader and not from a feed:
set `adobe_commerce: true` in the YAML file.

A few feeds, such as Docker's, give no date for some entries. The program cannot tell that such an
entry is old, so a new source of this kind can report old entries once.

## Your first list narrows the scope

Without a saved watchlist every advisory that arrives is judged. A saved list without products drops
none for its product, but its exclusions and Debian packages apply. **The first product you save
changes that**: from then on, an advisory that matches no product in your list is dropped, also from
the sources you already had. Tick everything you want to hear about.

If `watchlist:` in the YAML file names a file that does not exist, every pass fails until the file is
there. The picker says so, and the first product you save creates the file.

When no list is saved yet, the packaged default accepts every Debian package (`*`). The save that adds
your first Debian source replaces `*` with the packages of your products, and the page says so. A
product that has no Debian package adds no Debian source, so `*` stays until then. If you run a
product that is not in this catalogue, add its Debian packages on `/watchlist`. When a Debian source
is already configured, a box on the page asks whether to keep only the packages of your products; it is
ticked while no list is saved. The save is refused when the box is ticked and none of your products has a
Debian package: clear the box to keep every Debian advisory. When your list has a product of your own, `*` stays, and the picker
shows that it is there. All other rows, packages and exclusions of a saved list stay, and the picker
only adds to it.

## Products that no source mentions

`/watchlist` shows for each product its last match: the date of the newest item that named it, also when no message
was sent. An item without a date counts as the day the program first read it. The record starts with the first pass
that has the product in the list, and with the first pass after an upgrade from a release without it.

A notice names the products without any match once the passes cover seven days since then. Most products have no news
for weeks, so this is no fault, but it can mean that no source covers them: check `/sources` or add a feed with the
picker. A product leaves the notice with its first match, or when you remove or exclude it.

The dashboard says so when there is neither a product in the list nor an inventory, because every advisory of every
source is then judged.

## When a save is refused

A page that is out of date, a list larger than 16 KiB, a refused feed address or a settings file that
cannot be written changes nothing. The sources are saved first and the watchlist right after them. If
only the second write fails, or the program stops between the two, you have the new sources, and the
picker still shows the products as not ticked. Tick them again to finish. If a Debian source was added,
tick the box for the Debian packages too. Until then, the new sources use your list as it was; without
a list, every advisory they carry is in scope.

The picker also names every listed product that you have not excluded and whose security feed is not
among your sources, for example because you removed the source. Tick the feed to add it. It also names every listed product whose Debian
packages your list does not keep while you have a Debian source. Tick the Debian feed of that product to
add the packages.

## What the catalogue does not promise

Coverage is not complete. The catalogue holds a few dozen products, and the picker marks each
product that has **no feed of its own; found only through a broad source**. The catalogue then has only
the GitHub advisory feed for it. Other sources that you configured can still carry it. A vendor can also publish an advisory that none of
these feeds carries.

A GitHub workflow of this project reads every catalogue feed once a week and reports redirects,
errors, empty feeds and feeds without a recent entry in one issue. A feed can therefore be broken
for up to a week before the project notices, and a correction reaches you only with a new release.
Your own instance shows the health of the sources you configured on `/sources`.

The catalogue is `src/advisory_radar/products.json`. To propose a product, give its feed address
and say whether the feed is only about security. `uv run --frozen --no-dev python scripts/check_product_feeds.py`
checks every feed from your machine and changes nothing.
