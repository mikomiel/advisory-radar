# Configuration
`config.yml` on the mounted volume configures sources, notifiers, routing,
thresholds, storage and the web UI. Secrets come from environment variables (`${NAME}` or `${NAME:-default}`) or
`${NAME_FILE}` references. The web UI edits the runtime-safe parts on `/config`,
`/sources`, `/watchlist` and `/thresholds`; the YAML stays the owner of the
start-bound settings.

## Example configuration

```yaml
# examples/config.yml (abridged)
sources:
  - id: nodejs
    type: rss
    url: https://nodejs.org/en/feed/vulnerability.xml
notifiers:
  - id: discord
    type: discord_webhook
    enabled: false
    url: ${DISCORD_WEBHOOK_URL}
# optional: scope alerts to what you run (see below); with no key the
# document is watchlist.json beside state_path, and /watchlist edits it
watchlist: /data/watchlist.json
```

The example's notifier ships disabled, so a fresh copy starts with only the login token and
needs no webhook. A disabled entry is not built and its `${...}` references are not resolved.
While every notifier is disabled nothing is sent: advisories stay queued, and each pass logs
`no enabled notifiers` while any wait. To turn it on, set `DISCORD_WEBHOOK_URL`, delete the
`enabled: false` line and restart the container.

Stack-specific starter presets (config, scoped `watchlist.json`, and setup notes):

- [examples/magento-agency/](../examples/magento-agency/) — Magento Open Source / Adobe Commerce, PHP, Nginx, Varnish, OpenSearch, Redis, MariaDB, RabbitMQ.
- [examples/devops-stack/](../examples/devops-stack/) — Linux, OpenSSH, OpenSSL, systemd, Docker/containerd, Kubernetes, Traefik/Nginx, PostgreSQL, Redis, Terraform, GitLab/Forgejo.

### Environment references and typed options

In `config.yml`, string values support three reference forms:

- `${NAME}` — required environment variable (fails when unset).
- `${NAME_FILE}` — required regular file named by the `NAME_FILE` environment variable; does not accept a `:-default`.
- `${NAME:-default}` — uses `default` when `NAME` is unset or empty (`""`), matching POSIX/Compose
  semantics. The default may be empty (for example `${NVD_API_KEY:-}`). Nesting `${...}` inside
  `default` is refused, and literal default values are never added to log redaction (`RedactFilter`);
  only non-empty values resolved from the environment are redacted.

Overlay secret fields in `settings.json` stay strict: they accept only a whole `${NAME}` or
`${NAME_FILE}` reference (never `:-default`). For `overlay_references` and credential-id checks,
`${NAME:-default}` still registers `NAME`. In a source `url`, any non-host character in an authority
default fails closed and marks all authority references as credential names, and a missing literal
scheme scans the whole URL.

Typed options accept environment-expanded strings without echoing invalid values in `ConfigError`:

- **Booleans** (`sources[].enabled`, `sources[].follow_next_url`, `notifiers[].enabled`, `routes[].match.kev`,
  `digest`, `adobe_commerce`, `allow_private_sources`, `include_login_required`): real booleans or the documented spellings
  `true`/`yes`/`on`/`1` and `false`/`no`/`off`/`0`/empty. Disabled entries (including
  `enabled: "${ENABLE_FEED:-false}"`) still skip expanding their other `${...}` references.
- **Integers** (`web.port` in `1..65535`, `inventory.max_age_days` in `1..3650`, `decision_model.timeout` in
  `1..30`): real integers
  (booleans are rejected) or unsigned ASCII integer strings such as `"${WEB_PORT:-8080}"`.
- **Numbers** (`thresholds.*`, `sources[].thresholds.*`, `routes[].match.min_cvss`,
  `routes[].match.epss_gte`): finite numbers or finite numeric strings (booleans, `nan`, and `inf`
  are rejected).

The state-only commands (`release-parked`, `drop-parked`, `migrate`, `accept-gap`) give a typed option that holds
an unset reference its default (the whole list for `routes`). An unset reference in `state_path` or `storage`
stays an error, because these commands work on that store.

`advisory-radar healthcheck` expands `${NAME}`, `${NAME:-default}`, and `${NAME_FILE}` on `web.port`
only (from the process environment, rejecting booleans and echoing no values) without reading unrelated secrets
or merging the settings overlay.

## Watchlist

`watchlist.json` is optional. Without it every advisory that arrives is judged;
with it, `excluded_products` drops the ones you do not run first,
`debian_source_packages` decides Debian DSA advisories (titles starting with
`DSA-` or links on `lists.debian.org`) before `products` is consulted, and any
other item must match one of your products (a name alias in the text or a link
on one of its domains).

```json
{
  "schema": "security-watchlist.v1",
  "debian_source_packages": ["curl", "openssl"],
  "excluded_products": ["legacy-app"],
  "products": [{"id": "nodejs", "aliases": ["node.js"], "domains": ["nodejs.org"]}]
}
```

`/watchlist` edits that document in the browser: add a product with its aliases and domains,
edit or remove one, and edit the package patterns and the exclusions. Every list field treats
a repeated entry once, and a save applies to the next pass — the pass reads the policy on
every run, so nothing needs restarting. A save that changes the scope makes each source be
read in full once, because a conditional request would otherwise hide exactly the advisory
that just became in scope.

Where the document lives, in order: the path `watchlist:` names; otherwise
`watchlist.json` beside `state_path` (on `/data`, which is writable — `/config` is
read-only); otherwise the built-in default, which judges everything. `watchlist:` naming a
file that does not exist yet is a configuration error that fails every pass, so a typo can
never silently mean "judge everything"; the page names it and creates it when you save. A
document that is there but cannot be read or even inspected — a broken link, a directory
without the search bit — fails the pass the same way, and the page refuses to edit it. A
save writes nothing when the page is stale (the file changed under it), when a value is
invalid (the rows you typed are re-rendered), or when the destination cannot be written. The
read, the check and the write happen under one lock on the document, so two tabs — or two
processes — cannot silently replace each other's edit. A value one of these fields cannot carry — a
comma inside an alias, or a line break or control character inside an alias or an excluded product —
is rendered read-only with the exact value beside it: the document keeps it, and it is edited in the
file.

To check a rule before relying on it, paste an advisory's title and link into the page's
*Check an advisory* form: it answers in scope or out of scope, names the products that
matched, and is the same match and the same reason the pass uses. It judges the text exactly
as typed — a webhook entry is judged on exactly that text, while a feed normalises its own
titles and summaries first, so a copied title can differ by spacing.

## Level rule

Each CVE gets a level: critical, warning or suppressed (recorded and watched, no message). [Warnings](#warnings) says
whether a warning sends a message. Two rules exist.
`takeover` is the default, for an installation that existed before it too:

```yaml
level_rule: takeover           # or cvss, the rule of earlier releases
include_login_required: false  # true: a takeover that needs a login can be critical too
```

Both keys are global. Write them in `config.yml`, or choose them in the Risk thresholds section of `/config`, which
saves them to the [settings overlay](#settings-without-a-restart) over the YAML value. *Use the YAML value* removes the
saved key. `/config` shows the value in force and whether it comes from the panel, from `config.yml` or is the default.
`/thresholds` shows the rule in force, and `advisory-radar check` prints it. A source's own `thresholds` block cannot
carry these keys.

Under `takeover` the first row that matches decides:

| What is known about the CVE | Level |
|---|---|
| It is in the CISA KEV catalogue, or CISA records active exploitation (SSVC) | critical |
| The vendor's item or the CVE.org description [states that it is exploited](#what-a-text-states) | critical |
| A vector of any provider has `AV:N`, `PR:N`, `UI:N` and a high impact on confidentiality or integrity, with a score of 8.0 or more | critical |
| CISA rates it Automatable `yes` and Technical Impact `total` (SSVC) | critical |
| With `include_login_required`: the same vector but `PR:L`, with a score of 9.0 or more | critical |
| Its CVSS is at or above `critical_cvss` and its EPSS is at or above `critical_epss` | critical |
| It has no score, a lookup failed or the KEV catalogue could not be read | warning |
| Any other vector states a high impact on confidentiality or integrity, or CISA rates the Technical Impact `total` | warning |
| Its CVSS is below `suppress_below_cvss` | suppressed |
| Every vector could be read and none states a high impact on confidentiality or integrity: it can only stop a service, or its impact is low | suppressed |
| Anything else, such as a score without a vector | warning |

- High impact is `C:H` or `I:H` in CVSS 3.x, and `VC:H`, `VI:H`, `SC:H` or `SI:H` in CVSS 4.0. Providers can disagree:
  one vector is enough for critical, and one is enough to prevent suppression.
- 8.0 and 9.0 in the vector rows are fixed. `critical_cvss` does not move them; it moves only the EPSS row.
- A vector without its own score (GHSA/OSV) uses the CVE.org or NVD score of the CVE. The severity label of an OSV
  advisory never makes a CVE id critical.
- Facts that an earlier release stored have no list of vectors. Until the next lookup, within a day as a rule, such a
  CVE is critical when its CVSS is at or above `critical_cvss` with the remote, unauthenticated vector.
- A truncated, contradictory or CVSS 2.0 vector counts as unknown, so it never leads to suppression by impact.
- An advisory without a CVE id is judged by the vector of its GHSA record and the score of its severity label (HIGH
  counts as 8.9). Without a vector the numbers under [Risk thresholds](#risk-thresholds) decide.
- An Adobe Commerce bulletin is a vendor patch day that you asked for. This rule neither suppresses nor raises it.

The advisory page says why an advisory was suppressed, for example `denial of service only` or `low impact`.

**The trade-off.** The rule sends more criticals than the old one, because its bar is 8.0 and not 9.0, and fewer
warnings. It is not a prediction: in a sample of the CVEs that the KEV catalogue gained in 2026, about half match it
from the score alone. The others are a warning, or suppressed, and are raised to critical
when their exploitation is confirmed.

**The old rule.** `level_rule: cvss` restores the levels of earlier releases, not their wording
([what a message says](#what-a-message-says) does not depend on the rule): critical is a CVSS at or above
`critical_cvss` with a remote, unauthenticated, no-interaction vector or with a high EPSS, and only a CVSS below
`suppress_below_cvss` is suppressed.

A change of the rule, an upgrade included, sends nothing by itself. Each watched CVE is judged once under the new rule
without a message, and what its CVE record already [states](#what-a-text-states) is only noted.
The exceptions are news: KEV, active exploitation, a first score that makes the CVE critical, and
facts that changed in the same look when both rules report the change. A change that the new rule does not send, such as
a higher score for denial of service only, is only recorded. After that, new evidence under the same rule, such as a
first score or a new vector, raises a CVE once. After an upgrade the dashboard shows a notice while a CVE that the old
rule judged is still watched, for 14 days as a rule. It goes away at once when `level_rule` is stated in `config.yml`
or set on `/config`.

**Going back to an earlier release.** It refuses these two keys, so remove them from `config.yml` first. It also does
not start while the settings overlay holds one of them, or `warnings`: it logs `settings: unknown overlay keys [...]`.
Before you change the release, choose *Use the YAML value* for all three on `/config` and save. If the older release is
already installed, delete those keys from the `settings` object in `settings.json`. It reads the rule recorded with a
watched CVE as its default thresholds. With default thresholds it can therefore send a warning for a watched CVE that
this rule suppressed and its own rule would have sent. It ignores
what a text [states](#what-a-text-states): a queued message is delivered as it was written.

### What a text states

Some flaws are exploited before CISA lists them. The `takeover` rule therefore reads the title and the first 800
characters of an item, and the start of the description in the CVE.org record. A false critical costs trust, so it
knows only a short list of complete English sentences (`src/advisory_radar/stated.py`), for example:

- `This vulnerability is being actively exploited in the wild.`
- `Example is aware that an exploit for CVE-2099-0001 exists in the wild.`
- `..., as exploited in the wild in May 2099.` at the end of a sentence in a CVE.org description, when no later sentence
  mentions exploitation. An item is not read for these

Such a statement makes the CVE critical whatever its score, and never lowers a level. `level_rule: cvss` does not use
it. The advisory page shows the words that counted, whose text it is and the CVE, so that you can check it.

**Whose CVE.** A sentence that names CVE ids is about those CVEs. One without an id counts only when the text names
exactly one CVE, and no GitHub advisory that is not known to be the same flaw.

**One message.** A watched CVE whose record gains a statement is sent once. A later addition to KEV
[still sends its own message](#after-the-window-late-kev-additions).

**What is missed on purpose.** KEV or SSVC can still raise such a CVE later:

- A statement in other words, or with one word more, such as `We are aware of reports that ...`.
- `Exploited in the wild.` alone, because it can be a heading with the answer `No`.
- `This flaw is actively exploited.` after words that may not end a sentence. Only a lower-case word, a closing bracket, a
  year or a CVE id before the full stop, or a new line, ends one. `Fixed in 1.2. This flaw ...` does not. The
  paragraphs of an RSS or Atom item are read as one line, so a statement after a heading, a list or a full date is
  missed there.
- The closing words after a `not`, or before a sentence that speaks about exploitation again.
- An item with several CVEs that does not say which one.
- An item that names only CVEs on record, also when they are only in the panel. Their CVE.org record is still read.
- The text of a `kev` or `nvd` source and of a changedetection.io page change, which can carry lines that were removed.
  A page change is recognised in the `changedetection` source and in the native webhook payload. Text that you send
  as a generic webhook, or read as an RSS feed, counts as the vendor's.

## Warnings

By default only a critical advisory sends a message. A warning is recorded in the panel. That is also the default for
an installation that existed before the key:

```yaml
warnings: panel        # or immediately: every warning sends a message, as in earlier releases
                       # or daily: as panel, and one message a day lists the new warnings
```

The key is global. Write it in `config.yml`, or choose it on `/config`, which saves it to the
[settings overlay](#settings-without-a-restart) over the YAML value. `/config` and `/thresholds` show the value in force.
`level_rule: cvss` with `warnings: immediately` gives the levels and the delivery of earlier releases. The wording stays
[the short message](#what-a-message-says).

**What the panel keeps.** `/inbox?state=panel` lists the warnings that sent no message, and the dashboard counts those
of the last 7 days. The advisory page shows the title, the link, the reason (for example `needs a login`, `local access
only` or `not scored yet`), the CVSS vector and the time. The CVE is watched as before. When it becomes critical, it
sends one message, which says that the CVE was recorded in the panel and not sent.
[After the window](#after-the-window-late-kev-additions) an addition to KEV still sends one. A CVE that rises from
suppressed to warning is recorded in the panel too. If a delivered message had already named it as suppressed, it keeps
the state `delivered`, and only its own page shows the rise. In an advisory with several CVEs, one that is suppressed itself is
recorded as suppressed, with its own reason, also when a GHSA beside it gave no answer.

**What is still sent.**

- every critical advisory
- an Adobe Commerce bulletin
- a warning that nothing can measure again: an advisory without a CVE id and without a severity, one whose page with the
  CVE list stayed unreadable, one that names several GHSA ids of which one gave no answer, and one that only names CVEs
  that are on record, have no daily evaluation left and were not all sent as critical before

**A CVE that nobody ever scores sends no message by default.** Its watch ends after 14 days, or after 30 days while a
lookup is outstanding. It stays visible in the panel, and the page keeps its reason for 90 days. When KEV lists it later,
one critical message is sent.

**The trade-off.** About half of the CVEs that the KEV catalogue gained in 2026 do not match the level rule from their
score alone. Under `panel` and `daily` you see those only in the panel, or in the summary, until their exploitation is
confirmed. Read the panel regularly, or use `daily` or `immediately`, if you need them earlier.

A change of the setting sends nothing by itself, in either direction. The warnings already in the panel stay there, and
a warning that was already queued, held or parked is delivered as before. A change applies to the next pass. After an
upgrade the dashboard notice names this key too, until it is stated in `config.yml` or set on `/config`, or the last CVE
from before the upgrade leaves the watch.

**Going back to an earlier release.** It refuses the key, so remove it from `config.yml` first, and from the settings
overlay as described under [Level rule](#level-rule). It reads the state: it
shows the word `panel` as the outcome, and it does not send the warnings in the panel as a backlog. A CVE in the panel
that becomes critical by its own rule is sent, with the text "recorded as LOW and not sent" (after the window:
"recorded"). What it can send for a suppressed CVE is described under [Level rule](#level-rule).

### The daily summary

`warnings: daily` does what `panel` does, and also sends one message a day about the warnings that went to the panel:

```yaml
warnings: daily
warnings_at: "08:00"   # local time, HH:MM in quotes; this is the default, and it can be set only in config.yml
```

**When.** The first pass from `warnings_at` on sends one message that lists the warnings recorded since the last summary.
If no pass runs before midnight, the first pass of a later day sends it, and one summary covers all the days without a
pass. A day without a new warning sends nothing. The first summary comes the next time that the clock passes
`warnings_at`, and it never lists what was in the panel before you chose `daily`. Set `TZ` on the container, as for
`quiet_hours`.

**What it says.** The title has the number of advisories. Then there is one line for each advisory, the newest first: the
CVE, how many more it names, a short title and the reason. The message has at most 20 lines and 1896 characters, and it
counts the rest. An advisory that is only counted is not listed on the next day. [Pushover](notifiers.md#pushover) shows
1024 characters, so the count of the rest can be missing there.

**What it leaves out.** A CVE that has its own message, that CISA KEV lists or that is suppressed now, and another
advisory about CVEs that are already on record. A CVE that is critical only because you changed a setting is listed,
because [such a change](#level-rule) sends no message.

**How it is delivered.** The summary has the tag `warning`. Quiet hours hold it, and it is retried and parked like other
warnings, but it is never part of a `digest`. Only a [rule](#routing) on `tag: warning` alone matches it. Without one it
goes to the `default` notifiers, or to all. It does not count as the message of a CVE: one that becomes critical is
always sent on its own. It names no advisory, so `/inbox` and the counts on the dashboard leave it out while it waits;
`/parked` lists a parked one.

**Going back to an earlier release.** It refuses `daily` and `warnings_at`, so remove them from `config.yml` first, and
choose *Use the YAML value* on `/config`. A summary that is still queued is then sent as an ordinary warning.

## Risk thresholds

Three numbers complete the [level rule](#level-rule). Under `level_rule: cvss` they decide alone. They can be changed
on `/config`, or written in a `thresholds` block in `config.yml`:

```yaml
thresholds:                 # these are the defaults
  critical_cvss: 9.0        # 0 < x <= 10
  critical_epss: 0.10       # 0 < x <= 1
  suppress_below_cvss: 4.0  # 0 <= x <= critical_cvss
```

Under `level_rule: cvss`:

- **critical** — the CVE is in the CISA KEV catalog, CISA records active exploitation
  (SSVC), or its CVSS is at or above `critical_cvss` with a remote, unauthenticated,
  no-interaction vector, or with an EPSS score at or above `critical_epss`.
- **suppressed** — every lookup answered, the KEV catalog was readable, and the CVSS is
  below `suppress_below_cvss`. The advisory is recorded and watched; no message is sent.
- **warning** — everything else, an unmeasured severity included: an unknown is never
  suppressed. [Warnings](#warnings) says whether it sends a message.

An OSV advisory can be withdrawn, and OSV keeps serving that record. Its lifecycle is kept
rather than ignored, but a withdrawn record is not current severity evidence: it supplies no
CVSS and no complete measurement, so an advisory whose only evidence is a withdrawn record is an
unmeasured warning, never suppressed. The record's aliases are kept: a CVE it aliases is still
looked up and judged on its own CVE.org/NVD evidence, and the CVEs the item's own text names are
judged on theirs, so an item carrying active evidence can still be critical through it. A
withdrawal changes nothing about what was already delivered.

A single source may raise or lower the bar for its own items with its own `thresholds`
block. It states only the numbers that differ; the rest are the global block's, key by key,
and the same validation and ranges apply — a refusal names the source whose block it is
(`nodejs: thresholds.critical_cvss must be a number`):

```yaml
sources:
  - id: nodejs
    type: rss
    url: https://nodejs.org/en/feed/vulnerability.xml
    thresholds:
      critical_cvss: 7.0     # this feed's own bar; the other two follow the global block
```

The same block can be saved to the settings overlay from `/config`, key by key, so a feed
you care about more than the rest can be watched more strictly without editing the file. A
source with no block follows the global numbers, and a disabled source's block is not
resolved until the source is enabled.

When two sources name the same CVE, the one that is classified first judges it under its own
numbers, and the other does not judge it again. The order changes from pass to pass, so give both
sources the same block when such a CVE must always meet the stricter numbers.

Changing a threshold is a change of rules, not of the world, so it does not send the backlog out: each watched CVE
records the numbers it was judged under — its source's block when it has one — and the first
evaluation after a change records the new verdict without telling anyone. A change to a
source's block re-baselines only the CVEs that source queued, and a change to the global block
reaches a source only through the numbers that source does not state itself. The entry keeps
what you were actually told
apart from what the numbers now say, so a KEV hit or a CISA active flag that arrives later
still escalates — that is evidence, not a rule. A CVE that is only in the panel has one more exception: if its
first score, or facts that are critical under the old numbers too, arrive in the same evaluation as the
change or later, its one message is sent.

An escalation counts as told only when a channel accepted it. If the message is dropped
instead, the entry keeps the level you were last told, so the next daily re-evaluation queues
the escalation again for as long as the CVE is watched. A KEV addition that is not told yet
follows its own rule, which outlasts the watch
([After the window](#after-the-window-late-kev-additions)). A delivery only ever raises that
level. When a warning escalation that a channel refused earlier is still queued and a critical
one is added beside it, a pass delivers the critical first, and the late warning leaves the
entry at critical, so the next re-evaluation does not send the critical again.

A message that names a CVE the entry already tracks follows the same rule. One below the level
you were told keeps that level, the message that told it and the watch window as they were, so
it neither lowers the level nor lengthens the window. One at that level or above updates the
entry. Neither lowers what the numbers in force make of the CVE.

`/thresholds`, linked from `/config`, previews one advisory: give it a CVSS, its vector (under
`level_rule: takeover`), an EPSS, its KEV and SSVC state, an inventory verdict (`applies`,
`not_affected`, `unknown`), a source, a product and the advisory's identifiers, and it shows the level, the reason, the values
it was judged on, and which route and notifiers would receive it. It
judges the advisory with the previewed source's own block when it has one, says which numbers
it used, and reads the live configuration without writing anything, so the link can be shared.
Under `takeover` it also takes CISA's Automatable and Technical Impact values, judges that one
vector (CVSS 3.x or 4.0) and assumes that no other provider gave one. Tick *a lookup failed* to preview a CVE that could
not be measured completely. The login setting is the one in force, not an input of the page.
The page previews one CVE: give its id, or no id. For a GHSA id, a vendor id or several CVE ids it says that the level and
the route cannot be predicted. A pass reads the records of those ids and rates each CVE by its own numbers, and the page
looks nothing up.
A route that matches on identifiers needs them: without one the page says the destination
cannot be predicted rather than guessing. A numeric or `kev` predicate needs the advisory's
CVE id for the same reason: the classifier records a score per CVE it judged, so an
advisory-level score is not a measurement a rule can read, and the page asks for the CVE id
instead of inventing one. An `inventory` predicate likewise needs an inventory verdict chosen
above; without one the page says the destination cannot be predicted instead of guessing.

Set the message kind to Escalation to preview the later message about a watched CVE instead.
An escalation carries no source and no product, so a rule that names either never matches
it. The page lists those rules as skipped, routes the escalation with the same entry the
daily pass queues (its tag, its one CVE id, that CVE's score and EPSS, and its KEV
membership), and says which fallback wins when no rule matches: the `default` notifiers, or
every enabled notifier. The source you pick only chooses the thresholds that judge the CVE,
as the source that queued the watch does, and the product is ignored. Give exactly one CVE
id: an escalation names that CVE and no other identifier. The page reads no state, so it
cannot tell whether the daily pass sends the escalation, which depends on what the first
message told; it shows where an escalation would go if one is sent.

## Routing

By default every message goes to every enabled notifier. A `routes` list in `config.yml`
narrows that per message: rules are checked in the order written and the **first match
wins**, so the most specific rule goes first. Under `warnings: panel`, the default, a rule for `tag: warning` gets only
the few warnings that are [still sent](#warnings); `advisory-radar check` says so. Under `warnings: daily` it also gets
[the daily summary](#the-daily-summary). A rule matches on one or more of:

| Match key | Matches when |
|---|---|
| `source` | the message came from the source with that id; an escalation has no source, so it never matches a source rule; Adobe Commerce bulletins use `adobe-commerce` |
| `tag` | the message's severity is exactly that value (`critical` or `warning`) |
| `product` | the item matched that watchlist product id; Adobe Commerce bulletins carry `magento` and `adobe-commerce`; a message without a product match, such as an escalation, never matches a product rule |
| `ids` | any id in the message matches the pattern, case-insensitively (`CVE-2026-*`, `GHSA-*`) |
| `min_cvss` | the highest CVSS measured for a CVE the message names is at least this number (`0 < x <= 10`) |
| `epss_gte` | the highest EPSS measured for a CVE the message names is at least this number (`0 < x <= 1`) |
| `kev` | `true` when at least one CVE the message names is in the KEV catalog, `false` when none is |
| `inventory` | the advisory's inventory evidence is one of the listed statuses (`applies`, `not_affected`, `unknown`); requires an imported inventory, otherwise the rule never matches |

The three predicates read only what the classification measured, which the queued message
carries: the CVSS and EPSS of every CVE it judged, and its KEV membership. A message with no
measured score never satisfies a numeric predicate — an advisory with no CVE id has an
advisory-level OSV label, not a CVE measurement — and an unmeasured KEV membership, because
the catalog could not be read, satisfies neither `kev: true` nor `kev: false`: the rule
describes evidence the message does not have, and a route chosen for a fact nobody observed
is worse than no rule. Adobe Commerce bulletins carry `source_id: "adobe-commerce"`,
`products: ["magento", "adobe-commerce"]`, `scores` from the bulletin's CVEs (keeping each CVE's
highest CVSS) when detail pages are available, and `kev` (`true` on any KEV hit, including cached
KEV; `false` only when both KEV and detail page were read with no hit; `None` otherwise; KEV
follow-ups set `kev: true` and `scores: {}`). An escalation carries the score and EPSS of the CVE
it names, so the predicates apply to it; it carries no source and no product, so it matches no
`source` rule and no `product` rule, and `/thresholds` with the message kind set to Escalation
shows which of your rules that skips.

A `match.inventory` value is a non-empty list of `applies`, `not_affected` and `unknown`; an
unknown value or another shape is refused when the configuration loads. When an inventory is
imported, the pass computes each message's status with the same evidence as the advisory page
and uses it for this routing decision only: it is not added to the stored message, the state
or a digest's text, and it does not change classification or priority. With no inventory
imported, the pass supplies no inventory status, so a `match.inventory` rule does not match
and the message falls through to later rules or the fallback, leaving existing routing
unchanged.

A `match.tag` outside `critical` and `warning` is refused when the configuration loads: a
message can carry no other tag, so such a rule could never fire. A `match.min_cvss` outside
0..10, a `match.epss_gte` outside 0..1 and a `match.kev` that is not a boolean or documented boolean string are refused the
same way — a rule outside the range a score occupies could never fire either. A rule naming a
source id that no source defines still loads — a rule may be staged before its source — and
`/config` reports it as inert until that source exists. `adobe-commerce` is permanently reserved
for built-in Adobe Commerce bulletins: it cannot be used as a feed source `id` (enabled or
disabled), and `/config` always recognises it even while `adobe_commerce: false`, preserving routes
for queued bulletins and staged rules.

Every key present in one rule must match. `notifiers` names the enabled channels the
message goes to, and `default` is used when no rule matches. Every id must name an
**enabled** notifier in the effective configuration — one the settings overlay adds counts,
one it disables does not — or the configuration is refused when it loads. The `release-parked`
and `drop-parked` recovery commands read the YAML alone and do not enforce that membership:
they need the state path, not a delivery target.

```yaml
routes:
  - match: {source: php-releases}
    notifiers: [matrix-php]       # a source's channel, whatever the severity
  - match: {min_cvss: 9.5, epss_gte: 0.3}
    notifiers: [phone]            # only a score that measured this high reaches the phone
  - match: {tag: critical}
    notifiers: [discord-security]
default: [discord-security]
```

With an inventory imported, an opt-in low-noise policy can keep `not_affected` off the urgent
channel; list the critical rule first because the first matching route wins:

```yaml
routes:
  - match: {tag: critical}
    notifiers: [discord-security]
  - match: {inventory: [applies]}
    notifiers: [phone]
  - match: {inventory: [unknown]}
    notifiers: [review]
  - match: {inventory: [not_affected]}
    notifiers: [log]
default: [discord-security]
```

The form refuses a default selection with no rule at all (with no rules every enabled
notifier receives every message). With no `routes` block at all — or an empty list —
nothing changes: every message goes to every enabled notifier. So does a message that matches no rule when no `default` is set
(`default` applies while at least one route is configured). A route that leaves a message
with no notifier is a **failed pass**, not silence: delivery logs the error and the message
stays queued until the configuration is fixed.

The same rules are editable on `/config#routes`: three fixed rows (a source id, a severity tag,
a product id, an ids pattern, a minimum CVSS, a minimum EPSS, a KEV state, an inventory
verdict with checkboxes for `applies`, `not_affected` and `unknown`, and the notifiers to send
to) plus a default selection. Saving
replaces the whole block in the overlay, so a form with every row empty keeps the YAML's
rules; a partly filled row is saved as written and the validator reports what is wrong. The
notifier membership is judged once, after the merge, so a rule may select a notifier the
overlay itself adds.

## Delivery: digests, quiet hours and signed webhooks

Two delivery policies live in `config.yml` and on `/config`, and neither changes what a message
contains while it is off. A digest is one message per routing group: entries are grouped by the
notifiers `routing.select` chooses, because two advisories that go to different channels cannot
share a message. The title states how many advisories it covers, the body lists one line per
advisory (its title, plus up to three short identifiers), and the digest is tagged `critical`
when any covered advisory is critical. It lists at most 20 advisories and never exceeds the
character budget one Discord message accepts; anything beyond either cap is counted in a final
`(+N more not listed)` line rather than dropped. A digest is posted once per destination, so a
failed attempt counts once against every advisory it covered, and delivery records each of them
separately; a destination that already accepted an advisory is not sent it again, and a digest
rebuilt after a partial acknowledgement carries only the advisories that destination still needs.

```yaml
digest: true                 # one message per routing group instead of one per advisory
quiet_hours: 22:00-07:00     # local time, wraps midnight; empty or absent means off
```

`quiet_hours` holds **non-critical** messages until the window ends: they stay in `pending`,
are not counted as failed attempts, and go out on the first pass after the window. A critical
message is never held, and a held message does not take one of the pass's delivery slots, so a
queue of them cannot push a critical advisory behind it. The window is half-open, so `07:00` is already outside
`22:00-07:00`; `00:00-00:00` is an empty window. It is read in the process's local timezone, so
set `TZ` on the container if the service should not run in UTC. Both keys are overlay-writable,
so the Settings form on `/config` changes them without a restart.

A `log` notifier (`type: log`) needs no url or secret. It writes each message to the application log
and delivers nothing, but it reports success, so the state records every message as delivered. Use it
for a shadow run: the instance evaluates what it would send before real channels are configured.

A pass delivers a bounded number of queued advisories. When more are queued than that, it takes
the critical ones first and fills the rest of its window in queue order, so a long queue of
warnings cannot hold a critical advisory behind the limit. Messages that name a CVE in the KEV
catalogue go ahead of the others of their class, and of the whole window once it is filled. A digest is built from the same
window, and one that covers a critical advisory counts as a critical message. The stored queue
keeps its order.

One guarantee holds on every path (one message at a time, quiet hours, digests, routes): a
payload that a channel refuses and that carries no critical advisory never keeps a payload that
does carry one from being tried in the same pass. A payload is what one request carries: a
message, or the digest of the advisories one destination has not yet accepted. The rule behind
the guarantee is that a failure does not end the pass. After the first failure (a refusal, an
unreachable channel, or a route that names no enabled notifier) the pass goes on, but it sends
only payloads that carry a critical advisory. A payload with none waits for the next pass: it is
not sent, and it does not count as an attempt for the messages it would have carried. A message,
or a group's batch, that has already started still goes to all of its channels. A destination that already accepted
an advisory is never sent it again. This matters most for digests. A destination that has accepted
the critical advisory of a group is owed only that group's warnings, so its digest carries no
critical advisory, and if it refuses that digest the critical advisories of the other groups are
still sent. The pass still reports the failure.

A failed pass therefore tries every critical advisory of its window, where it used to stop at
the first failed message. During an outage each critical advisory of the window takes one
attempt per pass, and a channel that is down receives one request for every critical message or
digest, so the critical advisories reach the parking limit together. Warnings that no critical
payload carries wait untouched. After a failure, a later critical advisory can reach a channel
before an earlier one that the channel refused.

The parked list holds at most 50 messages. When it is full, a message that has used its three
attempts stays in the queue. It is not sent again and it is not discarded: it waits until you
release or drop parked messages, and every pass reports a failure while it waits.

- **Not blocked:** the other messages. A waiting message takes no place in the delivery window or
  in the room for new advisories, so new advisories are still classified and sent, and the
  warnings behind it are still tried.
- **Blocked:** new advisories from feeds, critical ones included, once 50 messages wait in this
  way. This limit keeps the queue bounded while a channel stays broken. The new advisories are kept
  unclassified in the state and the log reports `classification stopped`. They are not lost, but
  they are not sent either, even if the channel recovers, until you make room with
  `release-parked`, `drop-parked` or `/parked` and fewer than 50 messages wait. The next pass moves
  the waiting messages into the parked list, where they need a decision too, and the pass after it
  classifies new advisories again. Escalations and Adobe Commerce bulletins are not counted by this
  limit.

A generic `webhook` notifier may carry a signing secret, referenced from the environment:

```yaml
notifiers:
  - id: hooks
    type: webhook
    url: ${WEBHOOK_URL}
    secret: ${WEBHOOK_SIGNING_SECRET}
```

With a secret set, every request carries two headers:

| Header | Value |
|---|---|
| `X-ADR-Timestamp` | the Unix time the request was signed, in decimal seconds |
| `X-ADR-Signature` | `sha256=` followed by the lowercase hex HMAC-SHA256 of `timestamp + "." + body`, keyed with the secret |

`body` is the exact byte string posted — the JSON is serialised once — never a re-serialisation
of it. A receiver verifies a request by parsing the timestamp, refusing one more than 300
seconds from its own clock, reading the raw body bytes, recomputing
`hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()`
and comparing `"sha256=" + digest` with the header using `hmac.compare_digest`; a plain `==`
would leak timing information. With no secret, no signature headers are sent and the request is
byte-for-byte the one earlier versions sent.

## What a message says

A message about an advisory has at most five lines and 400 characters, title included. A synthetic example:

```
CRITICAL: nginx - remote code execution, no login needed
CVE-2099-10002 (+3 more) - CVSS 9.8 - not in CISA KEV
Affected: before 1.31.2. Fixed version: see the link
<https://vendor.example.com/advisory/10002>
```

1. The first word is the level, or `EXPLOITED` when CISA KEV or CISA SSVC confirms exploitation. A later escalation
   starts with `NOW`. Then come the product (or the advisory's heading, cut to fit) and what the vulnerability allows.
   A routing `tag` is still `critical` or `warning`.
2. The CVE that decided the level, how many more the advisory names, its CVSS when one was measured, and its
   exploitation status. A CVE that only a GitHub advisory rates gets a score that stands for the rating, marked
   `(approximate)`. `reported exploited (vendor)` or `(CVE record)` is what [a text states](#what-a-text-states) and
   CISA has not confirmed. `not in CISA KEV` is a fact about the KEV catalogue. It does not say that there are
   no attacks: the vendor may know of some before CISA does, and the link says more. When the catalogue could not be
   read, or the advisory has no CVE id, the status is `unknown`. A high EPSS is
   a forecast and is never written as exploitation.
3. The affected versions from the CVE.org record of that CVE, and the fixed version. The fixed version comes from a PHP
   or Node.js release page, or from a record that states one affected range with an end. Otherwise it is `unknown`.
   `see the link` replaces it when the CVEs of the advisory have different fixes, and for a Debian advisory, because
   Debian ships a fix under its own version. Another distribution can do so too: the link decides. A `…` says that more
   versions are affected than the line names.
4. In an escalation, what you were told before, and the day.
5. The link. It is never cut. The other lines are shortened first, then the versions are left out. The limit of 400
   holds for links of up to 150 characters. A link that is not a public `https` address is left out.

`remote code execution` and `login bypass` are written only when a CWE id of the CVE, or the name of its row in the KEV
catalogue, says so. A CWE id counts only with a network vector, and the name alone only when no provider gave a vector.
When providers disagree, the vector with a high impact and the fewest obstacles counts, as in the
[level rule](#level-rule). The advisory page lists all of them. The text of a feed is not used, because it can be about
another vulnerability. Without such evidence a critical takeover is a `remote takeover risk`, and one that is critical only
because CISA rates it automatable with total impact, without a network vector, is `total impact (CISA)`.

An Adobe Commerce bulletin keeps the same limits. It names the bulletin, whether it is exploited, the highest CVSS,
whether a login is needed, the fixed versions, and the link. When the page has no such versions but mentions a hotfix,
the message says `see the link`. A critical one also asks whether customers must be told.
When both KEV and Adobe's page were read and neither reports exploitation, it says `not in CISA KEV` too.

Everything else, such as all identifiers, the EPSS value, the vectors and the source, is on the advisory page
(`/advisories/<id>`). A message that an earlier release queued is delivered as it was written.

## Decision model

Many advisories arrive before their CVE has a score. An optional decision model, local or remote, can read the public
description of such a CVE and answer four fixed questions: from where it can be attacked, what an attacker can do, and
whether a login or a user action is needed. The answers are a label for the reader:

```
Model estimate, not a measured score: reachable over the network; code execution; no login; no user action (model my-model, 2099-05-14)
```

**The label is in the panel only.** It is on the advisory page and in `/inbox`, never in a message. What is sent, when
and to whom stays as it is without a model. Nobody has measured yet how good these answers are on CVE texts
([issue #283](https://github.com/mikomiel/advisory-radar/issues/283)). Read the label as a hint, not as a fact.

The feature is off until `config.yml` has the key. The settings overlay cannot set it. Three examples; the model ids are
placeholders:

```yaml
# A remote service: Jev, https://docs.typesafe.ai/
decision_model:
  protocol: systemone
  url: https://api.typesafe.ai
  model: YOUR-MODEL-ID
  api_key: ${DECISION_MODEL_KEY}
```

```yaml
# A local server: Basal, https://github.com/rkinas/basal
decision_model:
  protocol: systemone
  url: http://basal:8000
  model: YOUR-MODEL-ID
```

```yaml
# Any server with Chat Completions and strict JSON schemas, for example Ollama or LiteLLM
decision_model:
  protocol: openai-compatible
  url: http://ollama:11434
  model: YOUR-MODEL-ID
  timeout: 30
```

| Key | Meaning |
|---|---|
| `protocol` | `systemone` (`POST <url>/v1/systemone`) or `openai-compatible` (`POST <url>/v1/chat/completions`) |
| `url` | The base address of the server, without a user name, a query or a fragment. A `/v1` at its end is dropped. |
| `model` | The model id that is sent and shown, up to 100 characters. An alias can move to another model, so use a fixed version if the provider has one. |
| `api_key` | Optional: `${NAME}` or `${NAME_FILE}`, sent as a bearer token. It needs `https`, unless the host is this machine, a private address, a name without a dot, or a name that ends in `.local`, `.internal` or `.home.arpa`. On such a network, plain `http` sends the key unencrypted. An IPv6 form of an IPv4 address (6to4, NAT64) does not count as private. |
| `timeout` | Seconds for one call, 1 to 30. The default is 10. |

In a container, `localhost` is the container itself. Reach a server on the host or in another container by its host name,
for example the service name in the Compose file.

**When it is asked.** Once, when a new advisory is judged a warning, the CVE that decided has no CVSS and no severity
label, its CVE.org record has an English description by the CNA, and the KEV catalogue was read and does not list it. The
calls come after the delivery, so no message of the pass waits for the model. A pass makes at most 5 calls, one try each,
inside the [pass budget](#the-pass-budget), and stops after 2 failures in a row. As for every request, two waits are not
cut: resolving the host name and sending the request. An advisory gets no label when it is still in the queue after the
delivery, for example in quiet hours, or when its CVE was read in an earlier pass because the time of that pass ran out:
the description is not stored. A dry run asks nothing.

**How long it is shown.** While the CVE is watched and has no score, with the model id and the day. It goes away when the
CVE gets a score or the severity of a GHSA. An answer "the text does not say" is left out.

**What leaves your network.** Only the CVE description, cut to 4000 characters and without CVE ids, and the fixed
questions. Never feed text, titles, links, the watchlist, the inventory or host names. A description usually names its
product. From the descriptions you ask about, a remote provider can learn roughly which products you watch. Use a local
server if that matters to you.

**When it fails.** No answer in time, any status but 200 (a redirect is not followed), an empty answer, more than
64 KiB, a refusal, an answer that was cut short or that is not one of the options: the advisory is handled as if the
feature were off. The log and `/config` name the kind of the error. The text of a model is never printed or logged.
`/config` and `advisory-radar check` show the setting without the key, and neither contacts the server.

**Going back to an earlier release.** It refuses the key, so remove `decision_model` from `config.yml` first. It ignores
the labels in the state.

## Message language

`language` sets the language of the words the service writes into a notification: the advisory messages, the
escalations, the digests, the Adobe Commerce bulletin messages and the `test-notify` message. The values are `en` (the
default) and `pl`, in lowercase. Any other value is refused when the configuration loads.

```yaml
language: pl                 # en (the default) or pl
```

Only text the service writes is translated. The
heading and text of an advisory come from its feed and stay as the publisher wrote them, apart
from three things the service writes itself: the summary of a changed changedetection.io watch
(`Page changed (last_changed=...)`), the words of a native changedetection.io webhook payload
that names neither a watch title nor a URL (the title `change`) or that carries no diff (the
summary `page changed`), and the sentence that opens the summary of a CSAF item (`Vendor
statements, revision ... of ...; not a check of your installed versions.`). A watch title or a
diff the sender supplies is the sender's text and is never translated, even when it reads the
same, and neither is the list of statements that follows the CSAF sentence: it is built from the
vendor's CVE ids, status names and product names. Identifiers and the names CVSS, EPSS, SSVC, KEV
and GHSA are never translated.

The `tag` of a message (`critical` or `warning`) is a routing value, not text, so it stays
English in every language. A [routing](#routing) rule that matches `tag: critical` and a notifier
that reads the tag from the payload behave the same whatever `language` says. Only the level word
in the title (`CRITICAL`, `KRYTYCZNE`) changes.

The key is YAML-only: `/config` does not edit it, and a settings overlay that carries it is
refused. A reload (the button or `SIGHUP`) applies a change from the next pass, without a restart.
A message is written when it is queued, so a message already waiting keeps the language it was
written in. The words of a digest itself (its title and the `(+N more not listed)` line) are
written when it is sent and follow the setting at that time, while the advisory lines inside it
are the queued titles. The web UI stays English whatever the setting is, and shows a queued
message's title as it was written.

## Advisories, filters and the queue

`/alerts` filters the seen advisories by severity tag, the configured source id the message
was queued from, outcome, a case-insensitive text search (identifier and title), an
inclusive UTC day range and, while an [inventory](inventory.md) is imported, the evidence it
gives (`inventory=applies`, `not_affected` or `unknown`). The source filter matches the stored
`source_id` exactly and never the advisory heading: the heading is display text, and a record
written before source ids were stored carries none, so the filter excludes it rather than
matching an empty value.
Every filter lives in the URL query string, so a reload or a shared link keeps it. The list
is paged with a keyset cursor (50 rows, newest first by time then identifier) instead of a
fixed cap, and each row links to the advisory's page (the identifier is encoded in the path,
so a stored GUID or URL containing slashes still opens). An advisory's identity is kept
exactly as the publisher sent it — only its log and display spelling is escaped — because
transforming an identity can merge two advisories into one. `/advisories/<id>` shows the stored
classification — tag, source id and heading, title, the identifiers and CVEs, whether any was
KEV-only, the watchlist products the item matched, the per-CVE levels and CVSS, and the
notifiers that accepted the message — for a delivered message, a pending one or a parked one.
It never renders the message body: a delivered record does not retain it, and a pending or
parked queue entry still carries its own body only until it leaves the queue. The record is
stored once per delivered message and each identifier points at it, so an advisory that names
thousands of identifiers does not multiply it. A record written by an older version says its
details were not recorded instead of inventing them, and a delivery older than two years says
its details moved to a state-archive file (`deployment.md`, "State size and retention").
`/parked` releases or drops a
single message per row while keeping the bulk actions, and `/runs` filters by exit code and
day; the writer keeps only the last 200 passes, so that page states the cap rather than
paging. The dashboard's **Run a pass now** reports the result of that request above the
last-pass line: finished, failed, already running, or not available in this process, so a
busy or failed request is not read as the previous successful pass. The result travels in a
signed token that expires after two minutes and is bound to the signed-in session, so a
missing, stale or other-session token renders no notice.

`/parked` lists each parked message with its tag, title and identifiers, the number of delivery
attempts, and the channels that had already accepted it, as the state recorded them: a value the
state does not hold is shown as not recorded, never invented. The title links to the advisory page
of one of the message's identifiers, preferring one whose page shows that message. When another
message owns every identifier it names (a newer escalation about the same CVE, say), the page shows
that message instead, and a message that names no identifier has no page to link to. **Release**
returns a message to the delivery queue, where the next run retries it with a fresh attempt count,
and a channel that already accepted it is not sent it again. **Drop** discards a message: it is not
delivered and nothing is remediated. A dropped message about a KEV addition
[does not come back](#after-the-window-late-kev-additions).

**Release all** and **Drop all** act on the queue the page listed, and their buttons state how many
messages that is. **Release all** is one step. **Drop all** is two: it shows a confirmation page that
names the count and the effect ("N parked messages will be discarded; none of them is delivered and
nothing is remediated"), lists every message it would discard, and offers **Drop N parked
messages** or **Cancel**. The page needs no JavaScript, and Cancel is a plain link back to
`/parked` that changes nothing. Each bulk form carries a digest of the messages shown, and the
action compares it, under the state lock, with the queue it is about to change. A message parked
after the page was rendered makes the two differ: the answer is `409` with nothing written, so a
new message is never released or dropped unseen. Both steps of a drop check this, so a queue that
changes while the confirmation page is open is refused when you confirm. Reload the page and decide
again. A form without a digest is refused the same way. The drop itself is
`POST /parked/drop/confirm`; `POST /parked/drop` only shows the confirmation page and changes
nothing, so a script that dropped the queue through it posts the same `digest` and form token to
`/parked/drop/confirm` instead. The `release-parked` and `drop-parked` commands carry no digest and
act on the whole queue.

`/inbox` is the work list across the whole lifecycle. Its rows are one per identifier, and
each row keeps every fact the state holds about it — a parked message, a queued one, carried
work, an earlier delivery, an event — with the most actionable fact shown and the rest listed
under **Also**. Ownership is recorded, not inferred: when a message is queued it records the
identifiers it introduced, and that list never changes, so delivery, parking or release cannot
move an identifier to a message that arrived in between. A later message that names it again
is a mention — context that never replaces its own state or severity, so a new feed item cannot
hide a parked critical or requeue a delivered GHSA. A suppressed message does not record an
identifier another message owns, so it cannot hide queued work. An escalation or an Adobe
bulletin is about everything it names and always counts as work, even when the identifier
already has history. An entry written before that record is settled with the same earliest-claim
rule on the next pass, before it can be delivered or dropped. `/advisories/<id>` opens the message that owns the identifier — a parked or queued
owner before a mention — so the detail page matches the row it was opened from, and a live
escalation shows the delivery that preceded it below. Each row's severity is the level recorded for that identifier,
falling back to the message's tag when it has none, so a multi-CVE message with mixed levels
does not label every row with its strongest one. The same rule decides what a delivery event
delivered (only the identifiers its seen records point at; an escalation or bulletin is about
all it names) and whether a carried item is new work (one naming only already-classified
identifiers adds context instead of promoting them back into the queue). `state` accepts `open` — everything the queue still
owes: pending, held, carried and parked — or exactly one of pending, held, carried, parked,
delivered, dropped, filtered, panel, suppressed, backlog, alias, not-security and notified. The state
and tag filters select one fact and must select the same one; a row matches when some recorded
fact does. `pending` matches every unsent fact, the ones the quiet window holds included;
`held` narrows to those. `source` (a configured source id the row's messages named), `q` and the
inclusive UTC `since`/`until` days behave as on `/alerts`, with the same 50-row keyset
pagination; a date range matches a fact whose stored time this process can render, and an
unrepresentable one is neither recent nor an error. Identifiers that one message named are
listed as related, never merged into one row: the state records co-occurrence, not an alias
map, and merging a multi-CVE bulletin would lose each advisory's own evidence. The
**Remediation** column says `not tracked`: this version does not record whether a vulnerability
was fixed, so transport is never presented as remediation.

The dashboard counts undelivered criticals, quiet-window holds, parked and
awaiting-classification advisories above the last pass with the same reader and predicate the
inbox uses, so each tile shows exactly the number of rows its link renders. The work-owed block
reports the oldest recorded queue time (and separately how many entries have no recorded time),
deferred enrichment, unhealthy sources and deliveries since UTC midnight, whose link carries
that same day; a pass that exited 0 while work remains says **deferred work** instead of
reading as complete.

Every accepted or dropped message is also kept as a delivery event with its own time,
outcome and accepted destinations. A later escalation adds an event beside the first-seen
record instead of rewriting it; an Adobe bulletin never becomes a first-seen record, so its
event is the only history that names it. `/advisories/<id>` lists those events under
**Notifications**, and `/alerts` shows the latest 20 escalation, Adobe and daily summary events under
**Recent notifications**, independent of the filters — the general history still discovers a
notification after its queue entry has left.

## Inventory

An imported SBOM or scan result adds version-aware evidence to the advisory page, a filter to
`/alerts`, and -- only for routes that opt in with `match.inventory` -- a routing input. It never
changes classification or priority, and without such a rule it changes no routing, digest or
notification; with no inventory imported, a `match.inventory` rule never matches. The web UI
uploads a file on
`/inventory`, and the YAML can name a directory that a scanner or a CI job writes into:

```yaml
inventory:
  dir: /data/inventory     # optional: where dropped *.json files are read at the start of each pass
  mode: latest             # latest (default: newest *.json) or merge (combine all *.json, fail-closed)
  max_age_days: 30         # 1..3650: after this an inventory can no longer clear an advisory
```

`dir` and `mode` are YAML-only (the overlay cannot set them). `dir` must be a directory inside the
directory of `state_path` or of the configuration file, and not contain the directory of
`state_path`; a relative name is relative to the directory of `state_path`. `mode` defaults to
`latest` (single newest `*.json` file); `merge` opts in to combining every non-hidden `*.json` file
in `dir` incrementally into one inventory, failing closed if any file is corrupt, unreadable, a
symlink, non-regular, or pushes directory or raw total entry limits over their bounds, and retrying
on the next pass if directory membership changes mid-merge. A merge is
[as old as its least recently changed file](inventory.md#the-age-of-a-merge). With the shipped compose file `/data`
is the data volume, so `/data/inventory` is a directory of that volume. Without `dir`, an upload on
`/inventory` is the only way in. Formats, limits and the meaning of each result are in
[inventory.md](inventory.md).

## Settings without a restart

The `/config` page changes thirteen things without editing the YAML or restarting the
container: `notifiers`, each source's `enabled` flag, watch `tag`, threshold block and poll
`interval`, the sources the overlay itself adds, `poll_interval`, `hidden_source_hosts`, the routing
`routes`/`default` block, the risk thresholds, the [level rule](#level-rule) with `include_login_required`,
[`warnings`](#warnings), the delivery `digest` switch and its `quiet_hours`
window. The notifier form manages the whole list — that is how a channel is added, edited or
disabled — and while the overlay holds a notifier list, that list
replaces the YAML's membership and ordinary fields; a notifier's `headers` and YAML-owned
credentials (`url`, `key`, `password`, `token`, `secret`) stay in the YAML, carried over by
`(id, type)` — type changes never inherit another type's credentials, and literal YAML
secrets are never copied when a row is saved. An enabled overlay notifier missing a required
credential fails load naming it and `settings.json`. A notifier added to the
YAML while the overlay holds a list is not used until that section is removed from the
overlay. Sources work the other way round:
the YAML owns the list and the overlay may only **add** to it, so a source added on
`/config` needs no edit to a read-only config mount while a YAML edit never loses to an
older overlay. The two may not share an id — the overlay refuses one the YAML already
defines, so which URL is polled is never decided by merge order. A save writes
`settings.json` next to `state_path` (on the `/data` volume); it is not part of the state
document, whatever store holds that. The save applies immediately when the state lock is free; if a pass holds the lock, the
page says the revision is not live yet, and Reload applies it when the pass finishes. Each
form carries a fingerprint of the configuration it was rendered from, so a second tab —
after another save, a YAML edit, or the overlay being deleted and recreated — is refused
with `409` instead of overwriting rows it never saw. The overlay is written under a sidecar
lock (`settings.json.lock`, the same `flock` mechanism the state file and the watchlist
use), so the read, the revision comparison, the increment and the atomic replace are one
transaction: two processes sharing one `/data` volume cannot both read revision 0 and write
revision 1. Every form also carries the revision it was rendered from, and a save from an
older revision is refused with `409` instead of replacing a newer document — the
fingerprint is the broader check (a YAML edit moves no revision), the revision is the
cross-process guarantee. Multi-instance use over a shared volume is therefore supported at
that granularity: settings writes serialise, while each process still applies what it
loaded until it reloads.
`SIGHUP` re-reads `config.yml` and the overlay, for a configuration edited by hand. Every
other setting stays in `config/config.yml`; editing most of it needs a reload (the button
or `SIGHUP`), not a restart — `web.host`, `web.port`, `state_path` and `storage` are bound when the
process starts, and a change to one of them needs a restart.

`settings.json` holds no secret. The overlay stores a notifier's `url`, `key`,
`password`, `token` or signing `secret` only as a `${NAME}` or `${NAME_FILE}` reference or as
the marker of a [stored secret](#stored-notifier-secrets), whose value is in `secrets.json`. It
refuses a literal value, and does not accept `headers` at all. Changing an environment
variable still needs a restart, because the process reads the environment when it starts.

### The configuration page

`/config` is one page with five anchored sections: Settings, Risk thresholds, Sources, Notifiers
and Routes (`#settings`, `#thresholds`, `#sources`, `#notifiers`, `#routes`). It needs no script.
The Sources and Notifiers sections list every built-in type before anything is submitted: what
the type does, the keys it needs, and which of them take a reference. These tables draw the same
catalogue as `sources.md` and `notifiers.md`, and the test suite pins the three together, so a
type added to the catalogue appears on the page without a separate edit.

Choose a type (`/config?add_source=<type>#new-source` or `/config?add_notifier=<type>#new-notifier`)
and the form that opens asks for that type's keys only. A required key is marked, a reference key
takes `${NAME}` or `${NAME_FILE}` (a notifier's also takes [the value itself](#stored-notifier-secrets)), and a key only the YAML can set, a `webhook` notifier's
`headers`, is named as such. Every other key a configured entry carries stays as written when its
row is saved.

A refused save of the Sources, the Notifiers or the Routes form gives the page back with that form as it was
typed, the reason, fresh form state and nothing written. So does a test of an unsaved source that
fails or cannot start, except that it gives back only the new-source block: the rows are drawn
from what is saved, because the test was not about them and the page may be older than a save.
Plain fields come back as typed. A credential field comes back only when it holds a whole
`${NAME}` reference: a literal secret is never shown again, and a reference is never
replaced by the value it names. Where a notifier's credential may be typed, its field always comes back
empty and the page asks for the value again. The Settings and Risk thresholds forms and the OPML
import are not catalogue-driven and still answer a refusal with a short page that keeps nothing of
what was typed. A form that went stale is still refused with `409`, on the page it always had.

An enabled notifier row has **Send test message**. It asks first, then sends one real message
through the notifier that is running now (see `notifiers.md`). It stores nothing. A row whose saved
entry is not what is running, because it was edited or saved since the last reload, is marked
**not live yet** and is not tested until a reload applies it.

### Stored notifier secrets

A credential of a notifier that only the overlay defines, one added on `/config`, can be kept in
`secrets.json` beside `settings.json` instead of in the environment. Type it in the credential field of the
add form or of the notifier's row: a whole `${NAME}` or `${NAME_FILE}` is a reference as before, and anything
else is stored as the credential itself. A notifier the YAML defines has no such field.
[Deployment](deployment.md#stored-notifier-secrets) covers the file, its rights, backups, the switch
`ADVISORY_RADAR_WEB_SECRETS` and what to do before a downgrade.

- **Where it works.** The fields are there only when the browser's connection is HTTPS or goes to `localhost`
  or a loopback address. Otherwise the page says why, and a posted value is refused.
  [Deployment](deployment.md#stored-notifier-secrets) says how the program knows that behind a proxy.
- **Write-only.** A field is always empty and says `stored on <date>` when a value exists. Leave it empty to
  keep the value and type a new one to replace it. The box beside it removes the value. After any error type the
  value again, because the page does not hold it.
- **A new destination needs the credentials again.** When you change a key from the table below, enter every
  stored credential of that notifier in the same save. Otherwise nothing is written.
- **Removing a notifier.** The row of a notifier added here has **remove this notifier**, which also deletes its
  stored values. While a routing rule or the default selection names it, the save is refused and says which.

In `settings.json` the key holds the fixed marker `${ADVISORY_RADAR_STORED_SECRET}`. The marker is not a
variable: it is never read from the environment and never listed under `overlay_references`. It is refused in
the YAML, anywhere in the overlay except as the whole value of a notifier's credential key, and on a notifier
whose id the YAML defines. The value itself is used literally, so a `${NAME}` inside one is not expanded.

A value has 8 to 4096 ASCII characters without control characters; an `ntfy` password may have others too. A
stored `url` has to be `https` and may not name a private or local address, such as `.local`, `.internal` or
`.home.arpa`; the form also resolves its host and refuses a url whose host has no address at that moment.
`allow_private_sources` is about sources and changes nothing
here. A `url` that is a reference and an `smtp` `host` are not checked. For a server on your own network keep
`url: ${NAME}` and store its token.
A stored `smtp` password is used only with `use_tls` or `implicit_tls`.

Every stored value belongs to the destination it was entered for:

| Type | A change of one of these makes the stored values count as missing |
|---|---|
| `apprise` | `url`, `key` |
| `discord_webhook`, `matrix_webhook`, `slack_webhook`, `webhook`, `gotify` | `url` |
| `matrix` | `url`, `room` |
| `ntfy` | `url`, `username` |
| `smtp` | `host`, `port`, `use_tls`, `implicit_tls`, `username` |
| `pushover` | none, its server is fixed |

So changing the overlay, in a browser session or in the file, cannot send a stored password to another
server. The page refuses such a change; one made in the file makes the value count as missing, and changing the
destination back makes it usable again. The keys are compared as they are
written, so what a listed `${NAME}` in one of them holds stays the operator's decision. The table is about the
credential, not about who reads the alerts: an ntfy `topic` or an smtp `to` can change, and the value is still
used with the same server.

A value can be missing because it was never stored, its destination changed, `secrets.json` is damaged or the
switch is off. It is also missing when the save that entered it was interrupted, or when `settings.json` was
restored from an older copy than `secrets.json`: enter the credential again then. The program still
starts. The notifier makes no request, and its messages are treated like messages to a channel that is down:
they are retried, then parked, and can be released once the secret is back. A second notifier on the
same route still gets its own copy. `/config`, the dashboard and the log say
*secret missing* with the reason, a test message reports it, and `advisory-radar check` prints it and exits `1`.

### Which variables the overlay may reference

`${NAME}` reads any variable of the process, and the overlay is written from a browser session.
Left open, that session could send the login token, a database password or another channel's
credential to a URL or a mail host it chose. So the YAML lists the variables the overlay may
name, and the overlay can name no others:

```yaml
overlay_references: [DISCORD_WEBHOOK_URL, FEED_TOKEN]   # YAML-only; absent or empty means none
```

- The key is YAML-only. It is not one of the thirteen overlay keys, so no form can widen it, and a
  value that is not a list of upper-case variable names is a configuration error. `X` and
  `X_FILE` are one family: listing either allows both spellings.
- Every string of the overlay is checked, not only the credential keys, because a reference in a
  path, a host list or a route is still a value that a request or an error message can carry. An
  overlay that names an unlisted variable is refused at startup, on a reload and on a save, and
  the message lists variable names only, never a value.
- The one exemption is the YAML's own text in the same place: the same notifier (id and type) and
  key, or the same source id and key, with the string equal character for character. The forms
  store whole entries, so switching a YAML-defined notifier off needs no listing. The same string
  copied anywhere else is the overlay's own use and has to be listed.
- A source the overlay adds may carry `$` in its `url` only as one whole `${NAME}` reference that
  is listed. A reference inside a longer URL, such as `https://host/feed?key=${TOKEN}`, is
  refused even for a listed name: allowing `TOKEN` for a `token` field does not allow it in
  someone else's query string. Write a literal `$` as `%24`, or define that source in the YAML.
  The probe and the duplicate check refuse such a source before anything is expanded, resolved
  or fetched, because a request to `https://${SECRET}.example.net` has already left by the time a
  save is judged.
- An `smtp` notifier that the YAML defines with a `password` keeps the YAML's `host`, `port`,
  `use_tls` and `implicit_tls` whatever the overlay says, and a key the YAML omits stays omitted.
  One edit therefore cannot send the file's password to another mail host or without TLS. Any
  YAML notifier holding another credential (`headers`, `secret`, `password`, `token` or
  `key`) also pins `url` to the YAML (or refuses an overlay `url` when omitted). An
  `smtp` notifier that only the overlay defines names its own server and can reference only
  listed variables.
- That protection reads a notifier's `type` as written, so a notifier's `type` is always written
  out. A `${NAME}` reference in it is a configuration error: a whole reference
  (`type: ${MAIL_KIND}`), a `_FILE` reference and a reference composed into the name
  (`type: sm${TAIL}`) alike, on a disabled entry too, because the overlay can enable one. A
  source's `type` may still be a reference.
- An OPML import refuses any feed URL that contains `$` (see `sources.md`).

Listing a variable is a decision: a session that holds the UI token can then send its value to an
address it chooses, as an added source's `token` or an added `smtp` notifier's `password`. List
only variables you accept being usable that way, and never the login token or an
`ADVISORY_RADAR_*` variable. The UI token is a full-trust credential in any case (see
`sources.md`); this closes the path to every variable nobody listed, not the one to the listed ones.

An upgrade needs one step when `settings.json` already references a variable the YAML does not
list, for example a notifier or a source added on `/config` with `${NAME}`: startup and every
reload refuse the overlay until the name is listed under `overlay_references` in the YAML, or the
entry is removed from the overlay. The message names the variables. Deleting `settings.json`
returns to the YAML, as it always did: restart, or reload on a process that is already running.

A second upgrade step applies to a YAML that writes a `${NAME}` reference in a notifier's `type`.
Every load of that file refuses it, at startup, on a reload and in a state-only command (`migrate`,
`release-parked`, `drop-parked`), with `<id>: a notifier type is a name, not a ${NAME} reference;
write the type itself`. Write the type out (`smtp`, `ntfy` and so on). A variable still supplies the
values that differ between environments, such as `url` or `host`.

A reload builds the new configuration and its plugins before it swaps them in under the
state lock. A shared configuration value goes through the same validator the YAML does,
and the overlay adds its own restrictions (a notifier's secret must be a reference, a
source the YAML defines may only be re-flagged and re-tagged there, a source the overlay
adds must be a complete entry with a literal id and must carry a recognised secret as a
reference — a URL is ordinary configuration, so a URL that embeds a token has to be written
as one, and nothing can tell whether it was — `headers` may not be written), so a refused
overlay is reported with
the validator's message; the running configuration stays; a pass that already started finishes with the
configuration it started with, and the next pass uses the reloaded one. The wait between
passes follows the live interval, so shortening `poll_interval` takes effect without sleeping
out the old one. A reload re-reads both files; it refuses `web.host`, `web.port`, `state_path` and `storage` rather than report them
applied, because they are bound when the process starts. Environment variables are read at
start too, so changing one still needs a restart. Deleting `settings.json` and reloading
returns to the YAML: the empty overlay is applied as revision 0.

## Storage

`state_path` is a single JSON document by default, and the `storage:` key moves those bytes
without changing the document model, the pages or the commands. `sqlite:////data/state.db`
keeps one file for one host (WAL, `synchronous=FULL`, mode `0600`); `postgresql://` shares
one document between instances and needs the optional `postgres` extra
(`uv sync --extra postgres` for a source install; the container image already installs it, so
PostgreSQL needs no separate image build). The YAML owns the key: the overlay cannot move
the store, and a reload refuses a changed `storage:` exactly as it refuses a changed
`state_path`. `settings.json`, `secrets.json`, the KEV cache and the imported `inventory.json` stay beside
`state_path`; none of them is part of the document.

`advisory-radar migrate --config config/config.yml --to sqlite:////data/state.db` copies the
document read through the configured store into another one, and prints both stores — never
the URL, which can carry a password. It refuses a target that already holds a document, so a
wrong `--to` cannot overwrite a live state, and it leaves the source in place: set `storage:`
to the new store and restart once the copy looks right.

## First sight, backlog and outages

A source is bootstrapped the first time it answers, once per source: an item published within
the last day is queued as news, and everything older is recorded as `backlog` and never alerted,
so installing the program or adding a feed does not replay its history. An item with no date is
unknown rather than old, so it is queued. A source that was down on the first pass is
bootstrapped when it first answers.

After that, an item the state has never seen is news unless it is already old: one first seen
more than 7 days after its publication date is recorded as `backlog` too, and never alerted.

For an advisory that was judged and not sent (`backlog`, `suppressed` or `panel`), the state keeps the title, the link
and the reason for 90 days, for `panel` also at most 5 CVSS vectors, and the advisory page shows them. When a
`panel` CVE gets its first score or a new vector, the reason follows it without a message. They are stored
once per advisory in `unsent`, an additive key of the state document and of `/api/state`, at most 5000 of
them: about 260 bytes each, plus 16 for each further CVE id. A CVE of an advisory that names several gets an
entry of its own when its score changes. A title is cut at 120
characters, and a link longer than 300 is left out. After 90 days the identifier, its outcome and its time stay.

An outage changes that rule. A source that could not be read for longer than 7 days returns,
once it recovers, the advisories published while it was down, and age alone would file every
one of them as history. So the pass compares the item with the source's last successful read:
an item is `backlog` only when it is older than 7 days **and** was published more than one day
before that read. Anything newer was not in a window an earlier pass read, so it is alerted
however old it now is. The day covers a publisher that dates an entry slightly before the pass
that first listed it. A source that has never answered, or that was removed or
disabled and later brought back (its health record is dropped while it does not run), keeps the
plain 7-day rule. A source that has answered but never read cleanly (a window with problems turns it
red, and a `csaf` directory reports them) has no last read; it is measured from the pass at which it
first answered instead. An item carried over from an earlier pass is never history.

## Gap detection

A source that knows its own page size (a FreshRSS export) reports a truncated
window, and the pass fails loudly when a full window shares nothing with the
previous one — that is how silently missed advisories surface. An `rss` source with
`follow_next_url: true` walks JSON Feed pages until a trusted overlap and reports a
truncated window with a problem when its page, byte or time limit ends the walk early;
without it an `rss` source is bounded by its publisher, and the changedetection.io source
reports no truncation at all, so a skipped item there cannot be detected. Poll those sources
often enough that rotation is unlikely. A `csaf` source reads by a cursor instead: a document it
tried to read and could not is reported as a failure, and so is a backlog, once the oldest listed
document it has not read yet was listed more than 12 hours ago ([CSAF directories](sources.md#csaf-directories)).

A source in a gap keeps its last trusted window and stays failed until a window, full or not, shares an entry
with it again. Every pass until then ends as failed, also one that did not read the source. A FreshRSS query with more entries than one export, or a source disabled for long, may never do that.
An outage or a pass budget cut in between changes the error on `/sources`, but the source is still in the gap.
You can accept the loss for that one source at any time in the gap, with the **Accept gap** button on `/sources`
(it asks you to confirm) or from a shell:

```sh
advisory-radar accept-gap -- <source-id>
```

The command reads the YAML and the settings overlay, waits for the state lock (the web action answers `409`
instead while a pass holds it) and sends nothing. It drops the stored window and feed validators of that source,
so the next pass reads the current window and classifies what it has not seen by the rules of
[First sight, backlog and outages](#first-sight-backlog-and-outages): the last successful read is kept, so
entries published since then are alerted even when they are more than 7 days old, a few per pass. Entries that
left the window unread are lost. `/sources` shows when the last gap of the source was accepted. The action is
refused for an unknown source id and for a source that is not in a gap. Removing a source from the
configuration also discards its stored window and that record.

For a feed with `follow_next_url`, the first walk after the action sets the new baseline. When a limit cuts that
walk, the pages it did not reach count as part of the accepted loss.

## The pass budget

A pass holds the state lock while it waits on other people's servers. Every HTTP request has its own limits
([Sources](sources.md)), but they bound one request and not the pass: enough slow servers one after another
would hold the lock, and every action that waits for it, for as long as they liked. `pass_budget` bounds the whole
upstream part of a pass:

```yaml
pass_budget: 10m   # <n><s|m|h>, at least 1m and at most 1h; default 10m
```

The key is YAML-only, because it decides how long the state lock can be held: `/config` does not edit it. A value
outside the range, or one that is not a duration, is refused at start and on a reload, and a reload applies a new
value to the next pass, never to one that already started. The budget is counted from the moment the pass has the
lock, on a monotonic clock, so a wait for the lock does not spend it and a step of the wall clock neither shortens it
nor stretches it.

**What it covers.** The KEV catalogue, the re-evaluation of watched CVEs, every source fetch, every lookup made while
classifying (CVE.org, NVD, EPSS, OSV, the Debian security tracker and the pages a release item names) and the
Adobe Commerce pass. Each request takes the shorter of its own limits and what is left of the current stage, and
none starts once the stage is over. The cut covers the connection too: a host name that resolves to several
addresses is tried address by address inside what is left, and the TLS handshake gets what the connect left of it, so
dead or slow addresses cannot stretch one request past its stage. Two waits are not cut at what is left: resolving the
host name, which the system resolver does not allow, and sending the request, which keeps its 30-second limit. The
requests of a pass are made one after another, so the budget bounds the sum of their waits, and it adds no parallel
requests. The KEV catalogue has an allowance of its own inside the first stage: see The catalogue's allowance, below.

**Stages.** One slow part must not use up what the parts after it need, so each stage has to end by a share of the
budget: the KEV catalogue and the re-evaluation by one fifth, the source fetches by three quarters, and the
classification of what was fetched, with the Adobe Commerce pass, by the whole budget. With the default that is 2,
7.5 and 10 minutes after the pass has the lock.

**The catalogue's allowance.** The KEV catalogue is one request at the head of the first stage, ahead of the re-scores
and the drain that share the stage with it. A server that sends it a few bytes at a time could keep it for the whole
stage on every pass: at the default budget the stage is as long as one request may take ([Sources](sources.md)), and
the re-scores and the drain would never begin. So the catalogue may spend at most half of what the stage has left when
its request starts, and never more than the 120 seconds any request may take: about 60 seconds at the default budget,
about 6 seconds at `1m`, and 120 seconds from `20m` up. The rest of the stage is left for the re-scores and the
drain. The allowance is not a setting.

A download the allowance cuts is a failed fetch like any other. The cached copy (`kev.json`, beside `state_path`)
still escalates the CVEs it lists, but the catalogue does not count as read in that pass, so nothing is suppressed on
its strength; with no cached copy, nothing is escalated on its account. A cut never replaces the cached copy, and the
next pass asks again. It does not make the pass `incomplete`: the log carries the loader's warning, which starts
`kev: fetch failed`.

**What it defers.** Work the budget stops is deferred, never dropped, and it is stored in the state document:

| Left undone | What the state keeps | What the next pass does |
|---|---|---|
| A source that was due and not started | its id in `fetch_deferred` (no health is recorded for it) | reads it first, before the configured order |
| The Adobe Commerce pass, when none of the budget was left to start it | `@adobe` in `fetch_deferred` | runs it first, before the sources |
| A source whose fetch the budget ended | its health record says so (`ok` false, the budget as the error); no cursor or validator moves, so the same window is read again | reads it again, behind the deferred ones |
| A candidate not yet classified, or one whose lookups the budget cut short | the candidate, in the carried queue, never acknowledged and with no retry clock started | classifies it ahead of the source's newer items |
| A watched CVE whose lookup the budget never began | the watch entry, with `last_eval` unchanged and an `enrich` record in state `deferred` ([Capped CVEs](#capped-cves)) | looks it up again first: it is still due, or still waiting in the drain |
| A watched CVE whose lookup began and the budget cut, or whose EPSS request spent the budget (the daily re-scores, and the drain, each ask EPSS for all their CVEs in one request) | the same record, with `at` and `last_eval` set to this pass's time; it is not counted as a try | asks again behind the others: a capped CVE on the next pass, a CVE due for its daily re-score after a day, as after a failed one |
| An Adobe Commerce bulletin whose detail page the budget refused or cut | the bulletin stays outstanding in the `backlog` of the `adobe` state; a cut is no failure of the page, so it starts no retry clock | reads the page again; the message goes out without details only after the page itself has been failing for two hours |

A source that reads no network (a `webhook` source reads its own inbox) is never deferred. A source that was never
started is read before every other source in the next pass, ahead of one that was merely slow, so no source waits
behind a slow one for ever.

**The outcome.** A pass that deferred a source or the Adobe Commerce pass, cut a fetch short, or carried candidates it
had no time to classify is `incomplete`. That is not a failure: it exits 0 when nothing else failed. Its run record
carries `"outcome": "incomplete"` and `"deferred"`, the number of those units of work it left, and a pass that
left none carries neither key. A watched CVE whose lookup the budget deferred is not one of those units: it stays
outstanding enrichment, counted as `deferred` on the dashboard and in `/metrics` ([Capped CVEs](#capped-cves)),
and it does not make a pass `incomplete`. `/runs` marks an incomplete pass with an `incomplete` badge and the count,
the dashboard says so beside the last pass, and `/metrics` has
`advisory_radar_last_pass_incomplete` and `advisory_radar_last_pass_deferred` ([Monitoring](deployment.md#monitoring-beszel-and-friends)).
A source the budget cut also shows as not answering on `/sources`, with the reason as its error.

**Delivery is outside the budget.** The messages already queued, a critical advisory among them, are sent after the
upstream work in the same pass with the ordinary per-request limits, and a spent budget never holds one back.

Raise `pass_budget` when `incomplete` passes become routine (many sources, or a slow upstream you depend on); that
only lengthens the time the lock can be held. Lower it to shorten that time and accept more deferral.

## Capped CVEs

One message can name more CVEs than a pass will look up: when a message is queued, at most 10 of its CVEs are measured
(CVE.org, NVD and EPSS), and the others are *capped*. The message claims all of them, so none alerts a second time, and
every one is watched, but a capped CVE has only been read against the KEV catalogue. That is work the program owes, so
the state keeps it and later passes do it inside the [pass budget](#the-pass-budget).

**What the state keeps.** Each watched CVE is in one of four states. The dashboard counts them under "CVE enrichment"
and `/metrics` has them as `advisory_radar_enrichment_cves{state}`
([Monitoring](deployment.md#monitoring-beszel-and-friends)):

| State | What it means | How it is kept |
|---|---|---|
| `measured` | nothing is known to be outstanding | no `enrich` record, `kev_only` false |
| `kev_only` | never measured; only the KEV catalogue has been read against it | `kev_only` true in the watch entry |
| `deferred` | a lookup was due and the pass's time budget or its NVD allowance ended it, before or after its request began; it is not counted as a try | `enrich` record: `state`, `since`, `tries`, `at` (when it last took its turn: a failed lookup, or one the budget cut) |
| `failed` | a request was made and a provider did not answer in full | the same record; it is asked again after one day, or after 2 hours while the CVE is new and has no score, unless it is still `kev_only` ([below](#a-cve-without-a-score)) |

The oldest wait, shown as "Oldest outstanding enrichment" and as `advisory_radar_enrichment_oldest_age_seconds`, is
counted from the message that named the CVE for a capped one, and from its first deferred or failed lookup for any
other. The state document also holds `enrich_cursor`, the source that was served last. Both keys are additive: a
state written by an earlier release loads as it is, and every `kev_only` entry in it is simply waiting for its first
lookup.

**The drain.** Each pass looks up at most 10 capped CVEs, in the first stage of the pass budget, so they share that
stage with the KEV catalogue and the daily re-scores. The lookups are made one after another, and they are served
one source in turn: one CVE of each source that has capped CVEs, starting with the source after the one served
last. A large advisory therefore cannot hold the pass while another source's advisory waits, and a pass the budget
ended early does not move the cursor past a source it never served. Inside a source the CVE tried longest ago goes
first, and a failed one is not asked again for a day. A lookup the budget ended before its request began keeps its
place. One the budget cut after its request began has had its turn: it is no failure of a provider and is asked
again on the next pass, but behind the CVEs that were waiting, and its source counts as served. The daily
re-scores, and the drain, each ask EPSS for the scores of all their CVEs in one request, so when that request
spends the budget (it is cut, or it answers with nothing left) each of those CVEs has had its turn. One the
budget ended later, behind the lookup of another CVE, keeps its place. A CVE whose lookup always outlasts the
budget, or a batch whose EPSS request does, therefore cannot hold the pass while the others never start, and neither
can the KEV catalogue, which has an allowance of its own ([The catalogue's allowance](#the-pass-budget)). A CVE that
turns out critical is escalated once, like a CVE that a daily re-score finds critical.

What bounds the lookups of one pass is therefore explicit, and none of it is a setting:

| Bound | Value |
|---|---|
| Time | the [pass budget](#the-pass-budget), by stage |
| Capped CVEs drained | 10 |
| CVEs re-scored, because they are due | 10 |
| New CVEs without a score, measured again ahead of their daily clock | 5, and only with the NVD requests that everything else left and a tenth of the time |
| NVD requests, shared by the re-scores, the drain and the classification | 10 |
| NVD requests the drain may make of those | 5, so a large advisory cannot leave the new items without a score |
| Pages of an [`nvd_recent` source](sources.md#recent-nvd-records) | not counted here; at most half of the time the source fetches have left |
| Candidates classified, per source | 15, each looking up at most 10 CVEs |

**A rejected NVD key.** `nvd_api_key` is optional. NVD answers an unknown, expired or inactive key with an empty 404
and the header `message: Invalid apiKey.`. Such an answer is a failed lookup, not "no score": nothing is cached and
the advisory is not suppressed for it. The pass logs one warning, without the key, and sends no further NVD request;
the other CVEs that needed NVD in that pass count as failed too. The dashboard shows "NVD API key: rejected" until
NVD answers a later request with the key or the setting is removed. Replace the key, or remove it to use the
anonymous limit.

**KEV evidence does not wait.** A capped CVE is read against the KEV catalogue on every pass, whatever the budget
left: the catalogue is a local set, so this costs no request. A CVE that is listed is escalated to critical in that
pass, not on its daily clock, and an item that names a listed CVE is sent critical even when the pass budget is
already spent. The CVEs of such a message that the budget kept from a lookup are watched as capped. This holds for
a CVE the item itself names; one that only a lookup (an OSV advisory's aliases, a tracker page) would reveal waits
for that lookup.

**The window.** A watched CVE is re-evaluated for 14 days after its message. While its enrichment is outstanding
(`kev_only`, `deferred` or `failed`) it is kept for up to 30 days instead, so a CVE the passes could not measure in
time is not dropped unmeasured. It goes back to the 14-day rule once it is measured, and it is dropped at 30 days
whatever its state. The dashboard states both numbers beside the counts.

### A CVE without a score

A watched CVE is measured again once a day. A CVE that has no CVSS score yet is measured again every 2 hours for the
first 3 days after its message, because the score is often published after the advisory. After 3 days, or once it has
a score, it follows the daily clock. A lookup that failed gives no score, so it does not end the 2-hour clock.
A capped CVE that was never measured (`kev_only`) is not part of this: the drain asks for it, and again one day after
a failed lookup.

These lookups run last, after the new items are classified, and only with the room the table above gives them. An
escalation that was dropped comes back on the daily clock, not after 2 hours. When more CVEs
wait than fit, the one that was asked longest ago goes first, so a large backlog makes the interval longer than 2 hours
but never longer than the daily clock allows. With a pass every 15 minutes and nothing to drain, 40 CVEs fit into 2 hours.

### Measured values

The advisory page (`/advisories/<id>`) lists what each provider said about a CVE, and when it was read:

- every CVSS vector with its version, base score and provider: the CNA and CISA-ADP (both from CVE.org), NVD, and
  GHSA/OSV. Vectors that disagree are all listed. NVD is asked only when CVE.org has no score, as before. `NVD
  (secondary)` is a score that NVD passes on from another source. OSV gives a vector without a base score, and none is
  computed.
- the SSVC values of CISA: Exploitation, Automatable and Technical Impact
- the EPSS probability and percentile with their date
- whether the CISA KEV catalogue lists the CVE, with the day it was added, or when the catalogue was last read; a CVE
  first seen after that read is `not measured`
- the CWE ids, and the affected versions as the CNA wrote them

`CVSS score used` is the score of CVE.org or NVD. Without one it is the severity label of an OSV advisory that names
the CVE, marked as approximate.

`not measured` means that no value is known. It never means a low value. The [level rule](#level-rule) `takeover` reads
the vectors and the SSVC values.

The values come from the last lookup that every provider answered in full. A later lookup that fails keeps them and
their time. They are kept while the CVE is watched or its message is queued, and after that for the 500 newest CVEs
that a message or a panel note names, with the 5 newest GHSA records of each, so that a late KEV message can use them.
State from an earlier release has no such details: they read `not measured` until the next ordinary lookup of the CVE.
The text kept per CVE is bounded: 16 vectors, 16 CWE ids and 300 characters per text.

In the state document, and so in `/api/state`, these are additive keys: `evidence` in an entry of `cache`,
`stated` in that `evidence`, in an entry of `watch`, in a queued message and in an entry of `deliveries`
([what a text states](#what-a-text-states)), `estimate` in an entry of `watch` that a
[decision model](#decision-model) labelled, `rule_changed` in one that another level rule judged before,
`vectors` in an entry of `unsent`,
`first_at` in an entry of `seen` that rose from suppressed to the panel (the time of the first sight), `panel_since`
(the first pass under `warnings: panel` or `daily`), `daily_summary` (under `warnings: daily`; `day` is the last local day
that is done, and `since` the time of the pass that did it), and `kev_listed` (`at`, when the catalogue was read, and
`listed`, each identifier on record with the day it was added).

### After the window: late KEV additions

The window ends the daily re-scores, not the reading of the KEV catalogue. Every pass compares the catalogue with all
the CVEs this installation has on record, however old, and costs no request for it. A CVE that was added to KEV on or
after the day (UTC) it was first seen here gets one critical escalation. That holds whether its first message was a
warning, was already critical for another reason such as its vector, or was never sent (recorded as backlog,
suppressed or in the panel). The message has the title and the link of the first one, or of the note in the panel, when the state still has them, and says what you were told.

- To hear about an addition whose CVE is not on record, add a [`kev` source](sources.md#cisa-kev-catalogue).
- An entry outside the watchlist's scope, a CVE that was already listed when its first message was written, and an
  addition older than 30 days send nothing. A new installation therefore does not report its backlog. The same goes
  for a CVE whose first message matched a product that you have since removed or excluded. A CVE that was only
  recorded has no message to compare, so it is still reported once.
- Older news is recorded without a message, and the record notes when the CVE was in KEV already. Such a CVE sends
  nothing. When the catalogue could not be read at that moment, or an earlier release wrote the record, there is no
  such note. An addition dated the same day then counts as a later one and is reported once.
- While the message is queued or parked, no second one is queued, and a release sends it. A drop is final: when you
  drop a parked message that reports a KEV addition, you do not get that message again. This holds for these
  escalations, for the items of a `kev` source and for the KEV follow-up of an Adobe Commerce bulletin. Each parked
  message is its own decision: dropping the follow-up of a bulletin does not drop an escalation that is
  queued for one of its CVEs. It does settle that addition, so nothing reports it again.
  The one exception is a CVE that is still watched: the daily re-evaluation queues its dropped escalation again.
- If the CVE's first message is still queued or parked, that message goes first and the escalation follows it. A first
  message that stays parked for more than 30 days after the addition gets no escalation, unless a `kev` source found
  the row.
- One pass queues at most 3 of these messages, the oldest addition first. The next passes queue the others. The
  escalations for rows that a `kev` source found count towards the same 3. Those that the daily re-evaluation of a
  watched CVE queues are not counted. While 50 critical messages wait, because no channel accepts them, none is added.
- The day comes from the catalogue's `dateAdded`, which `kev.json` keeps. A cached copy that an earlier release wrote
  has no days: it sends nothing, and the pass downloads the whole catalogue once to learn them. When the catalogue
  cannot be read, the days in the cached copy still count, and nothing is removed.
- A message of an earlier release does not say which CVEs it named as in KEV. It counts as the report of an addition
  when it reported the CVE as critical on the day of the addition or later, also when you dropped it. So an upgrade
  does not repeat what you were told. Three cases get no second message although the first one did not name KEV: a CVE
  that the earlier release sent as critical for another reason hours before KEV listed it on the same day, one
  that it sent as critical after the addition while it could not read the catalogue, and one whose message a release
  before 0.3.0 queued and that waited past the addition, because its queue time is then the time of the first attempt.

**What this does not do.** The state keeps one measurement per CVE, not one per provider: a lookup reads CVE.org, NVD and
EPSS together and is complete only when all of them answered in full, so a partial answer is asked again as a
whole. Incremental modification indexes of the providers are not used. A CVE whose lookup failed while its message
was being classified is not capped, so it counts as `measured` until its first daily re-score is deferred or fails.
`measured` means that nothing is known to be outstanding, which also holds for a CVE that has no CVSS score.
