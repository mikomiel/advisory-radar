# Features
## Why

Vendor security feeds are noisy; the interesting question is "does this affect
what I run, and how badly". advisory-radar answers it per CVE (CVSS, EPSS,
KEV, SSVC), records low-risk noise without a message, escalates when a watched CVE
turns critical, and never re-sends what you already received.

## Capabilities

- Configurable source plugins: RSS/Atom/JSON Feed, FreshRSS (GReader API), changedetection.io (API poll + inbound webhook), generic inbound webhook, CSAF 2.0 provider directories (schema-checked vendor statements, first provider Red Hat), new CISA KEV rows for the products on your watchlist, newly published NVD records for them (new, can be noisy); vendor enrichment for Debian DSA, php.net ChangeLog, Node.js security blog, Adobe APSB bulletins
- Enrichment plugins: CVE.org, NVD, FIRST EPSS, CISA KEV, OSV, Debian security tracker
- Notifier plugins: Discord webhook, Slack webhook, Matrix (client-server API or Hookshot webhook), ntfy, Pushover, Gotify, Apprise, generic webhook
  (optionally signed), SMTP, and `log` (writes each message to the application log and delivers
  nothing, for a shadow run); digests per routing group and local quiet hours for non-critical
  messages
- [Short messages](configuration.md#what-a-message-says) of at most five lines: the product, what the vulnerability
  allows, whether it is exploited, the versions and the link. The full evidence is on the advisory page
- A [level rule](configuration.md#level-rule) that keeps critical for a remote takeover risk or known exploitation, also when
  only [the vendor or the CVE record states it](configuration.md#what-a-text-states), and records what
  can only stop a service, or has a low impact, without a message; `level_rule: cvss` decides by the score
- [Warnings](configuration.md#warnings) stay in the panel, with their reason, and send one message when they become
  critical; `warnings: immediately` sends each of them, and `warnings: daily` adds
  [one summary a day](configuration.md#the-daily-summary) of the new ones. A warning that nothing can measure again is
  always sent. A CVE that nobody ever scores sends no message of its own by default: it is visible in the panel, and is
  sent when KEV lists it
- An optional [decision model](configuration.md#decision-model), local or remote, that labels an advisory without a score
- The level rule, the login setting and `warnings` can be chosen on `/config` or written in `config.yml`; a change
  applies to the next pass and sends nothing by itself
- Severity decision per CVE with a 14-day re-evaluation window and one escalation per level. A new CVE
  without a score is measured again [every 2 hours for 3 days](configuration.md#a-cve-without-a-score),
  then daily. After the
  window, a CVE on record that is added to CISA KEV is still reported, once
  ([details](configuration.md#after-the-window-late-kev-additions)); the
  thresholds are configurable on `/config` globally or per source, and `/thresholds` previews
  what one advisory would be judged as and where its message would go
- A dashboard of what needs attention — undelivered criticals, quiet-window holds, parked
  advisories, awaiting classification, oldest recorded queue age, failing or stale sources and
  deferred enrichment — counting with the same reader and predicate as the inbox, so every
  count equals the rows its link renders; the last attempted, completed and successful pass are
  kept apart, and a pass that exited 0 with work outstanding is marked deferred work
- One `/inbox` work list over the queue, quiet-window holds, carried work, the parked queue and
  the delivery history, with URL filters and keyset pagination; each identifier keeps its own
  facts, a co-named message is context rather than a replacement, related identifiers are shown
  rather than merged, and transport state is kept apart from remediation, which this version
  does not track
- Filterable `/alerts` and `/runs` lists with their state in the URL, keyset pagination for
  the alert history, and a per-advisory page (`/advisories/<id>`) showing the stored
  classification, delivery record, later notification events, [what each provider
  measured](configuration.md#measured-values) and, for an advisory that was not sent, its title, link
  and the reason. The source filter matches the
  configured source id,
  never the advisory heading
- A wall-clock budget per pass (`pass_budget`, 10 minutes by default): the sources, candidates and Adobe Commerce read a
  pass has no time for are deferred and handled first by the next pass, never dropped; such a pass exits 0, is marked
  `incomplete` in `/runs` and `/metrics`, and delivery of queued messages is outside the budget
- The CVEs a message named beyond the lookup cap are durable work, not forgotten ones: each pass measures a few, one
  source in turn, inside the same budget; KEV evidence escalates at once; the dashboard and `/metrics` count the
  CVEs by state and show the oldest wait, and a CVE with enrichment outstanding stays watched for up to 30 days
- Installed-software evidence: import an SBOM (CycloneDX or SPDX 2.x JSON) or an OSV-Scanner v2 result
  by upload on `/inventory` or from a drop directory, and the advisory page says whether the
  installed version applies (with the fix), is not affected, or is unknown, kept apart from text
  relevance, with the file, digest and time it came from; bounded, never executed, and with no
  change to classification or priority. Routing, digests and notifications are unchanged unless
  you opt in with a `match.inventory` route over `applies`, `not_affected` or `unknown`
  ([details](inventory.md#routing-on-inventory-evidence))
- Web UI + REST API, in-process scheduler (default every 15 min), atomic state on a volume:
  a JSON file by default, SQLite or PostgreSQL when `storage` says so
- Per-entry release/drop on the parked queue, next to the bulk actions: each row shows its
  delivery attempts and the channels that already accepted it and links to its advisory page,
  and dropping the whole queue asks for confirmation first; `routes`/`default` editable on
  `/config` with the other settings
- Docker and Podman deployment (compose file + quadlet/kube YAML), `/healthz` and `/metrics`
- Secrets via environment / `${NAME_FILE}` references, or typed on `/config` for a notifier added there and kept in `secrets.json` (the overlay itself holds references only; YAML literals stay in YAML); redaction filter on logs; fail-closed source errors
