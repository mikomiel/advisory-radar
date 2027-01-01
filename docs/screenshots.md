# Screenshots
The UI is server-rendered: there is no JavaScript build step. Its pages share one
hand-written stylesheet with no script, no web font and no external origin, and it follows
the reader's light or dark preference. These are from a local run with demo data, so the
advisories in them are not real findings. The set is
reproducible: `uv run --with playwright python scripts/capture_screenshots.py` runs real passes
over made-up feeds in a temporary directory, serves the app on loopback and writes the
six PNGs (Playwright is opt-in and not a project dependency; see
`deployment.md`).

![Advisory page of CVE-2099-21001: the message title "EXPLOITED: nextcloud - remote code execution, no login needed", the critical level, SSVC exploitation active, EPSS 0.94, listed in CISA KEV, the affected versions and the CVSS vector of each provider](screenshots/advisory.png)

![Inbox: one row per identifier with what happened to it - critical ones delivered, warnings kept in the panel without a message, low-impact ones suppressed - and related identifiers](screenshots/inbox.png)

![Product picker filtered to self-hosting: Nextcloud already in the list, Jellyfin and Immich ticked, and the feeds of each product with the noisy release news marked](screenshots/products.png)

![Dashboard: counts of undelivered criticals, quiet-window holds, parked messages and awaiting classification, the last pass with its exit code, and the work still owed](screenshots/dashboard.png)

![Alert history filtered to delivered: critical advisories with source, message title and time, and below them the delivered daily summaries](screenshots/alerts.png)

![Configuration: the critical thresholds, the takeover level rule, the login setting and the warnings setting with the daily summary](screenshots/config.png)
