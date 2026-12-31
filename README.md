# advisory-radar

Self-hostable security advisory watcher: it reads the vendor feeds, webhooks
and changedetection.io watches you configure, enriches every finding with
CVE.org / NVD, EPSS, CISA KEV and OSV, decides a severity per CVE, and sends one
deduplicated alert per new advisory to the channels you choose.

![Dashboard: undelivered criticals, quiet-window holds, parked messages and awaiting classification above the last pass, marked deferred work, then the oldest recorded queue age, source health and delivery count](docs/screenshots/dashboard.png)

## What it does

- Watches RSS/Atom/JSON Feed, FreshRSS, changedetection.io, CSAF 2.0 vendor directories, new
  CISA KEV rows and new NVD records for your products, and inbound webhooks, with vendor parsing for
  Debian DSA, php.net, Node.js and Adobe bulletins.
- Enriches each advisory with CVE.org, NVD, EPSS, CISA KEV, OSV and the Debian
  tracker, re-evaluates it inside the window and escalates once per level.
- Judges a level per CVE: critical for a remote takeover risk or known exploitation (CISA, the vendor or the
  CVE record says so), suppressed for denial of service only or a low impact, and a warning for the rest
  ([level rule](docs/configuration.md#level-rule), with thresholds globally or per source);
  an unmeasured severity is never suppressed.
- Sends critical advisories and keeps warnings in the panel until they become critical;
  `warnings: immediately` sends them too ([warnings](docs/configuration.md#warnings)). About half
  of the CVEs that KEV gained in 2026 are only in the panel until exploitation is confirmed. A CVE that nobody ever scores
  sends no message by default: it is visible in the panel, and is sent when KEV lists it.
- Delivers to Discord, Slack, Matrix (client-server API or Hookshot), ntfy, Pushover, Gotify, Apprise, signed generic webhooks
  and SMTP, with routing groups, digests and quiet hours for non-critical mail.
- Serves a server-rendered UI and REST API: alert history with URL filters, a
  page per advisory, the parked queue, sources, notifiers and run history.
- Keeps state in one JSON document, SQLite or PostgreSQL; `/healthz` and
  `/metrics` are unauthenticated for probes and scrapers.

An alert is [at most five lines](docs/configuration.md#what-a-message-says); the evidence is on the advisory page. A
synthetic example:

```
CRITICAL: nginx - remote code execution, no login needed
CVE-2099-10002 (+3 more) - CVSS 9.8 - not in CISA KEV
Affected: before 1.31.2. Fixed version: see the link
<https://vendor.example.com/advisory/10002>
```

## Install

Each release publishes a `linux/amd64` and `linux/arm64` image to
`ghcr.io/mikomiel/advisory-radar`, with build provenance and an SBOM attestation.
Replace `X.Y.Z` with a release version, pull the image and verify it. Up to
`v0.6.0` the image tag starts with `v`
([image tags](docs/deployment.md#image-tags-updates-and-rollback)):

```bash
docker pull ghcr.io/mikomiel/advisory-radar:X.Y.Z
gh attestation verify oci://ghcr.io/mikomiel/advisory-radar:X.Y.Z --repo mikomiel/advisory-radar
```

## Quickstart

Create the configuration directory and the login token, then start it:

```bash
mkdir -p config
cp examples/config.yml config/config.yml   # then edit the sources; its one notifier ships disabled
printf 'ADVISORY_RADAR_AUTH_TOKEN=%s\n' "$(openssl rand -hex 24)" > .env
chmod 600 .env
docker compose up -d --wait
```

A fresh copy starts with only that token: the example's notifier (`discord`) is disabled,
so nothing is sent until you enable one. To deliver alerts, add its variable to `.env`
(`DISCORD_WEBHOOK_URL=...`), delete `enabled: false` from that entry in `config/config.yml`
and run `docker compose up -d` again. `--wait` returns once the container reports healthy;
if it does not, `docker compose logs advisory-radar` says why.

`docker compose up -d` pulls `ghcr.io/mikomiel/advisory-radar:latest`, the newest
release ([Install](#install)). The compose file and the Podman quadlet need an image that has
the `healthcheck` command and a `/data` owned by the image's user, which releases up to 0.3.1
lack: use a later release, or build this checkout first with
`docker build -t ghcr.io/mikomiel/advisory-radar:latest .`. To follow one release instead of
`latest`, set `ADVISORY_RADAR_TAG=X.Y.Z` in `.env`
([image tags](docs/deployment.md#image-tags-updates-and-rollback)).

Open http://localhost:8080 and sign in with the token in `.env`. The compose file
publishes the port on the loopback address only. The session cookie is `Secure` by
default, so a plain-HTTP trial needs `ADVISORY_RADAR_INSECURE_COOKIES=1` in `.env`, and an
instance you keep running needs TLS terminated in front of it
(see [exposing the web UI](docs/deployment.md#exposing-the-web-ui)).

Configuration is `config/config.yml` on the read-only `/config` mount, and state
lives in the `advisory-radar-data` volume, which is `/data` in the container
([a directory works too](docs/deployment.md#state-in-a-directory-instead-of-a-volume));
start from [examples/config.yml](examples/config.yml) — or the starter presets for
[Magento / Adobe Commerce](examples/magento-agency/) and
[DevOps stacks](examples/devops-stack/), or pick the products you run on
`/watchlist/products` ([Products](docs/products.md)) — and read
[docs/configuration.md](docs/configuration.md). To validate the configuration,
settings overlay, watchlist, and any configured environment secrets offline
(with zero network calls and no state writes), run
`docker compose exec advisory-radar advisory-radar check` (which uses
`ADVISORY_RADAR_CONFIG`, or pass `--config <path>` outside the container).
Secrets come from environment
variables or a `${NAME_FILE}` reference to a file, never from committed files. The credentials of a
notifier you add on `/config` can also be typed there, over HTTPS or on localhost; they are then
[stored unencrypted on the data volume](docs/deployment.md#stored-notifier-secrets).
[docs/deployment.md](docs/deployment.md) is the canonical deployment procedure,
including Podman (the quadlet at `deploy/podman/advisory-radar.container`) and
Kubernetes.

## Let your AI agent set it up

Paste this prompt into Claude Code, Codex CLI, OpenCode, or Cursor to have your agent install and
verify `advisory-radar` step by step:

> Read `docs/agent-setup.md` from a pinned release tag that contains this page, or a verified local
> clone of `https://github.com/mikomiel/advisory-radar`, and help me install and verify
> `advisory-radar`. Ask me first about the deployment target (Docker Compose or rootless Podman),
> release tag, configuration preset and sources, notification channel, secret handling, and web
> exposure. Never ask me to paste secrets into chat: use a mode-600 `.env` or container/file secrets
> with the permissions recipe in `docs/deployment.md#keeping-secrets-out-of-env`, keep the web UI on
> loopback unless I confirm a TLS reverse proxy, verify the pinned image attestation, run
> `advisory-radar check` and health/readiness checks, and verify one source and one notifier only
> after I approve any real message. Ask before running `sudo` or making host changes.

## Documentation

- [Configuration](docs/configuration.md) — watchlist, thresholds, routing,
  delivery, settings, storage and gap detection.
- [Inventory](docs/inventory.md) - SBOM and scan-result import, and the version-aware
  evidence it adds to an advisory.
- [Sources](docs/sources.md) — the source catalogue, probe behaviour, intervals
  and OPML import.
- [Products](docs/products.md) - the product catalogue, its five audiences and how to choose.
- [Notifiers](docs/notifiers.md) - the notifier catalogue, the settings form and
  the test message.
- [Deployment](docs/deployment.md) — compose, Podman, health and metrics.
- [Agent-assisted setup](docs/agent-setup.md) — interactive install and verification playbook for coding agents.
- [Features](docs/features.md) — the full capability list and the problem it
  solves.
- [Roadmap](docs/roadmap.md) - the product goal and the plan; not a list of what works today.
- [Screenshots](docs/screenshots.md) — the UI gallery.
- [Review and merge](docs/maintenance/review-and-merge.md) — the merge policy and its limits.

## Contributing

Bug reports and pull requests are welcome. `main` requires exact-head CI and
review; the contributor workflow and the merge rules are in
[CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/maintenance/review-and-merge.md](docs/maintenance/review-and-merge.md).

## Development

```bash
uv sync --group dev
uv run ruff check .
uv run pytest -q
uv run python -m advisory_radar --help
```

Python 3.13, 3.14 and 3.15 are supported and tested; the range is declared in `pyproject.toml`.

Conventional Commits; every PR runs lint, tests, a secret scan, a
no-internal-identifiers scan and an end-to-end start of the Compose and Podman
deployments on free GitHub-hosted runners; `main` is protected (requires green
CI and a review).

## Security

Report vulnerabilities privately via GitHub's private vulnerability reporting
(see [SECURITY.md](SECURITY.md)). Do not open public issues for undisclosed
vulnerabilities.

## License

[MIT](LICENSE)

## Status

`0.1.0` was the first public release. Version numbers follow SemVer, and
[Release Please](https://github.com/googleapis/release-please) prepares each release
from the Conventional Commits merged to `main` ([releases](CONTRIBUTING.md#releases)).

Deliberately not here yet: a per-host agent, cross-source deduplication beyond
the watch window, and a hosted service.
