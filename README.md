# advisory-radar

**Tells you when somebody could remotely take over something you run, and stays quiet about the rest.**

[![CI](https://github.com/mikomiel/advisory-radar/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mikomiel/advisory-radar/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mikomiel/advisory-radar)](https://github.com/mikomiel/advisory-radar/releases)
[![License: MIT](https://img.shields.io/github/license/mikomiel/advisory-radar)](LICENSE)

Vendors publish far more security advisories than anybody can read, and most of them can wait.
advisory-radar is a small service that you host yourself. It reads the security feeds of the products you run, looks up
every CVE in public databases, and sends you a message of at most five lines when a flaw lets an attacker in from the
network without a login, or when attackers already use it:

```
CRITICAL: nginx - remote code execution, no login needed
CVE-2099-10002 (+3 more) - CVSS 9.8 - not in CISA KEV
Affected: before 1.31.2. Fixed version: see the link
<https://vendor.example.com/advisory/10002>
```

The other advisories wait in a web panel, each with the reason why it did not send a message. (The example is synthetic.)

![Advisory page of CVE-2099-21001: the message title "EXPLOITED: nextcloud - remote code execution, no login needed", the critical level, SSVC exploitation active, EPSS 0.94, listed in CISA KEV, the affected versions and the CVSS vector of each provider](docs/screenshots/advisory.png)

[More screenshots](docs/screenshots.md) · [Try it](#quickstart) · [All features](docs/features.md) · [Roadmap](docs/roadmap.md)

## Who it is for

Tick the products you run in the panel. The [catalogue](docs/products.md) adds their names and, where the vendor has
one, their security feed, so you do not need to write YAML for them.

| You | Examples from the catalogue |
|---|---|
| host your own applications | Nextcloud, Home Assistant, Vaultwarden, Jellyfin, Proxmox, Synology |
| build with AI | Ollama, vLLM, LiteLLM, Langflow, n8n, Open WebUI |
| build Magento shops | Magento / Adobe Commerce, PHP, Composer, OpenSearch, Varnish |
| run servers and pipelines | Kubernetes, Docker, GitLab, Jenkins, OpenSSH, Linux kernel |
| run an online shop | WooCommerce, PrestaShop, Shopware, WordPress |

A product that is not in the catalogue works too: add its name and its feed.

## How it decides

| What is known about a CVE | What happens |
|---|---|
| Attackers use it: CISA KEV, the vendor or the CVE record says so | a message at once |
| Takeover risk: over the network, no login, no user action, CVSS 8.0 or more | a message at once |
| No score yet | visible in the panel, measured again every 2 hours for 3 days, then daily |
| Serious, but it needs a login, a click or local access | visible in the panel; a message if it becomes critical |
| It can only stop a service, or its impact is low | recorded with the reason |

These are the main rows; the [level rule](docs/configuration.md#level-rule) has all of them. You can also get every
[warning](docs/configuration.md#warnings) at once, or one summary a day. A flaw that attackers start to use months later
is still [reported, once](docs/configuration.md#after-the-window-late-kev-additions).

![Inbox: one row per identifier with what happened to it - critical ones delivered, warnings kept in the panel without a message, low-impact ones suppressed - and related identifiers](docs/screenshots/inbox.png)

## What it works with

- **Sources:** RSS, Atom and JSON feeds, the CISA KEV catalogue, new NVD records, CSAF 2.0 directories, FreshRSS,
  changedetection.io and inbound webhooks ([sources](docs/sources.md)).
- **Evidence:** CVE.org, NVD, EPSS, CISA KEV, OSV and the Debian security tracker.
- **Channels:** Discord, Slack, Matrix, ntfy, Pushover, Gotify, Apprise, e-mail and signed webhooks, with routing, digests
  and quiet hours ([notifiers](docs/notifiers.md)). Messages are in English or Polish.
- **Your software list:** import an SBOM (CycloneDX or SPDX) or an OSV-Scanner result, and the advisory page says whether
  your version is affected, or that it does not know ([inventory](docs/inventory.md)).
- **Storage:** one JSON file, SQLite or PostgreSQL. `/healthz`, `/readyz` and `/metrics` are there for your monitoring.
- **Optional:** a local or remote [decision model](docs/configuration.md#decision-model) that labels an advisory without a
  score. It cannot change a level, hide an advisory or delay a message.

## Quickstart

You need Docker with the compose plugin. This starts a trial on your own machine:

```bash
git clone --depth 1 https://github.com/mikomiel/advisory-radar.git
cd advisory-radar
mkdir -p config
cp examples/config.yml config/config.yml
printf 'ADVISORY_RADAR_AUTH_TOKEN=%s\n' "$(openssl rand -hex 24)" > .env
echo 'ADVISORY_RADAR_INSECURE_COOKIES=1' >> .env   # only for a trial over plain http on this machine
chmod 600 .env
docker compose up -d --wait
```

1. Open <http://localhost:8080> and sign in with the token from `.env`.
2. Open **Watchlist**, press **Add products from the catalogue** and tick what you run.
3. Add a channel on **Config** and send a test message. Until you add one, nothing is sent.

If the container does not become healthy, `docker compose logs advisory-radar` says why.
`docker compose exec advisory-radar advisory-radar check` validates the configuration without a network call.

To keep it running, put HTTPS in front of it, remove the `ADVISORY_RADAR_INSECURE_COOKIES` line and read the
[deployment guide](docs/deployment.md). It also covers Podman, Kubernetes, updates and
[secrets](docs/deployment.md#keeping-secrets-out-of-env). The repository has ready configurations for
[Magento / Adobe Commerce](examples/magento-agency/) and [DevOps stacks](examples/devops-stack/).

## Install

Each release publishes an image for `linux/amd64` and `linux/arm64`, with build provenance and an SBOM attestation. The
compose file follows `latest`; set `ADVISORY_RADAR_TAG=X.Y.Z` in `.env` to stay on one release. To verify an image before
you run it ([image tags](docs/deployment.md#image-tags-updates-and-rollback)):

```bash
docker pull ghcr.io/mikomiel/advisory-radar:X.Y.Z
gh attestation verify oci://ghcr.io/mikomiel/advisory-radar:X.Y.Z --repo mikomiel/advisory-radar
```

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

## What it does not do

- **It is not a scanner.** Nothing runs on your hosts. To find vulnerable versions in an image or a lockfile, use a
  scanner such as Trivy or OSV-Scanner. For the dependencies of a repository, use Dependabot or Renovate.
- **It does not see everything.** It knows what its sources publish. In a sample of the CVEs that CISA KEV gained in 2026,
  about half are critical from the score alone. The others send a message only when their exploitation is confirmed.
- **It does not patch and has no tickets.** It tells you; what you do next is up to you.
- **It does not send your lists to us.** The product list and the inventory stay on your installation.

[Why we do not do some things](docs/decisions/WHY-WE-WONT-DO-IT.md) gives the reasons.

## Documentation

- [Products](docs/products.md) - the catalogue and how to choose
- [Configuration](docs/configuration.md) - watchlist, rules, routing, delivery and storage
- [Sources](docs/sources.md) and [notifiers](docs/notifiers.md) - every type with its options
- [Inventory](docs/inventory.md) - SBOM and scan-result import
- [Deployment](docs/deployment.md) - Compose, Podman, Kubernetes, health and metrics
- [Agent-assisted setup](docs/agent-setup.md) - a playbook for coding agents
- [Features](docs/features.md), [screenshots](docs/screenshots.md) and the [roadmap](docs/roadmap.md)

## Status

In active development. Version numbers follow SemVer; before 1.0 a minor release can change a default, and the
[changelog](CHANGELOG.md) says so. There is no hosted service, and none is planned.

## Contributing

Bug reports, product suggestions and pull requests are welcome. Good places to start:

- a product that is missing from the [catalogue](docs/products.md#what-the-catalogue-does-not-promise): tell us its feed
  address and whether the feed is only about security;
- a [good first issue](https://github.com/mikomiel/advisory-radar/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22);
- a question or an idea in [Discussions](https://github.com/mikomiel/advisory-radar/discussions).

[CONTRIBUTING.md](CONTRIBUTING.md) explains the workflow and [how a pull request is
merged](docs/maintenance/review-and-merge.md). To run the tests:

```bash
uv sync --group dev
uv run ruff check .
uv run pytest -q
```

Python 3.13, 3.14 and 3.15 are supported.

## Security

Report vulnerabilities privately through GitHub's private vulnerability reporting ([SECURITY.md](SECURITY.md)), never in
a public issue.

## License

[MIT](LICENSE)
