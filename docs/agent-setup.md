# Agent-Assisted Setup & Deployment Playbook

Interactive setup guide for a user's coding or operations agent (Claude Code, Codex CLI,
OpenCode, Cursor, or similar) to install, configure, and verify `advisory-radar`. The agent should
use this page with the canonical details in [deployment.md](deployment.md),
[configuration.md](configuration.md), [sources.md](sources.md), and [notifiers.md](notifiers.md).

> **Supply-chain hygiene:** Fetch this file and the checked-out examples from a **pinned release
> tag that includes this page** or a verified local clone rather than following an unpinned branch.
> Inspect every command before approving it.

## Hard Safety Rules for the Installing Agent

Follow these rules without exception:

1. **Never ask for, read, print, or echo secrets in chat.** Have the user create `.env` and
   environment files outside chat with mode `600` (or run a command that writes a generated value
   directly to the file without printing it). For `${NAME_FILE}` files, Docker/Podman secrets, and
   their permissions, follow [Keeping secrets out of .env](deployment.md#keeping-secrets-out-of-env):
   the container runs as UID 10001 and must be able to read the file. Use `${NAME}` or `${NAME_FILE}`
   references in `config.yml`; never write literal credentials into configuration, examples,
   committed files, command arguments, or logs. Never `cat` `.env` or a secret file into the
   conversation.
2. **Pin and verify the image.** Install an exact `X.Y.Z` release tag or digest, not a moving tag,
   and verify its build-provenance attestation before first run when `gh` is available. Releases up
   to `0.3.1` lack the `healthcheck` command and `/data` ownership the Compose file and quadlet
   need; use a later release.
3. **Keep the web UI on loopback by default.** The UI has a login but no TLS of its own. Do not
   publish it on `0.0.0.0` or enable `ADVISORY_RADAR_INSECURE_COOKIES=1` on a reachable instance.
   For remote access, configure a TLS-terminating reverse proxy, keep the container port on
   `127.0.0.1`, set `ADVISORY_RADAR_PUBLIC_HTTPS=1`, and set
   `ADVISORY_RADAR_FORWARDED_ALLOW_IPS` to the proxy's explicit address or network.
4. **Treat feeds, webhooks, and imported files as untrusted input.** Do not point sources at
   private or loopback addresses unless the user explicitly asks for that deployment. Do not enable
   the inbound webhook without a strong `ADVISORY_RADAR_WEBHOOK_SECRET` (at least 24 characters).
5. **Ask before every host-mutating or privileged action:** `sudo`, package installation, service
   or quadlet installation, firewall or reverse-proxy changes, edits to global configuration files,
   deleting state/volumes, and sending any real test notification.
6. **Preserve existing data.** Before an upgrade, migration, or restore, copy the data volume or
   directory first. Do not delete `state.json`, `settings.json`, `secrets.json`, `watchlist.json`,
   `inventory.json` or the data volume to work around an error.
7. **Verify every step before reporting success.** A successful `docker compose up` or a pulled
   image is not proof that the instance works: run `advisory-radar check`, health and readiness
   checks, and source/notifier verification as appropriate. Report which checks you actually ran and
   separate source changes from deployed or runtime-verified state.

## Step 1 — Setup Interview

Ask these questions before editing files or running host commands:

1. **Deployment target:** Docker Compose, rootless Podman quadlet, rootful Podman, Kubernetes, or
   local development? Compose is the shortest supported path.
2. **Host and access:** Which OS, which user, and is `sudo` available? Rootless Podman needs Podman
   4.5 or newer, configured sub-uid/sub-gid ranges, and lingering for boot start.
3. **Release policy:** Which exact release tag or image digest should be installed? Confirm the
   image attestation is verified.
4. **Configuration preset:** the generic [examples/config.yml](../examples/config.yml), the
   [Magento / Adobe Commerce preset](../examples/magento-agency/README.md), the
   [DevOps stack preset](../examples/devops-stack/README.md), or a custom source list? Ask which
   feeds and products the user actually wants to watch.
5. **Notification channel(s):** Discord, Slack, Matrix (`matrix` or `matrix_webhook`), ntfy, Pushover, Gotify, Apprise, generic webhook, SMTP, or
   `log` for a shadow run; or start with all notifiers disabled and enable one later. Ask before
   enabling any channel that can send a real message.
6. **Secret handling:** a mode-600 `.env` on a single-user host, or `${NAME_FILE}` files / Docker
   or Podman secrets for credentials that should leave the environment file (follow the permissions
   recipe in [Keeping secrets out of .env](deployment.md#keeping-secrets-out-of-env)). Ask who
   creates the secret files; never request the values in chat.
7. **Web exposure:** local loopback trial only, or remote HTTPS access through a reverse proxy?
   Ask for the existing proxy hostname/address and TLS arrangement if remote; do not invent one.
8. **State storage:** default JSON state on the named volume or directory, or SQLite/PostgreSQL?
   Ask whether an existing installation or state needs migration; treat PostgreSQL on a target
   database as a change to verify separately.
9. **Optional features:** watchlist scoping, inventory import directory, NVD API key, routing,
   digests, quiet hours, message language (`en` or `pl`), and inbound webhook. Keep optional
   features off or commented until the base installation is verified.

## Step 2 — Prepare the Release Checkout

Use a checkout of the exact release tag so the Compose file, quadlet unit, presets, and docs match
the image being installed. All commands below run from that checkout unless stated otherwise.

```bash
git clone --branch vX.Y.Z --depth 1 https://github.com/mikomiel/advisory-radar.git
cd advisory-radar
```

Replace `X.Y.Z` with the chosen release version. Verify the image before starting it:

```bash
docker pull ghcr.io/mikomiel/advisory-radar:X.Y.Z
gh attestation verify oci://ghcr.io/mikomiel/advisory-radar:X.Y.Z \
  --repo mikomiel/advisory-radar
```

For Podman, pull the same image with `podman pull ghcr.io/mikomiel/advisory-radar:X.Y.Z`. If `gh`
is unavailable or the attestation cannot be checked, say so before proceeding; do not report the
image as verified.

## Step 3 — Execute the Matching Setup Track

### Track A — Docker Compose

1. **Choose and copy the configuration.** Copy the selected preset into `config/config.yml`; the
   example and preset notifiers ship disabled.

   ```bash
   mkdir -p config
   cp examples/config.yml config/config.yml
   # or: cp examples/magento-agency/config.yml config/config.yml
   # or: cp examples/devops-stack/config.yml config/config.yml
   ```

   Review the source URLs and notifier entries with the user. Edit only fields the user approved.

2. **Create `.env` without echoing secrets.** Generate the login token directly into the file and
   pin the release tag. If the user prefers to run it themselves, give them the command instead.

   ```bash
   printf 'ADVISORY_RADAR_AUTH_TOKEN=%s\n' "$(openssl rand -hex 24)" > .env
   printf 'ADVISORY_RADAR_TAG=X.Y.Z\n' >> .env
   chmod 600 .env
   ```

   Add notifier or source variables only as needed for enabled entries (for example
   `DISCORD_WEBHOOK_URL`, `SMTP_PASSWORD`, `FEED_TOKEN`). Prefer `${NAME_FILE}` references and
   container secrets when credentials should not sit in `.env`; see
   [Keeping secrets out of .env](deployment.md#keeping-secrets-out-of-env). Never print the file.

3. **Install a scoped watchlist before the first pass when using a preset.** A preset's
   `watchlist.json` must be in `/data` before the scheduler runs, or out-of-scope advisories can be
   queued under the default policy. With the named volume:

   ```bash
   docker compose create
   # Replace the path with the chosen preset, e.g. examples/magento-agency/watchlist.json.
   docker compose cp examples/devops-stack/watchlist.json advisory-radar:/data/watchlist.json
   docker compose up -d --wait
   ```

   With a bind-mounted `./data:/data`, create it owned by the image's user
   (`sudo install -d -m 0750 -o 10001 -g 10001 data`, asking first) and copy the file to
   `data/watchlist.json` before `docker compose up`. Leave `watchlist:` unset in the YAML if the
   user wants it editable on `/watchlist` (the default location beside `state_path` is `/data`).

4. **Validate offline before relying on traffic.**

   ```bash
   docker compose exec advisory-radar advisory-radar check
   ```

   It must exit `0` and print `ok: config valid`, the overlay revision, `sources: enabled/total`,
   `notifiers: enabled/total`, and the watchlist status (`saved (N product(s))` for a preset).
   Configuration, overlay, watchlist, proxy-trust and environment-secret validation run here without
   network calls or state writes. It does not reject literal credentials written into `config.yml`,
   so the agent must still check that every secret is a `${NAME}` or `${NAME_FILE}` reference.

5. **Verify the running instance.**

   ```bash
   docker compose ps
   docker compose exec advisory-radar advisory-radar healthcheck
   curl -fsS http://127.0.0.1:8080/healthz
   curl -fsS http://127.0.0.1:8080/readyz
   ```

   `healthcheck` and `/healthz` prove the process answers; `/readyz` returns `503` with a reason
   until a pass has finished recently and the state is readable. A fresh instance may need its first
   pass; do not call it failed before checking `docker compose logs advisory-radar`.

6. **Verify one source without delivering anything.** Ask which configured source to test, then run
   its id from `config.yml`:

   ```bash
   docker compose exec advisory-radar advisory-radar sources test <source-id> --limit 5
   ```

   This fetches one source, prints at most five items and its truncation flag, and commits no state
   and sends no notification. A `webhook` source checks configuration only and prints no items. A `kev`
   or `nvd_recent` source exits non-zero and says it is off until the watchlist has products.

7. **Enable and test notifications only with explicit approval.** The example's Discord notifier
   ships disabled. Set the channel's secret, remove `enabled: false` from the chosen entry (and set
   routes/default only if configuring more than one channel), then re-run `check` and
   `docker compose up -d --wait`. A real test message sends through every enabled notifier:

   ```bash
   docker compose exec advisory-radar advisory-radar test-notify
   ```

   Confirm with the user before running it, and report which channel accepted the message.

8. **Local UI login and remote exposure.** For a loopback-only plain-HTTP trial, the documented
   setting is `ADVISORY_RADAR_INSECURE_COOKIES=1` in `.env`; remove it when TLS is in front or the
   instance is reachable by anyone else. The UI listens at <http://localhost:8080>. For remote
   access, configure a TLS reverse proxy to `127.0.0.1:8080` per
   [Exposing the web UI](deployment.md#exposing-the-web-ui), set
   `ADVISORY_RADAR_PUBLIC_HTTPS=1`, and add the proxy address or network to
   `ADVISORY_RADAR_FORWARDED_ALLOW_IPS`; never widen the published port as a shortcut.

### Track B — Rootless Podman Quadlet

Ask before changing user services or directories. Confirm Podman is 4.5 or newer, the user has
sub-uid/sub-gid ranges, and lingering is enabled or explain why the service will stop with the last
session.

1. **Prepare directories, config, and env file.** Never print the generated token.

   ```bash
   mkdir -p ~/.config/advisory-radar ~/.local/share/advisory-radar ~/.config/containers/systemd
   cp examples/config.yml ~/.config/advisory-radar/config.yml
   printf 'ADVISORY_RADAR_AUTH_TOKEN=%s\n' "$(openssl rand -hex 24)" > ~/.config/advisory-radar.env
   chmod 600 ~/.config/advisory-radar.env
   cp deploy/podman/advisory-radar.container ~/.config/containers/systemd/
   ```

   For a preset, copy its `watchlist.json` to `~/.local/share/advisory-radar/watchlist.json`
   before starting. Add notifier/source variables to `~/.config/advisory-radar.env` only as needed.
   Pin the release in the copied unit by changing `Image=ghcr.io/mikomiel/advisory-radar:latest` to
   `Image=ghcr.io/mikomiel/advisory-radar:X.Y.Z` (or a digest); do not leave `latest` unless the
   user chose that policy.

2. **Start and verify.** The Quadlet generator wires boot start; there is no `systemctl --user
   enable` step.

   ```bash
   systemctl --user daemon-reload
   systemctl --user start advisory-radar
   systemctl --user status advisory-radar
   podman exec advisory-radar advisory-radar check
   podman healthcheck run advisory-radar
   curl -fsS http://127.0.0.1:8080/healthz
   curl -fsS http://127.0.0.1:8080/readyz
   ```

   Logs are `journalctl --user -u advisory-radar`. Verify a source with
   `podman exec advisory-radar advisory-radar sources test <source-id> --limit 5`, and run
   `test-notify` only after the user approves a real message. The rootful variant and its five
   unit-file edits are in [deployment.md](deployment.md#rootful-variant); Kubernetes deployment is
   described in [deployment.md](deployment.md#kubernetes).

### Optional Configuration After Base Verification

Only change these after the installation is healthy:

- **Watchlist:** edit on `/watchlist` or supply `watchlist.json`; use the "Check an advisory" form
  to verify scope before relying on it. See [configuration.md](configuration.md#watchlist).
- **Inventory:** upload on `/inventory` or configure `inventory.dir` inside the state/config
  directory; see [inventory.md](inventory.md). Inventory never changes classification or priority;
  `match.inventory` routing is opt-in.
- **NVD key:** add `NVD_API_KEY` to the environment and set `nvd_api_key: "${NVD_API_KEY:-}"` in
  `config.yml` for faster lookups; the lookup budget does not grow.
- **Routing, digests, quiet hours, language:** validate with `advisory-radar check` and preview a
  route on `/thresholds`; see [configuration.md](configuration.md#routing).
- **State store:** JSON is the default. SQLite or PostgreSQL requires a deliberate restart and,
  for an existing state, `advisory-radar migrate --config ... --to ...` after backing up. Follow
  [Storage](deployment.md#storage) and verify on the target store.

## Step 4 — Post-Install Verification Checklist

Report each item as `PASS`, `FAIL`, `NOT RUN`, or `UNAVAILABLE`:

- [ ] Exact release tag/digest selected; image pull succeeded; attestation verified or reported as
      `NOT RUN`/`UNAVAILABLE`.
- [ ] Configuration contains only approved sources/notifiers and `${NAME}`/`${NAME_FILE}` secret
      references; no literal secret was written to a file in the repository or printed in chat.
- [ ] `advisory-radar check` exits `0` with expected source, notifier, and watchlist counts.
- [ ] Container reports healthy (`--wait`, `healthcheck`, or `podman healthcheck run`), `/healthz`
      returns `200`, and `/readyz` is understood (a first pass may still be running).
- [ ] One configured source passes `sources test <id> --limit 5` without errors or truncation.
- [ ] If notifications were enabled, the user approved `test-notify` or the UI test and the result
      is recorded; if none were enabled, say so rather than claiming delivery works.
- [ ] UI is reachable only where the user chose (loopback or a TLS reverse proxy), with the session
      cookie setting appropriate to that choice.
- [ ] Data survives a restart when tested (stop/start or `docker compose restart`), and a backup
      path is known for future updates.
- [ ] Updates and rollback steps are explained from
      [Image tags, updates and rollback](deployment.md#image-tags-updates-and-rollback).

## Step 5 — Updating an Installed Instance

Ask before any service-affecting action, and follow the track's steps in
[Image tags, updates and rollback](deployment.md#image-tags-updates-and-rollback).

1. **Check the running and available versions.** `advisory-radar --version` prints the running
   version; `advisory-radar check-update` asks GitHub Releases for the newest stable release and
   `--json` gives a single deterministic line for the agent. Run it in the running container:
   `docker compose exec advisory-radar advisory-radar check-update` (Compose) or
   `podman exec advisory-radar advisory-radar check-update` (Podman). It reads no config, secret or
   state and changes nothing. Exit `1` means the check failed; do not treat it as an update result.
2. **Review the release and verify the image.** Read the release notes and
   [CHANGELOG.md](../CHANGELOG.md) at the chosen tag, then verify the new image attestation with
   `gh attestation verify oci://ghcr.io/mikomiel/advisory-radar:X.Y.Z --repo mikomiel/advisory-radar`
   (or report it as `NOT RUN`/`UNAVAILABLE`). Pin an exact tag or digest, not `latest`.
3. **Back up before changing the service.** Stop the service for a consistent copy, then copy the
   state data (the named volume or the bind directory, plus any PostgreSQL backup the user owns)
   and confirm the copy exists. Do not proceed with a schema-changing release without a backup.
4. **Apply and verify.** Update `ADVISORY_RADAR_TAG` in `.env` (Compose) or `Image=` in the quadlet
   (Podman), then use the deployment commands: `docker compose pull && docker compose up -d --wait`
   or `systemctl --user daemon-reload && systemctl --user restart advisory-radar` (pull `latest`
   explicitly with `podman pull` if that policy was chosen). Verify `advisory-radar check`,
   `advisory-radar --version`, `healthcheck`, `/healthz`, `/readyz`, and one source test; confirm
   data survived the restart.
5. **Roll back on failure.** Put the previous tag or digest back and run the update commands
   again. If the newer release already wrote the state and the older version refuses it, stop and
   restore the pre-update copy first; never delete state to work around the refusal.

## Step 6 — Troubleshooting Quick Reference

| Symptom | Likely cause | Fix |
|---|---|---|
| Container restarts or logs a configuration error | Invalid YAML, unknown key, missing `${VAR}`, bad watchlist, or bad secret file | Run `advisory-radar check`; it validates offline and names the variable or field without echoing values. |
| `healthcheck` fails while the service logs normally | The config path points at a different file or port, or `web.port` is invalid | Set `ADVISORY_RADAR_CONFIG` to the mounted config and keep `web.port` within `1`–`65535`; check the host `curl` separately when the published port mapping differs. |
| UI redirects to login or drops the session on plain HTTP | Session cookie is `Secure` by default | Use HTTPS through a TLS proxy for a permanent instance; only for a loopback trial set `ADVISORY_RADAR_INSECURE_COOKIES=1` and remove it afterward. |
| Login throttle locks out every remote client behind a proxy | Proxy address is not trusted for `X-Forwarded-For` | Set `ADVISORY_RADAR_FORWARDED_ALLOW_IPS` to the proxy's explicit address/network and make the proxy append or set `X-Forwarded-For`. |
| Pass logs `no enabled notifiers` and messages stay queued | Every notifier is disabled or not configured | Set the channel secret, remove `enabled: false` for that entry, validate with `check`, restart/reload; then send a user-approved test. |
| Source fails or returns no items | Wrong URL/type, missing source token, upstream unavailable, or blocked/truncated window | Run `sources test <id> --limit 5`; inspect error text; check [sources.md](sources.md) for that kind and `hidden_source_hosts`/`allow_private_sources` only if the user intended a private host. |
| Podman quadlet starts nothing | Podman older than 4.5, missing lingering, sub-uid/sub-gid ranges, or malformed unit | Check `podman --version`, lingering and `/etc/subuid`/`/etc/subgid`; run the quadlet generator with `-dryrun -user` to see the reason. |
| Permission errors writing `/data` | Directory is not writable by the container user | Use the named volume or `sudo install -d -m 0750 -o 10001 -g 10001 data`; for an existing directory set `ADVISORY_RADAR_UID`/`ADVISORY_RADAR_GID` and uncomment `user:` in `docker-compose.yml`, or fix ownership after a backup. |
| `the state file is from another version` | A newer release wrote state and an older image was started | Restore the pre-update data copy or return to the newer release; do not delete state. |
| Inbound `POST /webhooks/<id>` returns `404` | Webhook ingestion is not configured, or `source_id` is not a configured webhook source | Configure `ADVISORY_RADAR_WEBHOOK_SECRET` or its `_FILE` form with at least 24 characters, and use a configured webhook source id. |
| Inbound `POST /webhooks/<id>` returns `401` | The `Authorization: Bearer <secret>` header is missing or does not match | Send the configured webhook secret as the Bearer token. |
| Inbound `POST /webhooks/<id>` returns `503` | A pass holds the state lock or the state store is unavailable | Retry later as the response says; inspect the pass logs and state store. |
| Inbound `POST /webhooks/<id>` returns `429` | The webhook source inbox already holds 500 queued entries waiting for a pass | Retry after the next pass as the `Retry-After: 60` header says; check why passes are not draining the inbox. |
