# DevOps / infrastructure stack preset

Starter configuration for teams operating Linux hosts, OpenSSH, OpenSSL, systemd, Docker/containerd, Kubernetes, Traefik/Nginx, PostgreSQL, Redis, Terraform, and GitLab/Forgejo.

## Use

1. Copy the config to your read-only config mount:

   ```bash
   mkdir -p config
   cp examples/devops-stack/config.yml config/config.yml
   ```

2. Set the required login token (and optional NVD API key) in `.env`:

   ```bash
   printf 'ADVISORY_RADAR_AUTH_TOKEN=%s\n' "$(openssl rand -hex 24)" > .env
   # Optional: faster NVD enrichment
   # printf 'NVD_API_KEY=%s\n' "<your-nvd-key>" >> .env
   # Optional: local timezone for quiet_hours (default UTC)
   # printf 'TZ=UTC\n' >> .env
   chmod 600 .env
   ```

3. Create the container and its `advisory-radar-data` volume without starting the scheduler, copy `watchlist.json` into container `/data` (do not copy to host `/data`), then start the stack and verify `check` reports `saved (14 product(s))` instead of `default`:

   ```bash
   docker compose create
   docker compose cp examples/devops-stack/watchlist.json advisory-radar:/data/watchlist.json
   docker compose up -d --wait
   docker compose exec advisory-radar advisory-radar check
   ```

   Running `docker compose create` first ensures the scoped watchlist is in place before the first pass runs, so the default `"*"` policy cannot queue out-of-scope advisories. If you bind-mount `./data:/data` instead (see `docker-compose.yml`, UID 10001), copy directly to `./data/watchlist.json` before starting. Leaving `watchlist:` unset keeps it editable on `/watchlist`.

4. Enable alerts once you are ready:
   - **Single channel (`discord` or `mail` only):** add that notifier's variable (`DISCORD_WEBHOOK_URL`, or `SMTP_PASSWORD` plus the SMTP host, `from`, `to`, and `username` placeholders), remove `enabled: false` from that one entry in `config/config.yml`, and leave `routes:`/`default:` commented so all alerts go to it.
   - **Both channels:** set both variables (and SMTP placeholders), remove `enabled: false` from **both** `discord` and `mail`, and uncomment the `routes:` and `default:` block to route KEV and critical advisories to Discord and remaining digests to email.
   - Restart with `docker compose up -d` and rerun `docker compose exec advisory-radar advisory-radar check`.

Notes:
- Sources: Debian DSA (including `apache2` and the `linux` kernel package), nginx news, GitLab patch releases, the official Kubernetes CVE feed and Red Hat CSAF.
- No dedicated source: `terraform`, `traefik`, `forgejo`. Terraform, Traefik, Forgejo and Gitea have no usable security feed, so this preset covers them only when another source's advisory names them (for `traefik` also a Debian DSA for a listed package).
- `redhat-csaf` is high-volume; keep `poll_interval: 15m` if you keep it, or remove it if you only run Debian/Ubuntu.
- `watchlist.json` scopes Debian DSA advisories to explicit packages (no `"*"` wildcard). Add or remove entries on `/watchlist`.
- Warnings stay in the web UI and send no message until they become critical; `warnings: immediately` in `config.yml` sends them.
- `quiet_hours: 22:00-07:00` holds warnings only; critical advisories are never held.
