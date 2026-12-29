# DevOps / infrastructure stack preset

Starter configuration for teams operating Linux hosts, OpenSSH, OpenSSL, systemd, Docker/containerd, Kubernetes, Traefik/Nginx, PostgreSQL, Redis, Terraform, and GitLab/Forgejo.

## Use

1. Copy the config to your config mount and the watchlist beside `state_path` (leaving `watchlist:` unset keeps it editable on `/watchlist`):

   ```bash
   mkdir -p config
   cp examples/devops-stack/config.yml config/config.yml
   cp examples/devops-stack/watchlist.json /data/watchlist.json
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

3. Start the stack and confirm it starts cleanly with no notifiers enabled:

   ```bash
   docker compose up -d --wait
   docker compose exec advisory-radar advisory-radar check
   ```

4. Enable alerts once you are ready:
   - Add `DISCORD_WEBHOOK_URL` and/or `SMTP_PASSWORD` to `.env` (edit the SMTP host, `from`, `to`, and `username` placeholders in `config/config.yml`).
   - Remove `enabled: false` from the notifiers you want to use.
   - Uncomment the `routes:` and `default:` block to route KEV and critical advisories to Discord and remaining digests to email.
   - Restart with `docker compose up -d`.

Notes:
- `redhat-csaf` is high-volume; keep `poll_interval: 15m` if you keep it, or remove it if you only run Debian/Ubuntu.
- `watchlist.json` scopes Debian DSA advisories to explicit packages (no `"*"` wildcard). Add or remove entries on `/watchlist`.
- `quiet_hours: 22:00-07:00` holds warnings only; critical advisories are never held.
