# Magento / Adobe Commerce agency preset

Starter configuration for agencies running Magento Open Source or Adobe Commerce on Linux with PHP, Composer, Nginx, Varnish, OpenSearch/Elasticsearch, Redis/Valkey, MariaDB/MySQL, and RabbitMQ.

## Use

1. Copy the config to your read-only config mount:

   ```bash
   mkdir -p config
   cp examples/magento-agency/config.yml config/config.yml
   ```

2. Set the required login token (and optional NVD API key) in `.env`:

   ```bash
   printf 'ADVISORY_RADAR_AUTH_TOKEN=%s\n' "$(openssl rand -hex 24)" > .env
   # Optional: faster NVD enrichment
   # printf 'NVD_API_KEY=%s\n' "<your-nvd-key>" >> .env
   # Optional: local timezone for quiet_hours (default UTC)
   # printf 'TZ=Europe/Warsaw\n' >> .env
   chmod 600 .env
   ```

3. Create the container and its `advisory-radar-data` volume without starting the scheduler, copy `watchlist.json` into container `/data` (do not copy to host `/data`), then start the stack and verify `check` reports `saved (12 product(s))` instead of `default`:

   ```bash
   docker compose create
   docker compose cp examples/magento-agency/watchlist.json advisory-radar:/data/watchlist.json
   docker compose up -d --wait
   docker compose exec advisory-radar advisory-radar check
   ```

   Running `docker compose create` first ensures the scoped watchlist is in place before the first pass runs, so the default `"*"` policy cannot queue out-of-scope advisories. If you bind-mount `./data:/data` instead (see `docker-compose.yml`, UID 10001), copy directly to `./data/watchlist.json` before starting. Leaving `watchlist:` unset keeps it editable on `/watchlist`.

4. Enable alerts once you are ready:
   - **Single channel (`discord` or `mail` only):** add that notifier's variable (`DISCORD_WEBHOOK_URL`, or `SMTP_PASSWORD` plus the SMTP host, `from`, `to`, and `username` placeholders), remove `enabled: false` from that one entry in `config/config.yml`, and leave `routes:`/`default:` commented so all alerts go to it.
   - **Both channels:** set both variables (and SMTP placeholders), remove `enabled: false` from **both** `discord` and `mail`, and uncomment the `routes:` and `default:` block to send KEV and critical Adobe Commerce / Magento alerts immediately to Discord and remaining digests to email.
   - Restart with `docker compose up -d` and rerun `docker compose exec advisory-radar advisory-radar check`.

Notes:
- `php-releases` items link to their php.net release page, and the CVEs are read from the php.net ChangeLog. Debian DSA rules cover `apache2`.
- No dedicated source: `opensearch`. It is covered only when another source's advisory names it.
- `adobe_commerce: true` enables built-in Adobe Commerce bulletins (`source: adobe-commerce`, `products: [magento, adobe-commerce]`).
- `watchlist.json` scopes Debian DSA advisories to explicit packages (no `"*"` wildcard). Add or remove entries on `/watchlist`.
- Warnings stay in the web UI and send no message until they become critical; `warnings: immediately` in `config.yml` sends them.
- `quiet_hours: 22:00-07:00` holds warnings only; critical advisories are never held.
