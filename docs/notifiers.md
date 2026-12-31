# Notifiers
Eleven notifier types are built in, and the table below is the whole catalogue: a **required** key has no
default, an **optional** one may be left out. A **reference** key holds the name of an environment variable,
written `${NAME}` or `${NAME_FILE}`. On the settings page it only names a variable the YAML lists under
`overlay_references` (see `configuration.md`, "Which variables the overlay may reference"), and for a notifier
added there it can hold the credential itself instead (see `configuration.md`, "Stored notifier secrets"). A **YAML-only** key is one the settings page never writes, so it is set in the config
file; the page says so before anything is submitted. The same catalogue is on the `/config` page of the web UI.

Every notifier sends the same short text ([what a message says](configuration.md#what-a-message-says)). The body is
Markdown and can also be read where Markdown is not rendered. For example, as the title and the body:

```
CRITICAL: nginx - remote code execution, no login needed
CVE-2099-10002 (+3 more) - CVSS 9.8 - not in CISA KEV
Affected: before 1.31.2. Fixed version: see the link
<https://vendor.example.com/advisory/10002>
```

| Kind | Summary | Required keys | Optional keys | Reference keys | YAML-only keys |
|---|---|---|---|---|---|
| `apprise` | An Apprise API gateway: the message is posted to `/notify/<key>` as that key's login. | `url`, `password` | `key`, `enabled` | `url`, `password`, `key` | - |
| `discord_webhook` | A Discord channel webhook; the message is cut to fit one Discord message. | `url` | `enabled` | `url` | - |
| `webhook` | Any JSON webhook: the whole structured message is posted, signed when a secret is set. | `url` | `secret`, `headers`, `enabled` | `url`, `secret` | `headers` |
| `matrix_webhook` | A Matrix Hookshot or Element webhook; the bridge renders the Markdown. | `url` | `enabled` | `url` | - |
| `matrix` | A Matrix room through the client-server API, sent as unencrypted plain text. | `url`, `token`, `room` | `enabled` | `url`, `token` | - |
| `ntfy` | An ntfy topic, published through the server's JSON API. | `url`, `topic` | `priority`, `token`, `username`, `password`, `enabled` | `url`, `token`, `password` | - |
| `gotify` | A Gotify server, posted to `/message` with the application token. | `url`, `token` | `priority`, `enabled` | `url`, `token` | - |
| `pushover` | Pushover's message API, with an application token and a user or group key. | `token`, `key` | `priority`, `enabled` | `token`, `key` | - |
| `slack_webhook` | A Slack incoming webhook; the advisory text is sent as plain text. | `url` | `enabled` | `url` | - |
| `smtp` | Email through an SMTP server, over STARTTLS (587) or implicit TLS (465). | `host`, `from`, `to` | `port`, `username`, `password`, `use_tls`, `implicit_tls`, `enabled` | `password` | - |
| `log` | Writes each message to the application log and delivers nothing, for a shadow run. | - | `enabled` | - | - |

Every type can be added from the web UI, and only `headers` has to be written in the YAML. An `id` is
unique across sources and notifiers, and a notifier is built when it is enabled. The config validator accepts
any notifier key on any type and the builder ignores the keys it does not read, so the page shows only the keys
of the type you chose.

`matrix`, `ntfy`, `pushover`, `slack_webhook`, `smtp` and `log` show text as it arrives, so they get the message with the
Markdown removed, and so does the `gotify` title. A URL that came from feed text gets a zero-width space after its `:`, so a client does not
make it a link; the advisory link stays a normal URL. An address that the ntfy `click` rule below refuses, such as
an internal name or an IP address, is replaced by `…`, and so is one too long for the message.
The other channels get the Markdown.

## Adding a notifier from the web UI
Open `/config#notifiers`. The table there lists every type with what it needs; **Add** opens a form for that
type alone, with its required keys marked, one input for each reference key, and a note for each YAML-only key.
A reference input takes `${NAME}` or `${NAME_FILE}`, or the credential itself when you opened the page over HTTPS
or on localhost. A typed credential is never shown again, so a failed save keeps what you typed in the plain
fields (topic, host, port and so on) and you type the credential again. Over plain HTTP the input takes a
reference only and the page says why. The new notifier is
stored in the settings overlay and is live after the reload that follows the save.

A notifier whose credential the program stores itself (see `configuration.md`, "Stored notifier secrets") says
`stored secret` in its row, and `secret missing` with the reason when the value cannot be used. `secrets.json` is
not encrypted and backups of the data volume contain it; `${NAME_FILE}` is stronger.

The row of a notifier added on the page edits its enabled flag, its plain keys and, where a credential may be
typed, its credentials: an empty field keeps the value, and a box beside it removes it. A change of the server or
of another part of the destination needs the stored credentials again in the same save. **Remove this notifier**
deletes the entry and its stored credentials, unless a routing rule or the default selection names it.

The row of a notifier the YAML defines edits its enabled flag, its plain keys and, on a `webhook`, its
signing `secret` as a reference. To change its `url` or its other reference keys, edit the YAML. Saving keeps `headers` and YAML
credentials (`url`, `key`, `password`, `token`, `secret`) in the YAML via `(id, type)` carry-over, stripping
literal YAML secrets from `settings.json`.

An smtp notifier whose password the YAML holds keeps the host, port and TLS flags from the YAML too, so an edit
made here cannot send that password to another server (see `configuration.md`, "Settings without a restart").
Other YAML-owned credentials pin `url` to the YAML, or refuse an overlay `url` when omitted.

## Sending a test message
Every enabled notifier row on `/config` has **Send test message**; a disabled row has none. It asks for
confirmation first and sends nothing on the first click. The confirmation page names the notifier and shows the
message; **Send the test message**
then sends one real message through the notifier that is running now, the same message `advisory-radar
test-notify` sends. Four consequences follow:

- The test uses the live configuration, never unsaved edits. A notifier that is disabled, or was saved after the
  last reload, is not in it, and the page says so instead of sending.
- It also has to be running as its row is saved. An entry edited in the YAML, or saved while a pass held the lock
  (a new type, topic or variable), and not reloaded yet leaves the row marked **not live yet**, and a test is
  refused with `409`: it would reach the notifier that is still running, not the one the row shows. So does a
  `${NAME_FILE}` secret replaced since the last reload, because the running notifier still holds the old value.
  Reload, then test.
- The confirmation is bound to the notifier it was shown for. If a reload changes that notifier (any key of its
  entry, a literal URL or what a `${NAME_FILE}` secret holds included, or the message language) before **Send the
  test message** is pressed, the send is refused with `409` and nothing is sent; ask again to confirm what is
  running now. The binding is an HMAC under a random key that the process makes when it starts and never shows or
  stores, so the page holds no credential and nobody can check a guess at one against it. A restart between the
  two clicks refuses the send in the same way, and so does a request that carries no binding or the wrong one: a
  test is only sent from the form of a confirmation page that was asked for.
- A notifier takes at most three test messages a minute. The fourth is answered with `429` and a
  `Retry-After` header. A refused confirmation is not counted.

The result page shows the HTTP status the destination answered, or that it did not answer. A test sends the
message and nothing else: it writes no state and no overlay, and it is not recorded as an alert. A `log`
notifier writes the message to the application log.

## apprise
Posts `{title, body, tag, format}` to `<url>/notify/<key>` with HTTP Basic credentials `key:password`. `key`
defaults to `alerts`. Every one of the three is a reference key, so the page takes each as a reference.
An Apprise HTTP 204 means the key has no saved notification configuration on older gateways (e.g. v1.2.0).
Nothing was sent: advisory-radar treats this response as a failed attempt and retries rather than marking it delivered.

```yaml
notifiers:
  - id: apprise
    type: apprise
    url: ${APPRISE_URL}
    password: ${APPRISE_PASSWORD}
    key: ${APPRISE_KEY}
```

A persistent configuration (the saved URLs behind the key) must tag its URLs with both `critical` and `warning`.
The request is tagged with the message's severity, and Apprise delivers a tagged request only to URLs that carry
that tag. An untagged URL receives nothing.

## discord_webhook
Posts the bold title and the body to the channel webhook, cut to 1900 characters, with
`allowed_mentions: {parse: []}` so that no text pings anyone. The webhook URL is itself the credential, so it is a
reference.

```yaml
notifiers:
  - id: discord
    type: discord_webhook
    url: ${DISCORD_WEBHOOK_URL}
```

## webhook
Posts the structured message as JSON: `title`, `body`, `tag`, `kind`, `ids`, `link` and `source`. With a `secret`
every request is signed, and `configuration.md` ("Delivery: digests, quiet hours and signed webhooks") has the
verification recipe. `headers` is a mapping of extra request headers. It is YAML-only because a header can carry
an API key: the page neither shows nor writes it, and saving a notifier on the page keeps the headers the file
holds.

```yaml
notifiers:
  - id: hook
    type: webhook
    url: ${WEBHOOK_URL}
    secret: ${WEBHOOK_SECRET}
    headers:
      X-Api-Key: ${WEBHOOK_API_KEY}
```

## matrix_webhook
Posts `{msgtype: m.text, text}` with the bold title and the body, cut to 4000 characters. A Matrix Hookshot
generic webhook does not take the type from that `msgtype`: it posts `m.notice` unless a transformation function
sets another type. Many clients do not announce notices, so set `m.text` in a transformation function if an alert
has to notify.

```yaml
notifiers:
  - id: matrix
    type: matrix_webhook
    url: ${MATRIX_WEBHOOK_URL}
```

## matrix
Sends to one room with the Matrix
[client-server API](https://spec.matrix.org/latest/client-server-api/): `PUT
<url>/_matrix/client/v3/rooms/<room>/send/m.room.message/<txnId>`. `url` is the homeserver base URL and `token` an
access token, sent only in the `Authorization` header; both are reference keys. `room` is the room id, which starts
with `!`. A `#alias` is refused. In YAML, quote the room id, because an unquoted `!` starts a tag.

The message is `m.text` with the title and the body as plain text, cut to 4000 characters and 4096 UTF-8 bytes; a
cut keeps the advisory link. The limit of a whole event is 64 KiB
([Size limits](https://spec.matrix.org/latest/client-server-api/#size-limits)). There is no formatted body, and
`m.mentions` is empty, so text from a feed, `@room` included, does not mention anyone
([User and room mentions](https://spec.matrix.org/latest/client-server-api/#user-and-room-mentions)).

- Use a dedicated bot account, so the token gives access to nothing else, and invite it to the room. The bot has to
  be joined before it can send.
- Use an unencrypted room. End-to-end encryption is not supported: in an encrypted room the message would still be
  sent in clear text, and clients can warn about it or hide it.
- To get a token, log the bot in once with `POST /_matrix/client/v3/login`
  ([Login](https://spec.matrix.org/latest/client-server-api/#login)) and keep the `access_token` of the answer, or
  copy the access token from a client that shows it (Element: **Settings**, **Help & About**). Logging that session
  out revokes the token.
- To get the room id, open the room settings (Element: **Advanced**, "Internal room ID").

The `txnId` is a SHA-256 hash of the queued message, so a retry after a lost answer does not post it again. A test
message gets a new one every time. A digest keeps its id while it covers the same advisories; when a retry covers
more or fewer, it is a new message and can repeat lines that already arrived. The homeserver recognises a repeated
id only for the same device and endpoint
([Transaction identifiers](https://spec.matrix.org/latest/client-server-api/#transaction-identifiers)), so after a
new login a retry can post twice. It also decides how long it remembers an id, so a parked message that you release
much later can post again.

This type differs from `matrix_webhook`, which posts to a bridge such as Hookshot, needs no account or room id and
lets the bridge render the Markdown.

```yaml
notifiers:
  - id: matrix-room
    type: matrix
    url: ${MATRIX_HOMESERVER_URL}
    token: ${MATRIX_ACCESS_TOKEN}
    room: '!abc:example.org'
```

## ntfy
Publishes UTF-8 JSON to the server root with the `topic` in the document. `url` is the server, `priority` runs
from 1 to 5 and defaults to 3. `message` sends the body without repeating `title` (falling back to `title` when
the body is empty). Both are sent as plain text. `message` is cut to 3500 characters and 4096 UTF-8 bytes without
splitting a character, and a cut keeps the advisory link whole. `click` is included only for a public `https://` link that passes the notification URL guard
(ASCII host, no userinfo or percent-encoded authority, no control/whitespace/markup characters, not a
single-label host, an IP literal including shorthand/hex/octal IPv4, or `internal`/`local`/`localhost`/`home.arpa`
and their subdomains, and not listed in `hidden_source_hosts`).

Authentication is optional and uses either a Bearer `token` or HTTP Basic credentials (`username` and
`password`), never both and never only one of `username`/`password`. Blank values are rejected. `url`, `token`
and `password` are reference keys.

```yaml
notifiers:
  - id: phone
    type: ntfy
    url: ${NTFY_URL}
    topic: advisories
    priority: 4
```

With authentication, add either `token` or the `username`/`password` pair:

```yaml
notifiers:
  - id: phone-token
    type: ntfy
    url: ${NTFY_URL}
    topic: advisories
    token: ${NTFY_TOKEN}
  - id: phone-basic
    type: ntfy
    url: ${NTFY_URL}
    topic: advisories
    username: radar
    password: ${NTFY_PASSWORD}
```

## gotify
Posts to `<url>/message` with the application `token` sent in the `X-Gotify-Key` header (never in the URL query
string). `priority` defaults to 5. `title` is sent as plain text and `message` as Markdown.

```yaml
notifiers:
  - id: gotify
    type: gotify
    url: ${GOTIFY_URL}
    token: ${GOTIFY_TOKEN}
    priority: 5
```

## pushover
Posts JSON to `https://api.pushover.net/1/messages.json`. `token` is the application token and `key` is your user
key or a group key; both are reference keys. `priority` is an integer from -2 to 1 and defaults to 0. Priority 2
(emergency) is refused, because it needs receipt handling. `title` is cut to 250 characters and `message` to 1024,
both as plain text, so a long message or digest loses its end and closes with `…`; a cut keeps the advisory link whole, or leaves it out when it is too long. A guarded advisory
link (the same rule as ntfy's `click`) of at most 512 characters is also sent as `url`. An HTTP 200 whose JSON
says another `status` than 1 does not count as delivered. The limits are those of the
[Pushover API](https://pushover.net/api).

A Pushover message that was parked after HTTP 429 means that the application's monthly limit is used up. Release
it after the limit resets.

```yaml
notifiers:
  - id: pushover
    type: pushover
    token: ${PUSHOVER_TOKEN}
    key: ${PUSHOVER_USER_KEY}
    priority: 0
```

## slack_webhook
Posts to a Slack [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/).
The webhook URL is itself the credential, so it is a reference, and it has to be `https`. The message is a header
(title, cut to 150 characters), one `plain_text` section with the body (cut to 3000 characters) and, for a guarded
advisory link only, a final section that holds nothing but that link. `plain_text` shows markup and mentions as
typed; the notification fallback `text` carries the title with `&`, `<` and `>` escaped.

```yaml
notifiers:
  - id: slack
    type: slack_webhook
    url: ${SLACK_WEBHOOK_URL}
```

## smtp
Sends one mail through `smtplib`, setting `Date` and `Message-ID` headers and logging a redacted warning on
delivery errors. `to` takes one address, a comma-separated string, or a YAML list of addresses; empty values and
CR/LF characters in `from` or `to` are refused. `use_tls: true`, the default,
upgrades the connection with STARTTLS (port 587 is the default); `implicit_tls: true` is TLS from the first byte,
for port 465. Subject and body are sent as plain text. The server certificate is always validated. `username` and `password` are optional, and a login is
attempted only when `username` is set. Only `password` is a reference key: `host`, `port` and the TLS flags are
plain keys, which is why the overlay pins them to the YAML when the YAML owns the password.

```yaml
notifiers:
  - id: mail
    type: smtp
    host: smtp.example.net
    port: 587
    from: radar@example.net
    to: ops@example.net
    username: radar
    password: ${SMTP_PASSWORD}
    use_tls: true
```

## log
Writes each message as plain text to the application log at INFO level and delivers nothing, so a shadow run can
record what would have been sent.

```yaml
notifiers:
  - id: shadow
    type: log
```
