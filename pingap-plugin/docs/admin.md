# admin

Serves the embedded web admin UI and the configuration REST API. Lives in the
`pingap` binary (`src/plugin/admin.rs`) because it needs the configuration
manager, the certificate/upstream providers and the restart machinery.

- **Step:** `request` (fixed)
- **Registered as:** `admin`

Most people never declare this plugin by hand — the `--admin` command line flag
builds an equivalent configuration. Declaring it explicitly is what you do when
the admin UI should live on an existing server behind a path prefix.

## Configuration

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | Must be `admin`. |
| `path` | string | `""` | URL prefix the admin UI is mounted at. A trailing `/` is stripped. |
| `authorizations` | string[] | `[]` | Base64 of `user:password`, both non-empty; anything else is rejected. **With this, `readonly_authorizations` and both lists of tokens empty, there is no authentication at all.** |
| `readonly_authorizations` | string[] | `[]` | The same, for accounts that can look and not change anything. |
| `tokens` | string[] | `[]` | API tokens, each as `name:<sha256 of the token in hex>`. |
| `readonly_tokens` | string[] | `[]` | The same, for tokens that can read and not change anything. |
| `max_age` | duration | `2d` | How long a signed token is good for, counted from the time it carries. |
| `ip_fail_limit` | int | `10` | Failed attempts per IP before that IP is blocked for 5 minutes. |
| `enable_mcp` | bool | `false` | Opt in to expose the stateless MCP Streamable HTTP endpoint at `<path>/api/mcp`. |
| `totp_secret` | string | `""` | Optional Base32 RFC 6238 TOTP secret (6 digits, 30s period, `+-1` step skew) enabling 2FA for account logins (also read from `PINGAP_ADMIN_TOTP_SECRET`). |

## Via the command line

```bash
pingap -c /opt/pingap/conf --admin=pingap:123123@127.0.0.1:3018

# or, mounted under a prefix on an existing listener
pingap -c /opt/pingap/conf --admin=pingap:123123@0.0.0.0:80/pingap
```

Equivalent environment variables: `PINGAP_ADMIN_ADDR`, `PINGAP_ADMIN_USER`,
`PINGAP_ADMIN_PASSWORD`. Prefer them where other users of the machine can
see the process list: the command line of a process is public, its
environment is not. A graceful restart keeps it that way - what came from the
environment (these three, and `PINGAP_CONF`) is inherited by the replacement
process and not written out as arguments.

The other accounts go after the address, as parameters, each as often as
there are accounts of its kind:

```bash
pingap -c /opt/pingap/conf \
  --admin="pingap:123123@127.0.0.1:3018?readonly=bob:s3cret&token=ci:5e88...d8&readonly_token=monitor:9c2b...7d&enable_mcp=true"
```

| Parameter | Is |
| --- | --- |
| `readonly` | An account that may look and not change: `user:password`, or the base64 of it. |
| `token` | An API token that may write: `name:<sha256 of the token>`. |
| `readonly_token` | An API token that may look. |
| `max_age` | How long a login holds (default `2d`). |
| `enable_mcp` | Enable the opt-in MCP endpoint (`true`/`1` enables, `false`/`0` disables; default `false`). |
| `totp_secret` | Base32 TOTP secret enabling 2FA for password logins (prefer `PINGAP_ADMIN_TOTP_SECRET` in the environment). |

They are the `readonly_authorizations`, `tokens` and `readonly_tokens` of the
plugin, described below, and are checked the same way. `PINGAP_ADMIN_ADDR`
takes them as well. In a password written here `&`, `#` and `%` are
percent-encoded (`%26`, `%23`, `%25`); everything else, a `+` included, is
taken as it is written.

The credentials are `user:password`, or the base64 of `user:password` in place
of the user. A user without a password that is not such a base64 value
(`--admin=root@127.0.0.1:3018`) is an error and the process does not start.
Characters with a meaning in a URL are percent-encoded (`p%40ss` for `p@ss`),
and the password is what they decode to.

## As a plugin

```toml
[plugins.admin]
category = "admin"
path = "/pingap"
authorizations = ["cGluZ2FwOjEyMzEyMw=="]   # pingap:123123
max_age = "1h"
ip_fail_limit = 5
enable_mcp = true

[locations.admin]
path = "/pingap"
plugins = ["admin"]
weight = 2000

[servers.main]
addr = "0.0.0.0:80"
locations = ["admin", "app"]
```

## Authentication

The API does not use HTTP Basic. Each request carries

```
Authorization: <token>:<unix-seconds>
token = hex(sha256("<user>:<password>:<unix-seconds>"))
```

`<unix-seconds>` must be no older than `max_age` by the proxy's clock, and no
more than five minutes ahead of it (or `max_age`, where that is less). The
five minutes are for two clocks that are not quite the same. With the
browser's more than that ahead of the proxy's - or the proxy's that far
behind - a login is refused whatever the password: the `401` then says so in
its body, which the login page shows, and it is not counted as a failed login,
since no credentials were compared. The time used to be allowed `max_age`
ahead as well as behind, so a token made for a time two days from now was
good for four. The token is compared in constant time, and the web UI
computes it for you after login.

There are two kinds of path under the admin prefix. `/api` and everything
below it is the API and always requires the token. Every other path is a file
of the embedded UI, served without authentication so the login screen can
load, and answered `404` when there is no such file. An API route is only
reachable under `/api`: `/configs/...` without the prefix is not routed to it.

After `ip_fail_limit` failed logins an IP is refused with `403 Forbidden, too
many failures` for 5 minutes. A failed login is a request to the API whose
`Authorization` does not check out; a request without one is answered `401`
and not counted, so a page that keeps polling after its token ran out does not
lock its user out. One refused for the time it carries, too old or ahead of
the clock, is not counted either. The lock stands in front of the API only: the files of the
UI still load, and on a server shared with an application the paths outside
the admin prefix are not affected.

## Roles, API tokens and the audit line

```toml
[plugins.admin]
category = "admin"
authorizations = ["YWxpY2U6czNjcmV0"]            # alice:s3cret - may change things
readonly_authorizations = ["Ym9iOnMzY3JldA=="]   # bob:s3cret   - may look
tokens = ["deploy:4f0a...e1"]                    # name:sha256(token)
readonly_tokens = ["monitor:9c2b...7d"]
```

- **Read-only** accounts and tokens get every `GET` of the API and none of
  what changes something: `POST` and `DELETE` under `/configs` (an import
  included), `POST /restart`, `POST /cache/purge`, and `POST /traffic/clear` are answered
  `403 Forbidden, this account is read-only`. Secret fields, credentials, private keys/certificates, and
  resolved `$ENV:`/`$FILE:` reference values returned across `/api/configs*`,
  `/api/config-history*`, and `/api/configs/snapshots` are masked as `crc32:`
  checksums for read-only accounts and tokens while writable accounts continue
  to see raw values. The pages leave out what such an account can not do -
  saving, removing, creating, importing, restoring a version, restarting - and
  say that the account is read-only. That is for the reader's sake: what such
  an account may do is decided by the API, whatever a page shows.
- A user name is in one of the two lists, and the name of a token is there
  once. With read-only accounts or tokens and none that may write, the
  plugin is refused: nobody could change anything.
- **An API token** is for what is no person at the login page - a deploy
  script, a monitor:

  ```bash
  token=$(openssl rand -hex 32)                 # give this to the script
  printf %s "$token" | shasum -a 256            # put this into the configuration
  curl -H "Authorization: Bearer $token" http://127.0.0.1:3018/api/configs/upstream
  ```

  The configuration has the digest and not the token, so reading it gives
  nobody the token; it is as hard to guess as it is long, which is why it is
  made by a tool and not thought up. Taking its entry out revokes it, with
  the reload of the plugin and without touching the passwords. A token that
  is not known is a failed login like a wrong password, counted by
  `ip_fail_limit`.
- **Two-factor authentication (TOTP):** When `totp_secret` or
  `PINGAP_ADMIN_TOTP_SECRET` is configured (`totp_enabled: true` on `/api/basic`),
  password logins must also supply either a valid signed `X-Pingap-Totp-Session`
  header / `pingap_totp` cookie or a valid 6-digit `X-Pingap-Totp` header.
  Verifying `X-Pingap-Totp` returns both `X-Pingap-Totp-Session` and
  `Set-Cookie: pingap_totp=...; HttpOnly; SameSite=Strict; Path=/`; missing or
  invalid verification responds `401` with `X-Pingap-Totp-Required: true` (wrong
  non-empty codes count toward `ip_fail_limit`). API `Bearer` tokens remain
  exempt for headless automation and MCP clients.
- **Plaintext non-loopback HTTP warning:** When an admin server listens
  without TLS on a non-loopback address (`0.0.0.0`, `::`, LAN/public IP,
  excluding Unix sockets), Pingap logs a startup `warn` and exposes
  `admin_insecure_http: true` on `/api/basic`.
- **Every change leaves a line** in the application log, also one that was
  refused:

  ```text
  INFO main::admin: admin audit user="alice" ip="10.0.0.7" method="POST" path="/configs/upstream/api" status=204
  INFO main::admin: admin audit user="token:monitor" ip="10.0.0.9" method="POST" path="/restart" status=403
  ```

  `user` is the account, `token:<name>` for a token, and `anonymous` on an
  admin without credentials; `ip` is the address logins are counted by. What
  was changed is in what the reload writes - the log line `current config
  diff from hot reload config` and the `diff_config` notification of the
  webhook - which has the difference with credentials masked.
- **The pages and the answers of the API** carry `X-Frame-Options: DENY` and
  `Content-Security-Policy: frame-ancestors 'none'` (no other site can show
  them in a frame and turn a click there into one here),
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. An
  error that is answered by the server's own error page - a request to
  `/api/aes` or `/api/config-history` that does not parse - has them not.
- The `--admin` flag takes one account that may write, and the other three
  kinds as parameters after the address (see above).
- **History.** With `enable_history=true` on the configuration (see
  [pingap-config](../../pingap-config/README.md)) the page of an entry shows
  its earlier versions, the newest first with the time each was replaced, and
  a button that saves the entry as it was then. That works for every layout
  of a file configuration and for etcd. Up to twenty versions of an entry are
  shown; one that is the same as the version after it is left out.

What is not there: a content security policy for the pages themselves beyond
the one above.

## Without credentials

`--admin=127.0.0.1:3018`, with no user and password, is a common way to run the
admin on a machine of one's own. The API then answers whatever reaches it, and
a browser on that machine reaches it for every page its user has open. Two
kinds of request are refused with `403`, and a warning at startup says that the
admin has no credentials:

- **A write from another site.** A page elsewhere can send a `POST` it is not
  allowed to read the answer of (a form, or `fetch` in `no-cors` mode), which
  is all that storing a configuration or asking for a restart takes. A request
  other than `GET`/`HEAD` is refused when the browser marks it as coming from
  another origin: `Sec-Fetch-Site` is anything but `same-origin` or `none`, or,
  where the browser does not send that header (plain http to anything but
  localhost), its `Origin` is not the `Host` the request was sent to. A client
  that sends neither header, such as `curl`, is not a browser and is served.
- **A name that is not this machine's.** A page under a name that its owner
  then points at `127.0.0.1` (DNS rebinding) is, to the browser, the admin's
  own page, and could read the configuration with its private keys. On a
  connection that came in on a loopback address the `Host` has to be an IP
  address, `localhost`, or a name under `.localhost`; any other name is
  refused for the whole API. The files of the UI are still served.

Neither applies once credentials are set: the token every request needs is a
header a page of another site cannot add, and a secret a rebound page does not
have. That is also the way out when a credential-less admin on loopback really
is reached under a name (a reverse proxy on the same machine that passes the
`Host` on, an entry in `/etc/hosts`): set a user and a password.

What this does not cover is an admin without credentials on an address of the
network. It is reached by whatever name that network gives it, so the name
cannot be checked, and anyone who can connect can use it. That includes an
admin in a container whose port is published on the host's `127.0.0.1`: inside
the container the connection arrives on the container's own address, not on
loopback, so the name check does not apply there. Set credentials.

## API

All routes are relative to `<path>/api`.

A request body is read up to 8 MiB; a larger one is answered `413`.

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/configs/{category}` | Read configuration for a category (when `{category}` is `toml`, or `/configs`, includes per-entry SHA-256 `digests`) |
| `GET` | `/configs/{category}/{name}` | Read a single configuration entry with its `ETag` (`404` when missing) |
| `POST` | `/configs/{category}/{name}` | Create or update one entry (returns new `ETag`). Accepts optional `If-Match` / `If-None-Match: *` for **Entry Digest** optimistic concurrency (`409 Conflict` with latest entry on mismatch). Pass `?dry_run=1` (or `true`) to validate without saving and return `{ valid, updated_categories, diff, restart_required, left_for_restart, restart_unsupported }` |
| `POST` | `/configs/import` | Import a whole configuration (TOML, HCL, or KDL). Pass `?dry_run=1` (or `true`) to validate and return the diff preview without saving |
| `POST` | `/configs/diff` | Validate a candidate configuration (TOML, HCL, or KDL) without saving and return `{ valid, updated_categories, diff, restart_required, left_for_restart, restart_unsupported }` |
| `GET` | `/configs/snapshots` | List up to 20 recent in-memory full-config snapshots (`{ snapshots: [{ id, created_at, source, remark, hash, lines, toml }] }`); secrets in `toml` are masked as `crc32:` for read-only accounts and tokens |
| `POST` | `/configs/snapshots` | Manually capture an in-memory snapshot of the current stored configuration (optional JSON body `{ remark }`) |
| `POST` | `/configs/quick-site` | Atomically create a full site (upstream, location, optional TLS cert/plugins, server binding) |
| `POST` | `/configs/apply-plugin-preset` | Atomically create/reuse preset plugins, optionally save a reusable `plugin_preset` template in `storages`, and prepend/append plugins to target locations |
| `DELETE` | `/configs/{category}/{name}` | Delete one entry (accepts optional `If-Match` / `If-None-Match: *`, returning `409 Conflict` on mismatch) |
| `GET` | `/config-history/{category}/{name}` | Previous versions, when the storage backend supports history |
| `GET` | `/basic` | Process info, enabled features (includes the TLS backend name `openssl` / `rustls`), supported plugins, upstream health, `mcp_enabled`, `totp_enabled`, `admin_insecure_http`, and `restart_unsupported`: why this process cannot be restarted from here (`container`, `foreground`, `platform`), empty where it can |
| `GET` | `/portal` | Service portal cards for `portal_show = true` locations (pass `?include_all=1` to include all locations) with derived health status, backend counts, and 1h availability |
| `POST` | `/notifications/test` | Send a live test webhook using optional payload overrides merged over stored `basic` webhook settings before `$ENV:`/`$FILE:` resolution (read-write only; empty overrides clear stored optional fields; returns `200 {"ok": true}`, `400`, or `502`) |
| `POST` | `/logout` | Clear the `pingap_totp` cookie (`204`, emitting expiry headers for the mounted admin sub-path and `/`) |
| `GET` | `/debug/requests` | Query buffered live tail requests (`host`, `status`, `path_prefix`, `location`, `method`, `limit`, `sample_rate`, `lease_secs`; read-only credentials mask secret query params and cannot modify `sample_rate`) |
| `GET` | `/debug/requests/stream` | Server-Sent Events (`text/event-stream`) live tail stream with downstream compression disabled, subscriber cap enforcement (`429`), 15s keepalives, read-only secret query masking, and immediate client disconnect cleanup |
| `GET` | `/bans` | List currently active automatic and manual IP bans |
| `POST` | `/bans` | Manually ban an IP (`{ ip, duration_secs?, reason? }`, read-write only; triggers `auto_ban` webhook) |
| `DELETE` | `/bans/{ip}` | Unban a URL-encoded IP address (read-write only) |
| `GET` / `POST` | `/backup` | Export a full `pingap-backup-v1` bundle (`$ENV:`/`$FILE:` preserved, ACME `.toml` files, local CA files, traffic snapshot), optionally passphrase-encrypted into `pingap-backup-encrypted-v1` (`POST` `{ passphrase? }`; read-write only — read-only receives `403`) |
| `POST` | `/restore` | Validate (including full `validate_stored`), preview (`?dry_run=1`, returning `items_removed` and `local_ca_files_count`), or apply a backup bundle before writing ACME/local CA files atomically, recording a `before_restore` snapshot, and hot reloading (`{ backup, passphrase? }`, read-write only) |
| `GET` | `/cache/status` | Active memory/disk cache backend status (capacity, disk size, phase hit/miss/stale/revalidated/expired/bypass counters, hit rate, meta-index size, and mounted `cache` plugins/locations) |
| `POST` | `/cache/lookup` | Side-effect-free inspection of cached metadata (`headers`, status, freshness/TTL, `Cache-Tag`, body byte size, storage tier, and slice manifest) by URL or key (accepts optional `plugin`/`location` context; redacts sensitive headers for read-only accounts) |
| `POST` | `/cache/purge` | Purge cached HTTP responses by `url` (exact, coding/Vary variants, slices, or `/*` prefix), `key`, `tag`, `namespace`, or `clear_all: true` (with optional `plugin`/`location` context) and broadcast cluster invalidation |
| `GET` | `/traffic` | Read multi-window in-memory & locally persisted traffic analytics (`?window=15m\|1h\|24h\|7d`, default `15m`): `enabled`, `memory_bytes`, `persistence_enabled`, `persisted_path`, `requests`, status counts, `rx_bytes`/`tx_bytes`, latency stats, `hosts` / `locations` / `upstreams` breakdowns, L4 `streams` summaries, and `cache_memory_evictions` |
| `POST` | `/traffic/clear` | Clear all in-memory traffic buckets and delete persisted traffic snapshot files (read-write credentials only) |
| `GET` | `/certificates` | Loaded certificates by name: `domains`, `acme`, `not_after`, `not_before`, `issuer`, `issuer_cn`, `is_ca`, `ocsp_stapling`, `ocsp_stapled`, `chain_count`, and `renewal_days`. Not the certificates themselves, nor their keys: both used to be in the response, the key read from its file where the configuration only names one. |
| `GET` | `/certificates/local-ca` | Return the public Pingap local Root CA certificate PEM and OS trust instructions (`{ pem, instructions }`, initializing the CA if missing without exposing `rootCA-key.pem`; allowed for both read-only and read-write credentials) |
| `POST` | `/aes` | AES encrypt/decrypt helper used by the UI for secrets |
| `POST` | `/convert-config` | Converts an Nginx config or Caddyfile (`{ format, content, files? }`) into Pingap TOML and returns `{ toml, warnings }` for preview before importing; optional `files` map resolves `include` / `import` and `.htpasswd` references in-memory |
| `POST` | `/debug/route-match` | Simulates route selection (`normalize_path`, `HostIndex`, condition headers/query/cookies, `rewrite`) without side effects and returns the matched location, plugin chain, and all evaluated candidates |
| `GET` | `/debug/events` | Reads recent in-memory diagnostic events from per-kind isolated 200-entry rings (`kind=5xx`, `slow`, `stream_error`, `dry_run`, `reload_fail`, `limit=1..200`) |
| `POST` | `/mcp` | Stateless MCP Streamable HTTP endpoint (JSON-RPC 2.0, `protocolVersion: "2025-03-26"`). Opt-in via `enable_mcp = true` (returns `404` when disabled, `405` with `Allow: POST` for other methods) |
| `POST` | `/restart` | Trigger a graceful restart. Answered `400` with the reason where none can be made: pingap in the foreground or as the first process of a container, anywhere but on Linux, a new listen address that cannot be bound, a replacement that does not come up |

`/basic` describes the process: its `user`, `group` and `config_hash` are
those of the configuration it is running, not of what is stored, and the UI,
which asks for it every few seconds, reads nothing from the storage. A control
panel node runs no configuration: there `user` and `group` are read from the
storage on each request, and `config_hash` is that of an empty configuration.

`{category}` is one of `basic`, `server`, `stream`, `location`, `upstream`, `plugin`,
`certificate`, `storage`. A `POST` to any other category is answered `400`
(`pingap`, the name the UI posts the basic config under, is accepted as
`basic`).

### Per-entry optimistic concurrency (`Entry Digest`)

- `GET /api/configs` (and `/api/configs/full`) includes a `digests` map keyed by
  category and entry name (SHA-256 hex of the canonical TOML entry; computed over
  masked secrets for read-only accounts/tokens). `GET /api/configs/{category}/{name}`
  returns that digest in its `ETag` response header, and successful `POST`
  saves return the updated `ETag`.
- **Backward-compatible enforcement:** Custom scripts that omit `If-Match` /
  `If-None-Match` continue to write unconditionally. Clients that send `If-Match`
  (strong/weak `ETag`, comma-separated list, or `*`) or `If-None-Match: *` on
  `POST` or `DELETE` are checked against that single entry's current digest —
  edits to other items never conflict.
- On mismatch (or when the backend etcd revision changed between read and CAS
  commit), the API returns `409 Conflict` with the current `ETag` and a JSON body
  `{ code: "conflict", message, category, name, expected_digest, current_digest, current_config }`.
  The Web Admin UI automatically sends `If-Match` / `If-None-Match: *` and opens
  a conflict resolution dialog offering **Reload Latest** or **Force Overwrite /
  Force Remove**.

### What a write is checked against

A `POST` is refused with `400` when the configuration it would leave in the
storage is one that `pingap -t` rejects. That is more than the entry on its
own: the references between entries (a location's upstream and plugins, a
server's locations), and whatever only building an entry finds — a path or
host regex that does not compile, a plugin option of the wrong type, a private
key that is not the certificate's. `POST /configs/import` is checked the same
way and has to be a valid configuration as a whole; an import that is empty, or
has a top level section pingap does not know (`[upstream.x]` for
`[upstreams.x]`), is refused, since it would replace what is stored with
nothing.

The check builds upstreams, locations, plugins and certificates the way a
start does, but nothing of it reaches the running proxy: in particular a
`cache` plugin is checked without creating its directory or touching the cache
backends in use. It runs off the worker threads, since it may resolve host
names and read files.

Two things follow from "the configuration it would leave":

- An entry has to exist before another one refers to it: create the upstream,
  then the location that names it.
- When the stored configuration is already invalid (edited by hand, or written
  by an older version), changes are accepted as long as the entry itself
  parses, so it can be repaired through the admin one entry at a time. The
  full check applies again from the moment the configuration is valid.

A `DELETE` is refused while another stored entry refers to the one being
removed: an upstream named by a location, stream or a `traffic_splitting` plugin, a
location listed by a server, a plugin listed by a location, a storage named in
an `includes`. The check reads the storage, not the configuration the process
is running, so it holds on a control-panel node and on a node started without
`--autoreload` as well.

```bash
TS=$(date +%s)
TOKEN=$(printf 'pingap:123123:%s' "$TS" | shasum -a 256 | cut -d' ' -f1)
curl -H "Authorization: $TOKEN:$TS" http://127.0.0.1:3018/api/basic
```

## MCP Server

When `enable_mcp = true` (or `--admin ...?enable_mcp=true`), Pingap exposes a stateless MCP Streamable HTTP endpoint (`protocolVersion: "2025-03-26"`, JSON-RPC 2.0) at `POST <path>/api/mcp`. By default `enable_mcp` is `false` and requests to `/api/mcp` return `404`. Non-`POST` requests when enabled return `405 Method Not Allowed` with `Allow: POST`.

The endpoint shares the exact authentication, IP failure limiting, credential-less cross-origin protections, 8 MiB request-body limit, validation, snapshot recording, secret masking, and audit logging of the Admin REST API.

### Client configuration

Configure a read-only (`readonly_tokens`) or read-write (`tokens`) Bearer API token in the admin plugin, then point your MCP client at `<path>/api/mcp`:

```json
{
  "mcpServers": {
    "pingap": {
      "url": "http://127.0.0.1:3018/api/mcp",
      "headers": {
        "Authorization": "Bearer <your-api-token>"
      }
    }
  }
}
```

### Tools and resources

- **Read-only tools (14, available to both read-only and read-write credentials):**
  `get_basic`, `get_config` (accepts optional `name` for single-entry inspection with its `digest` and `include_digests: true` for category digests), `get_traffic` (accepts optional `window`: `'15m'`, `'1h'`, `'24h'`, or `'7d'`), `list_certificates`, `get_recent_events` (filters `all`, `5xx`, `slow`, `stream_error`, `dry_run`, or `reload_fail` across per-kind isolated 200-entry rings), `get_recent_requests` (queries buffered live tail requests with `host`, `status`, `path_prefix`, `location`, `method`, `limit`, and optional `lease_secs` `0..=30`, defaulting to `15`; masks secret query params for read-only credentials), `list_banned_ips` (lists active IP bans from the in-memory store), `simulate_route_match`, `convert_config`, `list_snapshots`, `get_config_history`, `get_upstreams_status` (matches `GET /api/upstreams/status` with per-upstream healthy/total counts, per-backend health, circuit-breaker state, and sliding-window request/failure stats), `get_cache_status` (matches `GET /api/cache/status`), `lookup_cache` (matches `POST /api/cache/lookup` for side-effect-free metadata inspection).
- **Write-scoped tools (9, read-write credentials only):**
  `preview_config_diff`, `upsert_config` (accepts optional `expected_digest`: digest hex/`ETag`, `""` create-only, or `"*"` existing-only; returns `{ saved, category, name, digest }` or structured conflict payload on mismatch), `delete_config` (accepts optional `expected_digest`), `quick_site`, `apply_plugin_preset`, `create_snapshot` (captures a manual persisted snapshot with optional `remark`), `restore_snapshot`, `purge_cache` (matches `POST /api/cache/purge` to purge by `url`, `key`, `tag`, `namespace`, or `clear_all` with optional `plugin`/`location` context and cluster broadcast), `clear_traffic` (matches `POST /api/traffic/clear` to wipe in-memory buckets and delete persisted snapshots).
- **Resources & templates:**
  - `pingap://basic` (`application/json`)
  - `pingap://config/full` (`application/toml`, secrets masked as `crc32:` for read-only credentials)
  - `pingap://traffic` (`application/json`)
  - `pingap://certificates` (`application/json`)
  - `pingap://schema/{category}` (`application/json`, sorted known field keys for `basic`, `server`, `stream`, `location`, `upstream`, `certificate`, `storage`)

### Read-only and safety guarantees

- **Read-only filtering and masking:** When authenticated with `readonly_authorizations` or `readonly_tokens`, `tools/list` returns only the 14 read-only tools, all secret fields and resolved `$ENV:`/`$FILE:` values returned by `get_config`, `get_config_history`, `list_snapshots`, and `pingap://config/full` are masked as `crc32:` checksums, and any call to a write-scoped tool is refused and recorded with status `403` in the admin audit log.
- **`admin` plugins are protected:** MCP cannot create, modify, overwrite, target, or delete any plugin with `category = "admin"` across `upsert_config`, `delete_config`, `quick_site`, `apply_plugin_preset`, or `restore_snapshot` (snapshot restores require the set of `admin` plugins in the snapshot to match the stored configuration byte-for-byte). Refused attempts are audited with status `403`.
- **Server restarts are not exposed:** No restart tool is registered or accepted via MCP (`restart_server` returns a JSON-RPC error). Changes requiring a listener or thread restart (`restart_required = true` from `preview_config_diff` / `dry_run: true`) must still be applied through the Web Admin UI or `POST /api/restart`.

## Two-factor authentication (TOTP) and plaintext warnings

- When `totp_secret` (or `PINGAP_ADMIN_TOTP_SECRET`) is set alongside password accounts (`authorizations` or `readonly_authorizations`), `/api/basic` reports `totp_enabled: true`. Token-only deployments report `totp_enabled: false`.
- Account logins require either an HMAC-signed session tied to `(username, password_hash, expiry)` (`X-Pingap-Totp-Session` or `pingap_totp` `HttpOnly` cookie, scoped to `<path>` and `; Secure` under TLS) or a fresh 6-digit `X-Pingap-Totp` code. Valid codes are one-time use within a 90s replay window; interactive logins (`X-Pingap-Totp-Interactive: true`) reject cached session reuse and require a current 6-digit code. Password rotation invalidates prior sessions, `POST /api/logout` clears `pingap_totp`, invalid non-empty codes count against `ip_fail_limit`, and `Authorization: Bearer ...` API tokens remain exempt.
- When an admin listener is bound to a non-loopback address (`0.0.0.0`, `::`, LAN/public IP, excluding Unix sockets) over plaintext HTTP, Pingap logs a `warn` message at startup and exposes `admin_insecure_http: true` in `/api/basic`.

## Control-panel mode

`pingap --cp --admin=user:pass@127.0.0.1:3018` runs only the admin node: it
manages configuration in the shared backend (typically etcd) without proxying
traffic itself. Data-plane instances watch the same backend and hot reload.

A control-panel node checks a write against the references between entries and
the location patterns only. Upstreams, plugins and certificates are not built
there, and which plugin categories its own build has is not held against the
configuration: building reads files (`ca`, a certificate given as a path) that
belong to the machines the configuration is for. When the stored configuration
names files that are not on the control-panel node at all, it does not pass
there as a whole, and writes are then only checked entry by entry.

One setting of what it stores does apply to the control-panel node itself:
`basic.trusted_proxies`. Failed logins are counted by the address of the
client, and behind an ingress that is the address of the ingress unless it is
named there: the failed logins of anyone then count against everyone, and ten
of them in five minutes lock every administrator out. The node reads the
setting when it starts, every minute after that, and when the basic settings
are changed through it.

It is the list the data plane goes by, and it means the same here as there:
whoever connects from one of its addresses is believed about the client it
speaks for. A client inside a range that is listed - a pod in a subnet named
as a whole - that reaches the admin port directly can so choose the address
its failed logins are counted under, a new one for every guess or that of an
administrator it wants locked out. List the addresses of the proxies, not the
networks they are in, and do not let anything else in those ranges reach the
control-panel node.

## Usage notes

- **An empty `authorizations` disables authentication.** Never expose such an
  instance beyond localhost; see [Without credentials](#without-credentials)
  for what is and is not refused there.
- The API can change certificates, upstreams and servers and can restart the
  process. Bind it to a private interface, or put
  [`ip_restriction`](ip_restriction.md) in front of the admin location.
- Configuration written through the API goes to whatever backend `-c` points at.
  A proxy started with `--upstream` alone (the config-file-less quick start) runs
  on in-memory storage and the UI cannot persist edits unless `--save-conf <path>`
  was passed to persist and back it with file or etcd storage.
- `POST /api/configs/quick-site` (used by the **Quick Site** wizard in the Web
  Admin Dashboard and Servers page) atomically validates and creates an upstream,
  location, optional TLS certificate, optional compression/security-header
  plugins, and server binding in a single request.
- The token embeds a timestamp but not the request; it is a bearer credential.
  Serve the admin UI over TLS.
- `/configs/{category}/{name}` and `/config-history/{category}/{name}` both
  require the name segment; omitting it returns an error rather than a result.
