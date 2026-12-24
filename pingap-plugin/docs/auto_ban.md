# auto_ban

Automatically bans client IPs that repeatedly trigger error responses (for
example credential stuffing `401`/`403` bursts or `404` probing) or hit known
scanner paths within a configurable window.

Active bans are stored in Pingap's bounded in-memory ban store and can also be
inspected, added, or cleared via Web Admin (**Diagnostics → Banned IPs**) and
the `/api/bans` admin endpoints.

- **Step:** `request` (default) or `early_request`
- **Registered as:** `auto_ban`
- **Plugin response hook:** enabled (`handles_plugin_response() == true`), so
  error responses returned by earlier/other plugins (such as `key_auth`,
  `basic_auth`, or `jwt`) count toward `error_statuses` alongside upstream
  responses.

## Configuration

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | Must be `auto_ban`. |
| `step` | string | `request` | Lifecycle step: `request` or `early_request`. |
| `ban_duration` | duration | `15m` | How long a banned IP stays blocked (`>= 1s`). |
| `window` | duration | `1m` | Strike counting window (`>= 1s`). |
| `max_errors` | int | `20` | Number of matching error responses within `window` required to ban an IP (`>= 1`). |
| `error_statuses` | string | `401,403,404` | Comma-separated statuses (`400..=599`) and/or classes (`4xx`, `5xx`) that count as error strikes. |
| `block_paths` | string[] | — | Case-insensitive scanner path prefixes/substrings matched against both raw and normalized paths (e.g. `/.env`, `/wp-admin`, `/phpmyadmin`). |
| `block_path_threshold` | int | `1` | Number of `block_paths` hits within `window` required to ban an IP (`>= 1`). |
| `whitelist` | string[] | — | Exempt IPs and CIDR ranges (e.g. `["127.0.0.1", "10.0.0.0/8"]`). |
| `status` | int | `403` | HTTP status code returned to banned IPs (`400..=599`). |
| `message` | string | `Forbidden, IP banned` | Plain-text response body returned to banned IPs. |
| `dry_run` | bool | `false` | When `true`, lets requests through without storing bans and records throttled `DryRun` recent events instead. |

## Behaviour

1. **Request phase (`handle_request`)**:
   - Skips if `step` does not match the plugin's configured `step`.
   - Resolves the client IP and skips immediately when the IP matches `whitelist`.
   - Checks `is_ip_banned(&ip)` — when banned and `dry_run = false`, responds
     immediately with `status` and `message` (`Cache-Control: no-store`).
   - Checks `block_paths` case-insensitively against the normalized (and raw)
     request path. When matched, records a strike against `block_path_threshold`;
     once reached (`dry_run = false`), bans the IP and immediately rejects the
     request.
2. **Response phase (`handle_response`)**:
   - Inspects upstream responses and other plugins' responses (`401`, `403`,
     `404`, etc.).
   - If the status matches `error_statuses` and the client IP is not
     whitelisted, records a strike against `max_errors`. Once `max_errors` is
     reached within `window`, subsequent requests from that IP are rejected for
     `ban_duration`.

## Example

```toml
[plugins.autoBan]
category = "auto_ban"
step = "request"
ban_duration = "15m"
window = "1m"
max_errors = 20
error_statuses = "401,403,404"
block_paths = ["/.env", "/wp-admin", "/phpmyadmin"]
block_path_threshold = 1
whitelist = ["127.0.0.1", "10.0.0.0/8"]
status = 403
message = "Forbidden, IP banned"
dry_run = false

[locations.app]
upstream = "app"
plugins = ["autoBan"]
```
