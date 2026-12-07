# credential_pool

Weighted upstream API key pool with automatic cooldown and per-attempt retry.

`credential_pool` rotates a pool of upstream API keys across requests (`round_robin` or `random` weighted selection), injects the chosen key only onto the outbound upstream request (`header` or `query`) so downstream access logs and cache keys stay credential-free, places keys that fail with rate-limit or auth status codes (`429`, `401`, `403` by default) into a temporary cooldown, and transparently retries failed attempts—including buffered `POST` LLM requests—using another healthy credential without marking a healthy backend host down.

- **Step:** `request` (default) or `proxy_upstream` — configurable
- **Registered as:** `credential_pool`

## Configuration

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | Must be `credential_pool`. |
| `credentials` | list&lt;string&gt; | — | **Required.** Non-empty list of secrets, optionally with a trailing whitespace-separated integer weight (`>= 1`), e.g. `"$ENV:OPENAI_KEY_1 3"`, `"$ENV:OPENAI_KEY_2 1"`. Masked as `crc32:` in diffs and read-only Admin/MCP views. |
| `mode` | string | `round_robin` | Weighted selection order over healthy credentials: `round_robin` or `random`. |
| `target` | string | `header` | Injection target on outbound upstream requests: `header` or `query`. |
| `header` | string | `Authorization` | Header name when `target = "header"`. Ignored with a warning when `target = "query"`. |
| `prefix` | string | `"Bearer "` for `Authorization`, `""` otherwise | String prepended to the credential in `header` mode. Set `prefix = ""` explicitly to send a raw token in `Authorization`. Ignored with a warning when `target = "query"`. |
| `query_param` | string | — | Query parameter name when `target = "query"` (e.g. `key` for Gemini). **Required** when `target = "query"`. |
| `cooldown` | duration | `30s` | How long a rejected key is skipped before becoming eligible again (`0s` disables cooldown while preserving retry). |
| `cooldown_status_codes` | string / list&lt;string&gt; | `["429", "401", "403"]` | Upstream `400..599` HTTP status codes that cool down the active key and retry another healthy credential. |
| `step` | string | `request` | `request` or `proxy_upstream` (`proxy_upstream` skips rotation on cache hits). |

## Retry & Secret Handling Notes

- **Non-idempotent `POST` retry**: Standard upstream status retries (`location.retry_status_codes`) only retry idempotent methods (`GET`, `HEAD`, etc.). When `credential_pool` triggers a credential switch and Pingora's `64 KiB` retry body buffer has not overflowed, Pingap replays `POST` LLM requests (such as `/v1/chat/completions`) cleanly with the next healthy credential and skips penalizing the backend IP/host.
- **Retry budget**: Shares `location.max_retries` (defaults to `1` retry when unset) and `location.max_retry_window`.
- **Fallback if every key is cooling down**: Picks the candidate whose cooldown expires soonest so traffic keeps flowing instead of failing closed unnecessarily.

## Examples

OpenAI / Anthropic header rotation with weights and cooldown:

```toml
[plugins.openai_keys]
category = "credential_pool"
credentials = [
  "$ENV:OPENAI_KEY_PRIMARY 3",
  "$ENV:OPENAI_KEY_BACKUP 1",
]
mode = "round_robin"
target = "header"
header = "Authorization"
prefix = "Bearer "
cooldown = "30s"
cooldown_status_codes = ["429", "401", "403"]
```

Google Gemini API key query injection:

```toml
[plugins.gemini_keys]
category = "credential_pool"
credentials = ["$ENV:GEMINI_KEY_1", "$ENV:GEMINI_KEY_2"]
target = "query"
query_param = "key"
cooldown = "60s"
```
