# llm_router

Request-based LLM model routing and virtual model alias rewriting plugin.

Before selecting the upstream backend, `llm_router` extracts the requested model name from a configurable request header, a Gemini-style URI path (`/models/{model}:...`), or a JSON `POST` request body (`"model"` field), records it on `ctx.features.llm_model` (exposed to access logs via `{:llm_model}` and header templates via `$llm_model`), and overrides the target upstream according to ordered matching rules. It can also rewrite virtual model aliases in the upstream request (`rules` `= <model>`) and apply per-upstream model rewrites when failover routes to a different upstream (`fallback_models`).

- **Step:** `request` (default) or `proxy_upstream` — configurable
- **Registered as:** `llm_router`

## Configuration

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | Must be `llm_router`. |
| `step` | string | `request` | `request` or `proxy_upstream`. |
| `model_header` | string | — | Optional request header name checked first (when present and non-empty). |
| `path_model` | bool | `true` | Extract `{model}` from Gemini-style URI paths `/models/{model}:...` (or `/v1beta/models/{model}:...`) when `model_header` did not match. |
| `rules` | list of strings | `[]` | Ordered routing rules: `"<pattern> -> <upstream>"` or `"<pattern> -> <upstream> = <rewrite_model>"`. Patterns support exact match (`gpt-4o`), trailing prefix wildcard (`claude-*`), or catch-all (`*`). First match wins. |
| `fallback_models` | list of strings | `[]` | Per-upstream model rewrites formatted as `"<upstream> = <target_model>"`, applied per upstream attempt (including failovers to `fallback_upstream`). |
| `default_upstream` | string | — | Optional upstream selected when no rule matches (or when no model is extracted). When unset, the location's configured `upstream` is kept. |
| `max_body_bytes` | int | `65536` | Maximum request body bytes buffered for JSON `"model"` extraction/rewriting on non-chunked `POST` `application/json` (or `+json`) requests (`0` disables body inspection; values above `65536` are clamped to `64 KiB`). |

## Model Extraction & Rewriting Order

1. **`model_header`** (when configured and non-empty after trimming).
2. **`path_model`** (when enabled and the URI ends with `/models/{model}:{action}`).
3. **JSON body `"model"` field** on `POST` `application/json` (or `+json`) requests with `Content-Length <= min(max_body_bytes, 65536)` and no `Transfer-Encoding` (large or chunked uploads remain unbuffered).

- Access logs receive the extracted model via `{:llm_model}`, and header templates (`request_headers`, `response_headers`) can read `$llm_model`.
- Both `llm_router` and `token_quota` (`ensure_stream_usage = true`) share Pingap's buffered request body override, so they compose in either plugin order without losing `"model"` rewrites or `"stream_options": {"include_usage": true}` across retries and failovers.
- Every upstream named in `rules`, `default_upstream`, and `fallback_models` is checked by `PingapConfig::validate` (blocking missing upstreams and accidental upstream deletion).

## Examples

Route virtual model aliases across OpenAI, Anthropic, and Gemini with a fallback model rewrite:

```toml
[plugins.ai_router]
category = "llm_router"
model_header = "X-LLM-Model"
rules = [
  "smart -> openai = gpt-4o",
  "claude-* -> anthropic",
  "gemini-* -> gemini = gemini-2.5-flash",
  "* -> openai",
]
fallback_models = ["openai_backup = gpt-4o-mini"]
default_upstream = "openai"
```
