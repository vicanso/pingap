# token_quota

Sliding-window LLM token budget and zero-buffering usage telemetry plugin.

Before forwarding a request, `token_quota` checks the key's accumulated token consumption in the current sliding window (`pre-flight check`). While streaming the response body downstream chunk-by-chunk without buffering (`0 ms` added TTFT), it extracts prompt, completion, and total token counts across OpenAI Chat Completions, OpenAI Responses, Anthropic Messages, and Google Gemini payloads, populates `{:llm_prompt_tokens}` / `{:llm_completion_tokens}` / `{:llm_total_tokens}` access log fields (and OpenTelemetry `gen_ai.usage.*` attributes under `tracing`), and debits the actual tokens at completion (`post-debit`).

- **Step:** `request` (default) or `proxy_upstream` — configurable
- **Registered as:** `token_quota`

## Configuration

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | Must be `token_quota`. |
| `tag` | string | `ip` | `ip`, `header`, `cookie`, or `query`. `ip` uses the verified client address (`basic.trusted_proxies` when configured). |
| `key` | string | — | Name of the header, cookie, or query parameter. **Required** for `tag = "header"`, `"cookie"`, and `"query"`; ignored for `tag = "ip"` with a config warning. |
| `max` | int | — | **Required.** Maximum tokens allowed per sliding `interval`. Set `0` for **telemetry-only mode** (never rejects by quota, still extracts tokens for logs and OTel). Negative values fail validation. |
| `interval` | duration | `1m` | Sliding window duration, at least `1ms`. |
| `max_keys` | int | `100000` | Maximum distinct tenant keys held in the bounded `TinyUFO` exact counter (`>= 1`). |
| `cluster_sync` | bool | `false` | Asynchronously synchronize post-debit token deltas across Pingap nodes via `etcd://` (`max > 0` only; warned and ignored when `max = 0`). |
| `sync_interval` | duration | `1s` | Flush interval for `cluster_sync = true`, at least `100ms`. Warned about and ignored unless `cluster_sync = true`. |
| `step` | string | `request` | `request` or `proxy_upstream`. |
| `headers` | bool | `false` | Emit `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` when `max > 0`. |
| `status` | int | `429` | HTTP status code returned when the token budget is exhausted (`400..599`). |
| `message` | string | — | Custom response body when exceeded, replacing `Plugin token_quota, exceed limit <value>/<max>`. |
| `missing_key` | string | `pass` | `pass` lets requests without the key through uncounted; `reject` responds with `400 Bad Request`. |
| `dry_run` | bool | `false` | Allow requests over budget through, log a warning / `dry_run` event, and skip post-debit accounting. |
| `ensure_stream_usage` | bool | `false` | Opt-in: for non-chunked `POST` JSON requests (`<= 64 KiB`) with `"stream": true`, injects `stream_options.include_usage = true` (merging any existing `stream_options` keys) so streaming SSE responses report token usage. |
| `fallback_chars_per_token` | int | `0` | When `> 0`, counts streamed SSE `data:` payload bytes (excluding empty lines and `[DONE]`) and estimates completion tokens as `bytes.div_ceil(fallback_chars_per_token)` when an SSE stream completes or aborts (`499`) without an explicit `usage` block. `0` disables fallback estimation. |
| `prompt_weight` | float | `1.0` | Non-negative finite multiplier applied to prompt tokens during quota debiting (rounded via `round()`). Raw `LlmTokenUsage` telemetry counts stay unscaled in access logs, Prometheus (`pingap_llm_tokens_total`), 15-minute traffic snapshots, and OTel. |
| `completion_weight` | float | `1.0` | Non-negative finite multiplier applied to completion (or fallback-estimated) tokens during quota debiting (rounded via `round()`), preserving raw telemetry counts. |

## Cross-dialect usage extraction

- **No chunk buffering**: Always returns `ResponseBodyPluginResult::Unchanged` and asks upstream compression to keep `application/json` and `text/event-stream` payloads plain so response chunks stay readable without delaying SSE delivery.
- **Only `2xx` JSON & SSE responses are inspected**: Error bodies and non-JSON/SSE responses are untouched.
- **Automatic dialect support**:
  - **OpenAI Chat Completions**: `usage.prompt_tokens`, `usage.completion_tokens`, `usage.total_tokens` (both JSON and `stream_options: {"include_usage": true}` SSE).
  - **OpenAI Responses API**: `response.usage.input_tokens`, `output_tokens`, `total_tokens` (and top-level `usage`).
  - **Anthropic Messages**: merges `input_tokens` from `message_start` (`message.usage`) with `output_tokens` from `message_delta` (`usage`) across SSE events.
  - **Google Gemini**: `usageMetadata.promptTokenCount`, `candidatesTokenCount`, `totalTokenCount`.
- **Bounded memory on huge JSON**: Non-streaming JSON responses up to `256 KiB` are parsed directly; larger JSON bodies scan only a rolling `16 KiB` tail window for the trailing `usage` / `usageMetadata` object.
- **Mid-stream disconnect safety & fallback estimation**: If a client closes the stream after receiving usage metadata, the debited count is still committed once when the request context drops. When `fallback_chars_per_token > 0` and an SSE stream finishes or aborts (`499`) without an explicit `usage` payload, completion tokens are estimated from accumulated SSE `data:` payload bytes (`bytes.div_ceil(fallback_chars_per_token)`).
- **Safe `stream_options` injection (`ensure_stream_usage = true`)**: Safely inspects only `POST` `application/json` (or `+json`) requests with `Content-Length <= 64 KiB` and no `Transfer-Encoding` (never breaking streaming for large or chunked uploads), merges `stream_options.include_usage = true` when `"stream": true`, and updates `Content-Length` across retries and failovers.
- **Weighted token accounting**: Setting `prompt_weight` / `completion_weight` scales quota debits (`round(prompt * prompt_weight + completion * completion_weight)`) to reflect provider pricing tiers while keeping raw prompt/completion token telemetry intact across access logs, Prometheus (`pingap_llm_tokens_total`), 15-minute traffic ring buckets, and OpenTelemetry.

## Telemetry-only vs cluster quota sync

- Setting `max = 0` runs in zero-interception telemetry-only mode (`cluster_sync` has no effect and triggers an unused-key warning if enabled).
- Setting `cluster_sync = true` alongside `max > 0` synchronizes post-debit token usage asynchronously over `<etcd_path>-events/cluster_quota` using hashed tenant keys, keeping request pre-flight checks strictly local in memory and degrading cleanly to standalone enforcement if `etcd` is unavailable.

## Examples

Enforce 100k tokens/min per tenant header and emit quota headers:

```toml
[plugins.tenant_tokens]
category = "token_quota"
tag = "header"
key = "x-tenant-id"
max = 100000
interval = "1m"
headers = true
```

Telemetry-only mode (record `{:llm_total_tokens}` and OTel attributes without blocking):

```toml
[plugins.llm_usage_log]
category = "token_quota"
max = 0
```
