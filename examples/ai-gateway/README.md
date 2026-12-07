# AI / LLM SSE Streaming Gateway

Configuration template tailored for OpenAI-, Anthropic-, and Gemini-compatible LLM APIs and Server-Sent Events (SSE) streams.

## Highlights

- **Unbuffered SSE streaming** ([locations.toml](./locations.toml)): Response compression is intentionally omitted on `/v1/` so token chunks (`text/event-stream`) stream straight to clients without compressor buffering.
- **Per-tenant LLM token quota & telemetry** ([plugins.toml](./plugins.toml)): `ai_token_quota` (`category = "token_quota"`) enforces a sliding-window token budget (`100k` tokens/min per `x-api-key`) via post-debit accounting while inspecting chunks in place with zero response buffering (OpenAI Chat/Responses, Anthropic `message_start`/`message_delta`, and Gemini `usageMetadata`; set `max = 0` for telemetry-only mode).
- **Weighted credential rotation with automatic cooldown retry** ([plugins.toml](./plugins.toml)): `ai_credential_pool` (`category = "credential_pool"`) rotates weighted upstream API keys (`sk-primary-placeholder 3`, `sk-secondary-placeholder 1`), places keys rejected with `429`/`401`/`403` into a `30s` cooldown, and automatically retries buffered `POST` requests with another healthy key without penalizing healthy backend hosts (use `"$ENV:OPENAI_API_KEY_1 3"` in production).
- **TTFT & token observability** ([servers.toml](./servers.toml)): Access logs record `{:upstream_first_body_time}` (Time-To-First-Token / first body chunk latency in ms), `{:llm_prompt_tokens}`, `{:llm_completion_tokens}`, `{:llm_total_tokens}`, `{:upstream_response_time}`, and `{:upstream_name}`.
- **429 / 5xx circuit breaking & fallback failover** ([upstreams.toml](./upstreams.toml)): `openai_primary` enables backend stats (`backend_failure_status_code = "429,500,502,503,504"` and `circuit_break_max_consecutive_failures = 3` for `30s`), plus `5m` read timeout for slow reasoning streams.
- **High-cardinality per-API-key request rate limiting** ([plugins.toml](./plugins.toml)): `ai_rate_limit` uses `mode = "exact"` (`max_keys = 50000`, `tag = "header"`, `key = "x-api-key"`) to enforce per-key request-per-minute quotas without hash collisions.

## Run

```bash
cargo run -- -c=examples/ai-gateway --admin=127.0.0.1:3018 --autoreload
```
