# token_quota

面向 LLM 代理的滑动窗口 Token 配额与零缓冲用量可观测性插件。

`token_quota` 在请求转发前根据键在当前滑动窗口内的已消耗 Token 数执行预检（pre-flight check）；在响应传回客户端时**完全不缓冲任何响应块**（流式 TTFT 零额外延迟），原位识别 OpenAI Chat/Responses、Anthropic Messages 与 Google Gemini 四种协议的 JSON 与 SSE 用量字段，写入访问日志（`{:llm_prompt_tokens}`、`{:llm_completion_tokens}`、`{:llm_total_tokens}`）与 OpenTelemetry `gen_ai.usage.*` 属性（启用 `tracing` feature 时），并在流结束时将真实 Token 消耗扣减进配额窗口（post-debit）。

- **步骤：** `request`（默认）或 `proxy_upstream` — 可配置
- **注册名：** `token_quota`

## 配置

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | 必须为 `token_quota`。 |
| `tag` | string | `ip` | `ip`、`header`、`cookie` 或 `query`。`ip` 使用经过 `basic.trusted_proxies` 校验后的客户端地址。 |
| `key` | string | — | 请求头、Cookie 或查询参数名。`tag` 为 `header`、`cookie` 或 `query` 时**必填**；`tag = "ip"` 时配置会告警并忽略。 |
| `max` | int | — | **必填。**每个 `interval` 滑动窗口允许消耗的最大 Token 数。设为 `0` 进入**纯观测模式**（不拦截任何请求，仅提取 Token 并输出日志/追踪属性）；负数为配置错误。 |
| `interval` | duration | `1m` | 滑动窗口长度，至少 `1ms`。 |
| `max_keys` | int | `100000` | 有界 `TinyUFO` 精确计数器追踪的最大独立租户键数（`>= 1`）。 |
| `cluster_sync` | bool | `false` | 是否通过 `etcd://` 在集群节点间异步增量同步 Token 消耗（仅在 `max > 0` 时生效；`max = 0` 时会告警并忽略）。 |
| `sync_interval` | duration | `1s` | 开启 `cluster_sync = true` 时的增量刷盘周期，至少 `100ms`；未开启时配置会告警并忽略。 |
| `step` | string | `request` | `request` 或 `proxy_upstream`。 |
| `headers` | bool | `false` | 当 `max > 0` 时在响应头返回 `X-RateLimit-Limit`、`X-RateLimit-Remaining` 和 `X-RateLimit-Reset`。 |
| `status` | int | `429` | 超出 Token 配额时返回的状态码（`400..599`）。 |
| `message` | string | — | 自定义超限响应正文，替代 `Plugin token_quota, exceed limit <value>/<max>`。 |
| `missing_key` | string | `pass` | 缺少键时的行为：`pass` 放行且不计数；`reject` 返回 `400 Bad Request`。 |
| `dry_run` | bool | `false` | 超限时仅记录警告与 `dry_run` 诊断事件并放行请求，同时不执行配额扣减。 |
| `ensure_stream_usage` | bool | `false` | 可选开关：对于非 chunked 且 `Content-Length <= 64 KiB`、包含 `"stream": true` 的 `POST` JSON 请求，自动合并注入 `stream_options.include_usage = true`（保留原有 `stream_options` 字段），使流式响应返回用量统计。 |
| `fallback_chars_per_token` | int | `0` | 大于 `0` 时开启：累计 SSE 流中 `data:` 行载荷字节数（忽略空行与 `[DONE]`），若流结束或客户端中断（`499`）时仍未收到显式 `usage` 块，则按 `bytes.div_ceil(fallback_chars_per_token)` 估算补全 Token 扣费；设为 `0` 关闭。 |
| `prompt_weight` | float | `1.0` | 扣减配额时应用于输入 Token 的非负有限倍率（四舍五入取整）。访问日志、Prometheus（`pingap_llm_tokens_total`）、15 分钟流量环形统计与 OTel 仍保留未缩放的原始用量计数。 |
| `completion_weight` | float | `1.0` | 扣减配额时应用于输出 Token（含回退估算 Token）的非负有限倍率（四舍五入取整），同时保留原始遥测计数。 |

## 多模型协议零缓冲提取

- **零额外首字延迟**：响应体插件固定返回 `ResponseBodyPluginResult::Unchanged`，并在命中流/JSON 响应时通知上游压缩模式保留明文内容。
- **仅扫描 `2xx` JSON 与 SSE 响应**：错误响应与非 JSON/SSE 响应体不会触发解析开销。
- **自动识别以下格式（无需手工配置方言）**：
  - **OpenAI Chat Completions**：JSON 与 SSE 末尾块的 `usage.prompt_tokens`、`completion_tokens`、`total_tokens`。
  - **OpenAI Responses API**：`response.usage.input_tokens`、`output_tokens`、`total_tokens`（及顶层 `usage`）。
  - **Anthropic Messages**：跨 SSE 事件合并 `message_start`（`message.usage.input_tokens`）与 `message_delta`（`usage.output_tokens`）。
  - **Google Gemini**：`usageMetadata.promptTokenCount`、`candidatesTokenCount`、`totalTokenCount`。
- **超大 JSON 常数内存**：`<= 256 KiB` 直接反序列化；超过 `256 KiB` 时仅保留末尾 `16 KiB` 滚动尾部扫描 `usage` / `usageMetadata` 对象。
- **客户端中途断连保底扣费与估算回退**：即使客户端在收到 `usage` 事件后提前断开、未触发完整 `end_of_stream`，上下文释放时也会兜底扣减一次已观测到的 Token 消耗；配置 `fallback_chars_per_token > 0` 后，若 SSE 流结束或以 `499` 中断且未返回 `usage` 块，也会按累计 SSE `data:` 字节数 `bytes.div_ceil(fallback_chars_per_token)` 保底计费。
- **安全注入 `stream_options`（`ensure_stream_usage = true`）**：仅对带明确 `Content-Length <= 64 KiB` 且非 `Transfer-Encoding` 的 `POST` JSON（`application/json` / `+json`）请求执行预读与重写，不影响大文件或分块流式上传，并在 `"stream": true` 时合并写入 `stream_options.include_usage = true`、在各次上游尝试与重试中自动更新 `Content-Length`。
- **加权配额计费**：`prompt_weight` 与 `completion_weight` 仅对限额扣减生效（`round(prompt * prompt_weight + completion * completion_weight)`），访问日志、Prometheus `pingap_llm_tokens_total`、15 分钟流量快照与 OTel 属性均保留原始输入/输出 Token 数。

## 纯观测模式与集群增量同步

- `max = 0` 进入纯观测模式（零拦截，仅采集日志与 OTel 指标）；此时启用 `cluster_sync = true` 不会生效并会输出闲置配置告警。
- 在 `max > 0` 且接入 `etcd://` 时开启 `cluster_sync = true`，各节点将在后台通过 `<etcd_path>-events/cluster_quota` 异步交换哈希后的租户 Token 增量；请求预检与响应流解析始终保持纯本地零网络阻塞，并在 `etcd` 不可用时无缝退化为单机配额。

## 示例

按请求头 `x-tenant-id` 限制每分钟 10 万 Token 并输出额度响应头：

```toml
[plugins.tenant_tokens]
category = "token_quota"
tag = "header"
key = "x-tenant-id"
max = 100000
interval = "1m"
headers = true
```

纯观测模式（只记录访问日志与 OTel 指标，不做配额拦截）：

```toml
[plugins.llm_usage_log]
category = "token_quota"
max = 0
```
