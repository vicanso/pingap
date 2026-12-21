# credential_pool

支持加权轮换、失败冷却与自动切 Key 重试的上游 API 凭据池插件。

`credential_pool` 维护一组上游 API 密钥，在请求转发至上游时按权重（`round_robin` 或 `random`）自动注入 `header` 或 `query` 参数（仅作用在发往上游的请求上，不污染下游访问日志与缓存键）；当某把密钥触发上游限流或鉴权拒绝状态码（默认 `429`、`401`、`403`）时立即将其置入短暂冷却期，并自动换用下一把健康密钥发起重试（包括位于 Pingora `64 KiB` 重试缓冲内的 `POST` 大模型对话请求），同时不会把健康的后端节点 IP 误记为失败。

- **步骤：** `request`（默认）或 `proxy_upstream` — 可配置
- **注册名：** `credential_pool`

## 配置

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | 必须为 `credential_pool`。 |
| `credentials` | list&lt;string&gt; | — | **必填。**非空密钥列表，支持在末尾附加空格与正整数权重（`>= 1`），例如 `"$ENV:OPENAI_KEY_1 3"`、`"$ENV:OPENAI_KEY_2 1"`。配置差异、重载日志与只读 Admin/MCP 视图中均会自动遮蔽为 `crc32:` 校验和。 |
| `mode` | string | `round_robin` | 在健康凭据间按权重选择的算法：`round_robin`（默认）或 `random`。 |
| `target` | string | `header` | 注入上游请求的位置：`header`（默认）或 `query`。 |
| `header` | string | `Authorization` | 当 `target = "header"` 时的请求头名称；`target = "query"` 时填写会告警并忽略。 |
| `prefix` | string | `Authorization` 时为 `"Bearer "`，否则为 `""` | `header` 模式下拼接在密钥前的字符串；若要在 `Authorization` 中发送裸密钥可显式设为空串 `""`。`target = "query"` 时告警并忽略。 |
| `query_param` | string | — | 当 `target = "query"` 时的查询参数名（如 Gemini 使用的 `key`）。`target = "query"` 时**必填**。 |
| `cooldown` | duration | `30s` | 触发冷却的状态码命中的密钥在多长时间内暂停参与分配（设为 `0s` 关闭冷却但仍保留切 Key 重试能力）。 |
| `cooldown_status_codes` | string / list&lt;string&gt; | `["429", "401", "403"]` | 触发当前密钥冷却与换 Key 重试的 HTTP `400..599` 状态码。 |
| `upstreams` | list&lt;string&gt; | `[]`（所有 upstream） | 可选的生效 upstream 名称列表。非空时，发往其他 upstream（例如 location 的 `fallback_upstream` 或 `traffic_splitting` 目标）的请求会跳过凭据注入且不会触发该凭据池的密钥冷却。留空或未配置则对所有 upstream 生效。 |
| `step` | string | `request` | `request` 或 `proxy_upstream`（设为 `proxy_upstream` 可在缓存命中时跳过轮换）。 |

## 重试与安全说明

- **故障转移与流量切分时的上游隔离**：当同一 location 配置了 `fallback_upstream` 或 `traffic_splitting` 时，建议设置 `upstreams` 将凭据池限定在对应的主/备上游名称上，避免主上游 API 密钥泄漏到备用或灰度上游，也不会因其他上游返回 `429`/`401`/`403` 而误冷却本池密钥。同一 location 可挂载多个分别配置不同 `upstreams` 的 `credential_pool` 插件以按上游隔离密钥池。
- **非幂等 `POST` 请求重试**：`location.retry_status_codes` 仅允许对幂等方法（`GET`、`HEAD` 等）重试；而 `credential_pool` 在未超出 Pingora `64 KiB` 请求体重试缓冲上限时，允许对大模型常见的 `POST` 请求自动换用下一把健康密钥重放请求体，且不会因为密钥 429/401/403 而惩罚健康的后端节点 IP。
- **重试预算**：复用所在 location 的 `max_retries`（未配置时默认至少允许 1 次重试）与 `max_retry_window` 限制。
- **全池冷却兜底**：若当前所有未尝试密钥均处于冷却中，优先选择最早结束冷却的密钥，避免无谓的拒绝服务。
- **健康度指标与全池耗尽告警**：每个活跃凭据池会通过快照注册表暴露 `pingap_credential_pool_keys{pool="<名称>", state="healthy|cooled"}` Prometheus 指标（随配置删除自动清理）；当某次冷却状态变更导致池内健康密钥降至 `0` 时，会输出 `warn!` 日志并按冷却窗口节流记录一条 `5xx` 诊断事件（`RecentEventKind::Status5xx`），防止告警风暴。

## 示例

限定作用于主上游的 OpenAI / Anthropic 请求头轮换与冷却重试：

```toml
[plugins.openai_keys]
category = "credential_pool"
upstreams = ["openai_primary"]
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

Google Gemini 通过查询参数轮换注入 API Key：

```toml
[plugins.gemini_keys]
category = "credential_pool"
credentials = ["$ENV:GEMINI_KEY_1", "$ENV:GEMINI_KEY_2"]
target = "query"
query_param = "key"
cooldown = "60s"
```
