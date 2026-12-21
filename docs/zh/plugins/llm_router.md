# llm_router

基于请求模型名的 LLM 智能路由与虚拟模型别名改写插件。

`llm_router` 在选择上游后端之前，按优先级从可配置请求头、Gemini 风格 URI 路径（`/models/{model}:...`）或 JSON `POST` 请求体的 `"model"` 字段中提取请求的模型名称，记录到请求上下文（供访问日志 `{:llm_model}` 与请求头模板 `$llm_model` 使用），并按顺序匹配规则切换目标 `upstream`。插件同时支持将虚拟模型别名改写为上游实际模型（`rules` 中的 `= <model>`），并在故障转移或重试切换到其他 `upstream` 时按上游维度改写模型名（`fallback_models`）。

- **步骤：** `request`（默认）或 `proxy_upstream` — 可配置
- **注册名：** `llm_router`

## 配置

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | 必须为 `llm_router`。 |
| `step` | string | `request` | `request` 或 `proxy_upstream`。 |
| `model_header` | string | — | 可选请求头名称；当该请求头存在且去空白后非空时最优先提取。 |
| `path_model` | bool | `true` | 当请求头未命中时，是否从 `/models/{model}:...`（如 `/v1beta/models/{model}:...`）路径中提取 `{model}`。 |
| `rules` | list of strings | `[]` | 按顺序匹配的路由规则：`"<pattern> -> <upstream>"` 或 `"<pattern> -> <upstream> = <rewrite_model>"`。支持精确匹配（`gpt-4o`）、前缀通配（`claude-*`）与兜底通配（`*`），命中首条规则即停止。 |
| `fallback_models` | list of strings | `[]` | 按上游改写模型的映射，格式为 `"<upstream> = <target_model>"`，会在每次上游尝试（含触发 `fallback_upstream` 故障转移时）按当前 `upstream` 动态生效。 |
| `default_upstream` | string | — | 未命中任何规则（或未提取到模型）时使用的默认 `upstream`；留空则保持 Location 原有 `upstream`。 |
| `max_body_bytes` | int | `65536` | 读取并改写非 chunked `POST` `application/json`（或 `+json`）请求体 `"model"` 字段的最大缓冲字节数（`0` 表示禁用请求体读取；大于 `65536` 时截断上限为 `64 KiB`）。 |

## 模型提取顺序与协同说明

1. **`model_header`**（若配置且存在非空值）。
2. **`path_model`**（若开启且路径末段满足 `/models/{model}:{action}`）。
3. **JSON 请求体 `"model"` 字段**：仅针对带明确 `Content-Length <= min(max_body_bytes, 65536)` 且无 `Transfer-Encoding` 的 `POST` JSON 请求安全缓冲读取，大请求体与分块上传保持零缓冲透传。

- 提取到的模型可通过 `{:llm_model}` 写入访问日志，并可通过 `$llm_model` 在 `request_headers` / `response_headers` 中引用。
- `llm_router` 与 `token_quota`（`ensure_stream_usage = true`）共用请求体覆盖缓冲区，无论插件配置先后顺序如何，都能同时保留模型改写与 `stream_options.include_usage = true`，并在重试与故障转移中自动修正 `Content-Length`。
- `rules`、`default_upstream` 与 `fallback_models` 引用的所有 `upstream` 均纳入 `PingapConfig::validate` 引用校验（拦截不存在的 upstream，并防止正在被引用的 upstream 被误删）。

## 示例

按虚拟别名与前缀分发到 OpenAI、Anthropic 与 Gemini，并为备用上游配置故障回退模型映射：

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
