# auto_ban

在配置的时间窗口内，当客户端 IP 触发错误响应（例如撞库产生的 `401`/`403` 或扫描产生的 `404`）达到阈值，或请求命中已知扫描器路径时，自动临时封禁该 IP。

生效中的封禁记录保存在 Pingap 的有界内存封禁存储中，也可通过 Web 管理界面（**Diagnostics → Banned IPs**）及 `/api/bans` 接口查看、手动封禁或解封。

- **步骤：** `request`（默认）或 `early_request`
- **注册名：** `auto_ban`
- **插件响应钩子：** 已启用（`handles_plugin_response() == true`），因此其它插件（如 `key_auth`、`basic_auth`、`jwt`）直接返回的错误响应也会与上游响应一并计入 `error_statuses`。

## 配置

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | 必须为 `auto_ban`。 |
| `step` | string | `request` | 生命周期步骤：`request` 或 `early_request`。 |
| `ban_duration` | duration | `15m` | 封禁持续时间（`>= 1s`）。 |
| `window` | duration | `1m` | 违规计数滑动窗口（`>= 1s`）。 |
| `max_errors` | int | `20` | `window` 内触发封禁所需的匹配错误响应次数（`>= 1`）。 |
| `error_statuses` | string | `401,403,404` | 逗号分隔的错误状态码（`400..=599`）及状态段（`4xx`、`5xx`）。 |
| `block_paths` | string[] | — | 不区分大小写的扫描器路径前缀/子串列表，同时匹配解码规范化路径与原始路径（如 `/.env`、`/wp-admin`、`/phpmyadmin`）。 |
| `block_path_threshold` | int | `1` | `window` 内命中 `block_paths` 触发封禁的次数阈值（`>= 1`）。 |
| `whitelist` | string[] | — | 豁免封禁的 IP 与 CIDR 列表（如 `["127.0.0.1", "10.0.0.0/8"]`）。 |
| `status` | int | `403` | 对已封禁 IP 返回的 HTTP 状态码（`400..=599`）。 |
| `message` | string | `Forbidden, IP banned` | 对已封禁 IP 返回的纯文本响应体。 |
| `dry_run` | bool | `false` | 为 `true` 时放行请求、不写入封禁表，改为记录节流后的 `DryRun` 事件用于灰度观察。 |

## 行为说明

1. **请求阶段（`handle_request`）**：
   - 若当前步骤不匹配配置的 `step`，跳过执行。
   - 解析客户端 IP，若命中 `whitelist` 则直接放行。
   - 检查 `is_ip_banned(&ip)`：若处于封禁期且 `dry_run = false`，立即返回配置的 `status` 与 `message`（带 `Cache-Control: no-store`）。
   - 对规范化路径（及原始路径）执行不区分大小写的 `block_paths` 匹配。命中时按 `block_path_threshold` 累加计数；达到阈值且 `dry_run = false` 时立即封禁并拦截本次请求。
2. **响应阶段（`handle_response`）**：
   - 检查上游响应及同 location 下其他插件返回的响应状态码。
   - 若状态码匹配 `error_statuses` 且客户端 IP 不在 `whitelist` 中，则按 `max_errors` 累加违规计数；在 `window` 内达到阈值后封禁该 IP，后续请求将在 `ban_duration` 内被直接拒绝。

## 示例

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
