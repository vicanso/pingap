# status_page

面向访客提供自包含（零外部资源）的 HTML / JSON 公开服务状态页，仅展示配置了 `portal_show = true` 的 location。

同样的 location 门户元数据（`portal_show`、`portal_name`、`portal_description`、`portal_icon`、`portal_url`）也会驱动 Web 管理后台首页的 **Service Portal** 卡片（`GET /api/portal`）。

- **步骤：** `request`（固定）
- **注册名：** `status_page`

## 配置项

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | 必须为 `status_page`。 |
| `step` | string | `request` | 执行阶段（仅支持 `request`）。 |
| `remark` | string | `""` | 可选备注说明。 |
| `path` | string | `"/status"` | 插件直接响应的公开状态页路径（须以 `/` 开头）。 |
| `refresh_interval` | duration | `"10s"` | 自动刷新周期（`>= 1s`），HTML 中通过 `<meta http-equiv="refresh">` 生效，JSON 中作为 `refresh_interval_secs` 返回。 |
| `title` | string | `"Service Status"` | 状态页标题与 HTML `<title>`。 |
| `description` | string | `""` | 页面顶部副标题说明。 |
| `show_health` | bool | `true` | 是否展示健康状态（`healthy`、`degraded`、`down`、`static`）及聚合后端健康计数（`healthy_backends` / `total_backends`）。 |
| `show_availability` | bool | `true` | 是否展示近 1 小时可用率（有请求样本时按 `100.0 * (requests - status_5xx) / requests` 计算）。 |

## Location 门户字段

只有设置 `portal_show = true` 的 location 才会出现在 `status_page` 中：

| Location 字段 | 类型 | 说明 |
| --- | --- | --- |
| `portal_show` | bool | 是否在公开状态页和后台 Service Portal 中展示（设为 `true` 启用）。 |
| `portal_name` | string | 对外展示名称（未设置时回退为 location 名称）。 |
| `portal_description` | string | 服务简介说明。 |
| `portal_icon` | string | 标题旁显示的短图标标识或 Emoji。 |
| `portal_url` | string | 点击跳转链接（仅允许 `https://`、`http://` 或 `/` 开头路径）。 |

## 行为与安全边界

- **响应格式：** 匹配 `path` 的 `GET` / `HEAD` 请求直接返回状态页（其他方法返回 `405`）。当 URL 带 `?format=json` 或请求头 `Accept` 包含 `application/json` 时返回 JSON；否则返回自适应明暗主题的自包含 HTML。
- **严禁泄露内部拓扑：** 公开 HTML 与 JSON **绝不**包含未开启 `portal_show = true` 的 location、内部 upstream 名称以及后端节点的 IP/端口地址。
- **内容转义与安全链接：** 所有动态文案均做 HTML 转义，跳转链接限制为 `https://`、`http://` 或 `/` 相对路径。

## 示例

```toml
[locations.public_api]
path = "/api"
upstream = "api_pool"
portal_show = true
portal_name = "Public API"
portal_description = "核心对外接口"
portal_url = "https://api.example.com"

[plugins.publicStatus]
category = "status_page"
path = "/status"
refresh_interval = "15s"
title = "服务状态"
description = "核心对外服务实时可用性概览"
show_health = true
show_availability = true

[locations.status]
path = "/status"
plugins = ["publicStatus"]
```
