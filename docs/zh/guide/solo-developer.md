# 独立开发者实战手册

Pingap 内置高性能代理引擎与 Web 管理后台，一个单二进制即可替代“反代 + 定时申请证书脚本 + 日志轮转 + 封禁脚本 + 简单监控面板”整套工具链。本手册结合当前版本特性，完整覆盖独立开发者的五类典型落地场景。

---

## 1. 一台小配置 VPS 托管多个副业项目

在 `1 vCPU / 1 GB`（`1C1G`）这类低配 VPS 上运行多个站点时，最重要的是控制内存占用、启用自动 HTTPS、拦截恶意扫描并保留告警与自动备份。

### 1.1 应用低内存硬件调优预设（Opt-In）

为保持与大规格机器兼容，Pingap 编译期默认值保持不变；你可以显式在 Web 管理后台启用 **低内存 / 1C1G 轻量 VPS** 预设：

1. 进入 **基础配置（Basic）** 页面。
2. 在顶部的 **硬件资源调优预设** 卡片中查看检测到的主机 CPU 与内存（当内存 `<= 1536 MiB` 或 CPU 为 `1` 核时，界面会自动高亮推荐 `low_memory`）。
3. 点击 `low_memory` 的 **预览并应用**，确认全部 9 个 `[basic]` 字段的差异预览及重启提示后保存。

`low_memory` 预设会写入以下配置：

```toml
[basic]
threads = 1
work_stealing = false
max_blocking_threads = 16
upstream_keepalive_pool_size = 32
log_buffered_size = "32KB"
log_compress_algorithm = "zstd"
log_compress_days_ago = 1
grace_period = "30s"
graceful_shutdown_timeout = "10s"
```

> 说明：`log_compress_algorithm` 与 `log_compress_days_ago` 支持 `--autoreload` 就地热更新；其余线程数、缓冲与停机超时参数需要重启进程生效（Linux 守护进程使用 `--autorestart` 可实现零停机平滑重启）。随时点击 **Pingap 默认值（清空调优项）** 即可清空这 9 项配置恢复默认行为。

### 1.2 用站点视图（Sites）与快速建站向导管理多域名应用

通过 **站点管理（Sites）** 页面（`/sites`）按域名聚合查看监听服务、路由、上游健康比例与证书到期时间。

对于常见的“前后端分离单页应用 + `/api/` 反向代理”项目，可在 **快速建站向导** 中选择 **SPA + /api 反代**（`spa_api`）场景：

- **域名**：`app.example.com`
- **静态目录**：`/var/www/app/dist`（开启 SPA `index.html` 路由回退）
- **API 前缀**：`/api/` -> 后端 `127.0.0.1:3000`
- **HTTPS / TLS**：**自动 HTTPS（Let's Encrypt）**（`acme`）

普通反代场景（`proxy`）直接通过 `POST /api/configs/quick-site` 原子化生成 upstream、location、可选 ACME 证书、压缩/安全头插件以及 server 绑定。

### 1.3 下单前运行 HTTPS / ACME 签发前预检

在 **证书配置（Certificates）** 或 **快速建站向导** 中启用 Let's Encrypt 后，建议先点击 **签发前预检（Pre-flight Check）**（`POST /api/certificates/preflight`）。预检在不修改配置的前提下依次核查 5 项条件：

1. `acme_enabled` — 检查是否设置了 `PINGAP_DISABLE_ACME`。
2. `domain_eligibility` — 检查空域名、`http-01`/`tls-alpn-01` 是否误填泛域名，以及是否为本地后缀/IP（命中时自动给出 `recommend_local_ca = true` 并提供一键切换按钮）。
3. `listener_readiness` — 检查 `http-01` 所需的 `80` 端口及 `tls-alpn-01` 所需的 `:443` `global_certificates = true` 监听器是否就绪。
4. `dns_provider_credentials` — 当启用 `dns_challenge = true` 时在内存中验证 `dns_provider` / `dns_service_url`（包含 `$ENV:` / `$FILE:` 引用），响应绝不泄露任何密钥或 Token 原文。
5. `dns_resolution` — 解析域名 A/AAAA 记录，在 `http-01`/`tls-alpn-01` 模式下若解析到回环或内网 IP 会主动告警。

详见 [ACME 流程](./acme-flow.md) 与 [pingap-acme](../crates/acme.md)。

### 1.4 开启 `auto_ban`、手机通知告警与定时自动备份

在公网路由挂载 [`auto_ban`](../plugins/auto_ban.md) 自动封禁高频试探密码与路径扫描器，配置手机/聊天软件 Webhook 告警，并开启按天滚动且加密的本地自动备份：

```toml
[basic]
# 支持的 webhook_type：
# "telegram"、"bark"、"ntfy"、"wecom"、"dingtalk"、"feishu"、"lark"、
# "slack"、"discord"、"serverchan"、"normal"
# 注意：`$ENV:NAME` / `$FILE:/path` 须作为整串配置值才会展开：
# 例如环境变量 TG_WEBHOOK_URL="https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>"
webhook = "$ENV:TG_WEBHOOK_URL"
webhook_type = "telegram"
webhook_min_level = "warn"
webhook_notifications = [
    "abnormal_exit",
    "auto_ban",
    "auto_backup_fail",
    "backend_status",
    "lets_encrypt",
    "reload_config_fail",
    "restart_fail",
    "tls_validity",
]

# 定时本地全量备份 + 数量上限淘汰（可在 配置管理 -> 备份与恢复 快捷调整）
auto_backup_interval = "24h"
auto_backup_dir = "/opt/pingap/backups" # 默认目录：~/.pingap/backups
auto_backup_max_count = 7                 # 默认最多保留 7 份
auto_backup_passphrase = "$ENV:BACKUP_PASSPHRASE"

[plugins.autoBan]
category = "auto_ban"
ban_duration = "30m"
window = "1m"
max_errors = 20
error_statuses = "401,403,404"
block_paths = ["/.env", "/wp-admin", "/wp-login.php", "/phpmyadmin"]
block_path_threshold = 1
whitelist = ["127.0.0.1", "10.0.0.0/8"]
```

常用通道配置要点（详见 [pingap-webhook](../crates/webhook.md)）：

- `telegram`：URL 上直接携带 `?chat_id=<ID>`（可选 `&message_thread_id=<TID>`），Pingap 会解析为 JSON 字段发送并清理查询串。
- `bark`：`webhook = "https://api.day.app/<DEVICE_KEY>"`、`webhook_type = "bark"`。
- `ntfy`：`webhook = "https://ntfy.sh/<私有Topic>"`、`webhook_type = "ntfy"`（或自建地址配合 `webhook_headers = ["Authorization: Bearer tk_..."]`）。
- `wecom`（企业微信）/ `dingtalk`（钉钉）/ `feishu`（飞书 / `lark`）：填写机器人 Webhook URL（钉钉/飞书 v2 加签机器人在 `webhook_secret` 填写加签密钥）。

在 **配置管理 → 备份与恢复** 页面可以查看状态和保留列表，并随时点击 **立即备份到服务端**（`POST /api/backup/auto/run`；状态查询接口 `GET /api/backup/auto`）。

---

## 2. 家庭实验室 / NAS 与本地 Docker 容器

### 2.1 通过 Docker Socket 一键发现并暴露容器

在容器中运行 Pingap 时，只需以只读方式挂载宿主机 `/var/run/docker.sock`（或在 Docker 宿主机直接运行 Pingap 二进制）：

```yaml
services:
  pingap:
    image: vicanso/pingap:full
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./pingap_data:/opt/pingap
      - /var/run/docker.sock:/var/run/docker.sock:ro
    environment:
      - PINGAP_CONF=/opt/pingap/conf
      - PINGAP_ADMIN_ADDR=0.0.0.0:3018
      - PINGAP_ADMIN_USER=admin
      - PINGAP_ADMIN_PASSWORD=<YourSecurePassword>
    command: ["pingap", "--autoreload"]
```

随后在 Web 管理后台中：

- 点击 **站点管理 → 发现 Docker 容器**（`GET /api/docker/containers`），可直观看到运行中容器的名称、镜像、状态、端口映射、建议上游地址以及是否 **已暴露**（Matched），点击 **一键暴露** 直接带入快速建站向导。
- 在 **快速建站向导** 的 `proxy` / `docker` 场景下，也可以展开 **从运行中的 Docker 容器选择** 直接填入端点。

### 2.2 通过 `pingap.*` 容器标签自动发现（免手动建站）

如果习惯直接在 `docker-compose.yml` 中声明路由，可在 `[basic]` 开启 Docker Label 自动路由发现（见 [`pingap-discovery`](../crates/discovery.md)）：

```toml
[basic]
docker_labels_enabled = true
docker_labels_server = "http_edge"      # 默认 HTTP 监听 Server
docker_labels_tls_server = "https_edge" # 当 pingap.tls = "acme" 或 "true" 时使用的 HTTPS Server
```

支持的 `pingap.*` 容器标签：

| 标签 | 示例值 | 作用 |
| --- | --- | --- |
| `pingap.enable` | `"true"` / `"1"` | 启用该容器的自动路由合成 |
| `pingap.name` | `"grafana"` | 逻辑服务/路由名称（多副本共用实现负载均衡） |
| `pingap.host` | `"grafana.home.arpa"` | 逗号分隔的访问域名 |
| `pingap.path` | `"/api"` | 可选路径匹配前缀 |
| `pingap.port` | `"3000"` | 容器存在多个端口时指定目标端口 |
| `pingap.tls` | `"acme"` / `"true"` / `"false"` | 挂载到 HTTPS Server；为 `"acme"` 时自动合成 ACME 证书配置 |
| `pingap.plugins` | `"autoBan, securityHeaders"` | 逗号分隔挂载插件名 |
| `pingap.server` | `"lan_https"` | 显式指定目标 Server 名称 |
| `pingap.weight` | `"1024"` | 可选路由优先级权重 |

### 2.3 公网通配符 DNS-01 vs 内网 `*.home.arpa` / `.local` 本地 CA

- **公网域名（家庭宽带封锁 80 端口场景）**：开启 `dns_challenge = true` 使用 DNS-01 签发泛域名证书。`dns_provider` 支持 `cf`（兼容 `cloudflare`）、`ali`（兼容 `aliyun`）、`tencent`、`huawei`、`webhook` 与 `manual`：

```toml
[certificates.homelab_public]
domains = "*.home.example.com,home.example.com"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "cf"
dns_service_url = "https://api.cloudflare.com?token=$ENV:CF_TOKEN"
buffer_days = 30
```

- **纯内网域名（`*.home.arpa`、`*.local`、`*.lan`、私网 IP）**：设置 `local_ca = true`，由 Pingap 内置本地 Root CA 自动签发证书：

```toml
[certificates.homelab_lan]
domains = "*.home.arpa,nas.local"
local_ca = true
```

可在 **证书配置 → 下载根证书**（`GET /api/certificates/local-ca`）或执行 `pingap --local-ca-export ./rootCA.pem` 导出 `rootCA.pem`，按平台提示在常用设备上信任一次即可。

### 2.4 公开状态页（`status_page`）与服务门户卡片

为内部/对外服务 location 添加 `portal_*` 元数据并挂载 [`status_page`](../plugins/status_page.md) 插件，同一套元数据还会同步展示在管理后台首页的 **服务门户** 卡片中：

```toml
[locations.grafana]
host = "grafana.home.arpa"
upstream = "grafana"
portal_show = true
portal_name = "Grafana"
portal_description = "家庭实验室监控与告警看板"
portal_icon = "activity"
portal_url = "https://grafana.home.arpa"

[plugins.statusPage]
category = "status_page"

[locations.status]
host = "status.home.arpa"
path = "/"
plugins = ["statusPage"]
```

如果完全没有公网 IP（CGNAT），可结合 `cloudflared` 或 `frp` 使用，详见 [内网穿透指南](./tunneling.md)。

---

## 3. 从 Nginx / Caddy 平滑迁移

### 3.1 导入预览与 Simple / Pro 模式

Pingap 原生支持将 Nginx 配置与 Caddyfile 转换为 Pingap TOML（并可在 Web 或 CLI 中转存为 HCL / KDL）：

- **Web 管理后台**：进入 **配置管理 → 导入**，选择 **Nginx** 或 **Caddy** 标签页粘贴配置，或点击 **从文件加载…** / **从目录加载…**（支持多文件与目录级 `include` / `import` 展开），点击 **预览差异** 查看转换告警和新增/变更条目后再确认应用。
- **命令行转换**：支持传入单个文件或配置目录（如 `/etc/nginx` 或 `/etc/nginx/conf.d`），递归展开 `include` 并输出预览，再用 `-t` 校验（也可配合 `--to-hcl` 或 `--to-kdl` 直接输出对应格式）：

```bash
pingap --from-nginx /etc/nginx > /opt/pingap/conf/app.toml
pingap --from-nginx /etc/nginx/conf.d/app.conf > /opt/pingap/conf/app.toml
pingap --from-caddy /etc/caddy/Caddyfile > /opt/pingap/conf/caddy.toml
pingap -c /opt/pingap/conf -t
```

Nginx 转换器会自动迁移 `http` 与四层 `stream` 配置（含 `upstream` 负载均衡算法/backup/熔断参数、`map $ssl_preread_server_name` SNI 路由、`proxy_pass`/`grpc_pass`、TLS/mTLS、`proxy_protocol`、`set_real_ip_from`、`gzip`/`brotli`、`proxy_cache*`、`limit_req`/`limit_conn`/`limit_rate`、`allow`/`deny`、`auth_basic` 与 bcrypt/argon2 `.htpasswd`、`auth_request`、`mirror`、`sub_filter`、`root`/`alias` 静态站点、`return`/`rewrite` 与 `stub_status`），并对 `fastcgi_pass`、动态 `$var` 目标或 Lua/njs 脚本等无法直译的指令给出明确的 `# TODO:` 迁移提示。

日常维护可在 Web 管理后台使用 **简洁模式（Simple）** 聚焦站点、证书与基础设置；需要配置四层 `Streams`、`Storages` 或精细参数时切换到 **专业模式（Pro）**。

### 3.2 热更新（`--autoreload`）与需要重启的变更

在 `--autoreload` 模式下，文件配置每隔数秒自动轮询、`etcd` 变更实时监听推送：

- **可就地热更新（不断连）**：`[upstreams.*]`（节点地址、权重、健康检查/熔断）、`[locations.*]`、`[plugins.*]`、`[certificates.*]`（含磁盘 PEM/CA/CRL 文件更新）、`access_log` 目标与格式、`basic.name`、`basic.labels`、`basic.log_level`、`basic.trusted_proxies`、`basic.auto_backup_*` 与 `basic.log_compress_*`。
- **需要重启生效（Linux 守护进程可通过 `--autorestart` 交接监听套接字）**：修改监听 `addr` / `protocol` / `threads` / `reuse_port`、开关 `global_certificates`、增删 `[servers.*]` 或 `[streams.*]`，以及 `[basic]` 中的 `threads`、`work_stealing`、`max_blocking_threads`、`upstream_keepalive_pool_size`、`log_buffered_size`、`grace_period`、`graceful_shutdown_timeout`。

---

## 4. 挂在 Cloudflare CDN 后面（真实访客 IP 与源站加固）

### 4.1 正确解析 Cloudflare 真实客户端 IP

当配置了 `basic.trusted_proxies` 时，Pingap 会先校验直接建立连接的 TCP 对端是否位于 `trusted_proxies` 中：若可信，则从右往左读取 `X-Forwarded-For`（选取首个不在可信网段内的地址），否则回退 `X-Real-IP` 或 TCP 对端地址 `remote_addr`（未配置 `trusted_proxies` 时才直接读取 `X-Forwarded-For` 最左端地址）。**需要注意：Pingap 不会自动把 `CF-Connecting-IP` 当作 `$client_ip` 解析。**

由于 Cloudflare 边缘节点回源时会自动写入/追加 `X-Forwarded-For`，只需将 Cloudflare 官方 IPv4/IPv6 CIDR 网段配置到 `basic.trusted_proxies`：

```toml
[basic]
# Cloudflare 回源 IPv4 + IPv6 网段（最新列表请核对 https://www.cloudflare.com/ips/）
trusted_proxies = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
]
```

配置 `basic.trusted_proxies` 后的防伪造保障：

- **拒绝直连伪造头**：当扫描器绕过 Cloudflare 直接连接你的源站 IP 并伪造 `X-Forwarded-For: 127.0.0.1` 时，由于 TCP 对端不在 `trusted_proxies` 内，Pingap 会直接忽略伪造的请求头，改用扫描器真实 TCP 对端 IP！
- **全链路统一使用可信 IP**：`X-Forwarded-For` / `X-Real-IP` 下传、访问日志 `{client_ip}`、[`auto_ban`](../plugins/auto_ban.md)、[`ip_restriction`](../plugins/ip_restriction.md)、[`geo_restriction`](../plugins/geo_restriction.md)、[`limit`](../plugins/limit.md)、[`token_quota`](../plugins/token_quota.md) 以及首页流量 Top-N 客户端 IP 统计均使用校验后的真实访客 IP。
- 如果上游业务代码显式依赖 `CF-Connecting-IP`，请先封堵直连绕过流量（见下文），再在 `proxy_set_headers` 中透传 `"CF-Connecting-IP: $http_cf_connecting_ip"`。

### 4.2 源站安全加固（防止黑客扫描源站 IP 绕过 CDN）

1. **防火墙 / `allow_ips` 限制**：仅放行 Cloudflare IP 段访问源站 `80` / `443` 端口。
2. **开启 Cloudflare Authenticated Origin Pulls（双向 TLS）**：在 `[servers.*]`（或 OpenSSL 构建下的 `[certificates.*]`）配置 Cloudflare Origin Pull CA 与 `tls_client_auth = "require"`，搭配 Cloudflare Origin CA 证书，确保只有 Cloudflare 边缘节点能与 Pingap 完成 TLS 握手：

```toml
[servers.origin_https]
addr = "0.0.0.0:443"
global_certificates = true
enabled_h2 = true
tls_client_ca = "/opt/pingap/certs/cloudflare-origin-pull-ca.pem"
tls_client_auth = "require"
locations = ["app"]

[certificates.origin]
domains = "app.example.com"
tls_cert = "/opt/pingap/certs/origin-cert.pem"
tls_key = "/opt/pingap/certs/origin-key.pem"
```

---

## 5. 本地 `*.localhost` HTTPS 开发调试

本地联调需要 `HTTPS` 才生效的 `Secure Cookie`、`WebAuthn`、Service Worker、HTTP/2 或 OAuth 回调时，不必手改 `/etc/hosts`，也不用折腾自签名警告：

1. 在 **站点管理 → 快速建站**（或首页快捷入口）中选择 **本地开发（`*.localhost`）**（`local_dev`）。
2. 直接使用默认参数或点击端口芯片：
   - **域名**：默认 `app.localhost`（操作系统与浏览器原生将 `*.localhost` 解析到 `127.0.0.1`，无需修改 `/etc/hosts`；也支持 `.local`、`.test`、`.home.arpa`）。
   - **快捷开发端口**：一键填入 `127.0.0.1:5173`（Vite）、`127.0.0.1:3000`（Next/Node）、`127.0.0.1:8080`（Go/Rust）、`127.0.0.1:8000`（Python）。
   - **监听端口**：默认 `127.0.0.1:8443`（免 root 权限）或切换为 `127.0.0.1:443`。
   - **TLS 模式**：自动选择 `local_ca`（Pingap 内置本地 Root CA 签发）。
   - **流式热更新友好**：默认关闭响应压缩（避免缓冲 Vite/Next HMR 与 SSE 流），同时保持开启反向代理标准头透传 WebSocket `Upgrade`。
3. 点击 **创建站点** 后，成功页直接提供 **下载并信任本地根证书** 卡片（点击下载 `rootCA.pem` -> `GET /api/certificates/local-ca`），给出可直接访问的 `https://app.localhost:8443` 链接，并附带一键复制的 macOS（`security add-trusted-cert`）、Linux（`update-ca-certificates`）和 Windows（`certutil -addstore`）信任命令。

在开发机执行一次信任命令后，后续新建的所有 `*.localhost` 本地代理站点都能直接获得浏览器绿锁。
