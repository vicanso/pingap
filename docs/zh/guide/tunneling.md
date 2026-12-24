# 无公网 IP 场景下通过内网穿透安全暴露家庭实验室 Pingap

当家庭实验室（Homelab）或 NAS 位于运营商 CGNAT 之后、没有固定公网 IP，或宽带屏蔽了 `80` / `443` 端口时，可以通过出站隧道把流量安全引入内网中的 Pingap，而无需在路由器上开放任何入站端口。

Pingap 在隧道后方继续承担本地边缘路由与安全网关职责：按域名和路径转发、执行限流与 IP/认证插件、缓存静态或 API 响应，并负载均衡到内网各个应用。

```mermaid
flowchart LR
    Visitor["访客 (HTTPS)"] --> Edge["Cloudflare 边缘节点 或 VPS frps"]
    Edge -->|加密出站隧道| Agent["cloudflared 或 frpc (内网 / NAS)"]
    Agent -->|HTTP / HTTPS / PROXY v2| Pingap["Pingap 反向代理"]
    Pingap --> Apps["内网应用服务"]
    Operator["管理员 (局域网 / SSH / Access)"] -.->|受控访问| Admin["Pingap 管理后台 (:3018)"]
```

根据你的环境选择对应方案：

| 方案 | 公网接入点 | TLS 归属 | 真实访客 IP 传递方式 | 适用场景 |
| --- | --- | --- | --- | --- |
| **Cloudflare Tunnel (`cloudflared`)** | Cloudflare 边缘节点 | Cloudflare 边缘终结公网 TLS（可选回源 TLS） | `X-Forwarded-For` + `CF-Connecting-IP` | 免公网服务器、自带 DNS 与 DDoS 防护、可配合 Cloudflare Access |
| **`frp`（`frps` + `frpc`）** | 自建公网 VPS | Pingap 自行终结（`type = "tcp"`）或 `frps` 终结（`type = "http"`） | PROXY protocol v1/v2（`tcp`）或 `X-Forwarded-For`（`http`） | 需完全掌控证书、双向 TLS（mTLS）、JA4 指纹或四层流转发 |

---

## 方案一：Cloudflare Tunnel（`cloudflared`）

`cloudflared` 从内网主机或 NAS 主动向 Cloudflare 边缘建立加密出站隧道，再把收到的请求转发给本地监听的 Pingap。

### HTTP 回源 vs TLS 回源

由于 Cloudflare 边缘到 `cloudflared` 之间的隧道本身已加密，你需要决定 `cloudflared` 到 Pingap 这一跳使用明文 HTTP 还是 HTTPS：

1. **本地 HTTP 回源（`http://127.0.0.1:6188` 或 `http://pingap:6188`）—— 同机或同 Docker 网络最推荐：**
   - Cloudflare 边缘终结公网 HTTPS，`cloudflared` 通过环回地址或隔离的 Docker 网络以 HTTP 交给 Pingap。
   - Pingap 的隧道监听端口无需绑定 `80` / `443`，也无需维护回源证书。
   - 务必在 `[basic]` 中配置 `trusted_proxies` 并透传 `$forwarded_proto` / `$forwarded_port`，否则后端应用误以为用户走的是 HTTP，容易引发 `http -> https` 死循环重定向。

2. **HTTPS 回源（`https://127.0.0.1:6443`）—— 跨局域网主机或需要端到端加密时使用：**
   - 在 Pingap 监听上开启 `global_certificates = true`，并在 `[certificates.*]` 中配置 Cloudflare Origin CA 证书或自建 CA 证书。
   - 在 `cloudflared` 配置中通过 `originRequest.originServerName`（以及自建 CA 时的 `caPool`）校验源站证书，生产环境避免长期使用 `noTLSVerify: true`。
   - 若使用有效证书或 Cloudflare Origin CA 证书，可将 Cloudflare 控制台的 SSL/TLS 模式设为 **Full (strict)**。

### 保留真实访客 IP（`$client_ip` 与 `CF-Connecting-IP`）

经由 `cloudflared` 进入的请求，在 Pingap 看来 TCP 对端地址是 `127.0.0.1`（同机部署）或 `cloudflared` 容器 IP。

Pingap 通过 [`basic.trusted_proxies`](../crates/proxy.md#前面有负载均衡器时) 解析 `$client_ip`：只有当**直接建立 TCP 连接的对端**位于 `trusted_proxies` 中时，才从右往左读取 `X-Forwarded-For`（跳过可信代理跳点）或回退到 `X-Real-IP`。详见 [`ip_restriction`](../plugins/ip_restriction.md#客户端-ip-解析) 与 [`limit`](../plugins/limit.md)。

向上游传递真实访客 IP 有两种常见做法：

- **标准 `$client_ip`（推荐）：** 把 `cloudflared` 的源 IP（如 `127.0.0.1`、`::1` 或固定的 Docker 容器 IP）加入 `basic.trusted_proxies`。配置后，访问日志 `{client_ip}`、[`ip_restriction`](../plugins/ip_restriction.md) 和 [`limit`](../plugins/limit.md) 都会基于真实访客 IP 判断，而不会把所有人都算作 `127.0.0.1`。
- **显式透传 `CF-Connecting-IP`：** Cloudflare 边缘会在请求头中写入 `CF-Connecting-IP` 表示真实客户端 IP。由于 Pingap 在 [`request_headers`](../plugins/request_headers.md) 与 `proxy_set_headers` 中支持通过 `$http_<name>` 读取任意请求头，你可以配置 `"X-Real-IP: $http_cf_connecting_ip"`——**前提是 Pingap 的隧道监听仅允许 `cloudflared` 访问**（例如监听 `127.0.0.1:6188` 或配合 `allow_ips`）。切勿在直连暴露的监听器上无条件信任 `CF-Connecting-IP`，否则客户端可自行伪造该请求头。

### `cloudflared` + Pingap 配置示例

`cloudflared`（`config.yml`）：

```yaml
tunnel: <YOUR-TUNNEL-UUID>
credentials-file: /etc/cloudflared/<YOUR-TUNNEL-UUID>.json

ingress:
  # 将公网业务域名交给仅内网可达的 Pingap 监听
  - hostname: app.example.com
    service: http://127.0.0.1:6188
    # 若改用 HTTPS 回源：
    # service: https://127.0.0.1:6443
    # originRequest:
    #   originServerName: app.example.com
  - hostname: files.example.com
    service: http://127.0.0.1:6188
  # 注意：未配置 Cloudflare Access 时，切勿在此暴露管理后台（见下文安全说明）
  - service: http_status:404
```

Pingap（`/etc/pingap/conf/tunnel.toml` 或 `/opt/pingap/conf/tunnel.toml`）：

```toml
[basic]
# 仅信任本机 cloudflared 进程或容器 IP（切勿填入宽泛的不可信网段）
trusted_proxies = ["127.0.0.1", "::1"]

[upstreams.homelab_app]
addrs = ["127.0.0.1:8080"]

[upstreams.homelab_files]
addrs = ["127.0.0.1:8090"]

[locations.app]
host = "app.example.com"
path = "/"
upstream = "homelab_app"
enable_reverse_proxy_headers = true
proxy_set_headers = [
    "X-Real-IP: $client_ip",
    "X-Forwarded-Proto: $forwarded_proto",
    "X-Forwarded-Port: $forwarded_port",
    # 可选：在监听器仅对 cloudflared 开放时透传 Cloudflare 专用头
    "CF-Connecting-IP: $http_cf_connecting_ip",
]

[locations.files]
host = "files.example.com"
path = "/"
upstream = "homelab_files"
enable_reverse_proxy_headers = true
proxy_set_headers = [
    "X-Real-IP: $client_ip",
    "X-Forwarded-Proto: $forwarded_proto",
    "X-Forwarded-Port: $forwarded_port",
]

[servers.tunnel_http]
# 绑定在环回地址（或在 Docker 桥接网络中配合 allow_ips），避免直连绕过 cloudflared
addr = "127.0.0.1:6188"
access_log = "combined"
locations = ["app", "files"]
```

> **Docker / NAS 提示：** 如果 `cloudflared` 与 Pingap 分别运行在同一个自定义 Docker 网络的不同容器中，可在 `cloudflared` 中填写 `service: http://pingap:6188`；Pingap 监听 `0.0.0.0:6188` 但不在 `ports` 中映射到宿主机公网接口，同时把 `allow_ips` 和 `basic.trusted_proxies` 限制为 `cloudflared` 容器的固定内网 IP。

---

## 方案二：`frp`（`frps` + `frpc`）

如果你有一台带公网 IP 的 VPS，可以用 `frp` 将流量经加密隧道从公网 `frps` 转发到内网 `frpc`，再交由 Pingap 处理。

### HTTP 转发 vs TLS 透传交接

1. **`frp` `type = "tcp"`（TLS 透传 —— 推荐，由 Pingap 掌管 TLS）：**
   - `frps` 将公网 `443`（以及可选的 `80`）以四层 TCP 原样转发给 `frpc` -> Pingap TLS 监听器（`global_certificates = true`）。
   - TLS 握手在家庭实验室本地的 Pingap 上完成：私钥不离开内网，同时完整保留 HTTP/2、双向 TLS（`tls_client_ca`）、`strict_sni`、JA4 指纹（`ja4 = true`）及自动 ACME 证书签发（在端口 `80` 不通时推荐开启 `dns_challenge = true` 走 **DNS-01**）。
2. **`frp` `type = "http"` / `"https"`（`frps` 七层代理）：**
   - 由 VPS 上的 `frps` 处理域名或终结 TLS，再以明文 HTTP 经 `frpc` 转给 Pingap（`127.0.0.1:6188`）。
   - 适合 VPS 上 80/443 端口还要与其它服务复用的情况，但 Pingap 无法感知客户端 TLS 握手（无法使用 mTLS、JA4 或 ACME HTTP-01），真实 IP 也只能依赖 HTTP `X-Forwarded-For`。

### 使用 PROXY protocol 保留真实访客 IP

在 `type = "tcp"` 模式下，TCP 转发会把 Pingap 看到的源 IP 变成 `frpc` 的本地地址（`127.0.0.1`）。在 `frpc` 与 Pingap 之间开启 **PROXY protocol**，即可在 TLS 握手和 HTTP 解析前还原真实客户端地址：

- 在 `frpc` 中设置 `transport.proxyProtocolVersion = "v2"`（或 `"v1"`）。
- 在 Pingap 中配置：
  1. 在 `[basic].trusted_proxies` 中加入 `frpc` 的连接地址（缺少 `trusted_proxies` 时，开启 `proxy_protocol = true` 会在配置校验阶段被拒绝）。
  2. 在对应 `[servers.<name>]`（或四层透传 `[streams.<name>]`）上设置 `proxy_protocol = true`。
  3. 如果 Pingap 后方的上游应用或下级代理同样要求接收 PROXY protocol（例如 nginx 的 `listen ... proxy_protocol;` 或另一台 Pingap），可在 `[upstreams.<name>]` 或 `[streams.<name>]` 中设置 `send_proxy_protocol = "v2"`（或 `"v1"`；UDP stream 仅支持 `"v2"`）。详见 [PROXY protocol](../crates/proxy.md#proxy-protocol) 与 [pingap-upstream](../crates/upstream.md)。

开启 `proxy_protocol = true` 后，`$remote_addr`、`$client_ip`、访问日志 `{remote}`、[`ip_restriction`](../plugins/ip_restriction.md)、[`limit`](../plugins/limit.md) 及监听器 `allow_ips` / `deny_ips` 都会自动使用头里的真实访客 IP。

### `frp` + Pingap 配置示例（TCP + PROXY protocol v2）

VPS 端（`frps.toml`）：

```toml
bindPort = 7000
auth.method = "token"
auth.token = "replace-with-strong-shared-secret"
```

内网端（`frpc.toml`）：

```toml
serverAddr = "203.0.113.10"
serverPort = 7000
auth.method = "token"
auth.token = "replace-with-strong-shared-secret"

[[proxies]]
name = "pingap-https"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8443
remotePort = 443
transport.proxyProtocolVersion = "v2"
```

内网 Pingap（`/etc/pingap/conf/frp.toml`）：

```toml
[basic]
# 必须包含 frpc 的本地连接地址；否则启用 proxy_protocol = true 会校验失败
trusted_proxies = ["127.0.0.1", "::1"]

[certificates.app_tls]
domains = "app.example.com"
acme = "lets_encrypt"
dns_challenge = true
dns_provider = "cf"
dns_service_url = "https://api.cloudflare.com?token=$ENV:CF_TOKEN"

[upstreams.homelab_app]
addrs = ["127.0.0.1:8080"]
# 可选：仅当后端自身也会读取 PROXY protocol 头时开启
# send_proxy_protocol = "v2"

[locations.app]
host = "app.example.com"
path = "/"
upstream = "homelab_app"
enable_reverse_proxy_headers = true

[servers.frp_tls]
addr = "127.0.0.1:8443"
global_certificates = true
enabled_h2 = true
proxy_protocol = true
access_log = "combined"
locations = ["app"]
```

如果使用 `frp` 的 `type = "http"` 而非 `type = "tcp"`，请勿开启 `proxy_protocol = true`：让 `frpc` 转发到明文 HTTP 监听（`127.0.0.1:6188`），保留 `trusted_proxies = ["127.0.0.1"]`，并在 location 中配置 `X-Real-IP: $client_ip` 与 `X-Forwarded-Proto: $forwarded_proto`。

---

## 保护 Web 管理后台（`--admin` / `PINGAP_ADMIN_*`）

Pingap 的管理后台可以查看和修改整份配置——包括 TLS 私钥、API 密钥和上游地址。**绝不能**像普通业务一样把它直接挂在公网隧道上裸奔。

### 为什么非环回地址与明文 HTTP 上的管理后台风险极高

正如 [`admin` 插件文档](../plugins/admin.md#不设凭据时) 中所述：

1. **未设凭据时的告警与非环回地址防护失效：**
   如果启动 `--admin` 时未配置任何凭据（`authorizations`、`readonly_authorizations`、`tokens`、`readonly_tokens` 均为空），Pingap 会在启动时输出警告：
   > `the admin has no credentials: whoever reaches this address can read and replace the configuration, private keys included.`
   并且，Pingap 针对无凭据管理后台的 DNS 重绑定（`Host` 校验）与跨站防护**仅对到达 loopback 接口（`127.0.0.1` / `::1`）的连接生效**。一旦监听在非环回地址（如 `0.0.0.0:3018`、局域网 IP，或者运行在 Docker 容器中——哪怕只映射了宿主机 `127.0.0.1`），容器/网络侧收到的连接不再是 loopback，域名校验不会触发。更关键的是，如果 `cloudflared` 或 `frpc` 把公网隧道请求转发到 `127.0.0.1:3018`，Pingap 看到的只是本地连接，未设凭据的管理后台会直接暴露给整个互联网。
2. **Bearer 凭证切勿走明文 HTTP 跨网传输：**
   Admin API 使用带时间戳的 SHA-256 签名令牌（`Authorization: <token>:<unix-seconds>`），属于 bearer 凭证，不要通过不可信网络上的明文 HTTP 传输。

### 推荐的管理后台部署方式

1. **仅限局域网 / SSH / VPN 访问，不接入任何公网隧道（强烈推荐）：**
   - 在宿主机上绑定 `--admin=user:StrongPassword@127.0.0.1:3018`，或在 NAS/Docker 中配置 `PINGAP_ADMIN_ADDR=0.0.0.0:3018` 并务必设置 `PINGAP_ADMIN_USER` 与强密码 `PINGAP_ADMIN_PASSWORD`（同时限制 `3018` 仅内网可达）。
   - **不要**在 `cloudflared` 的 `ingress` 规则或 `frpc.toml` 中添加指向 `3018` 的规则。
   - 远程维护时使用 SSH 端口转发（`ssh -L 3018:127.0.0.1:3018 user@homelab`）、WireGuard 或 Tailscale。

2. **如确需通过 Cloudflare Tunnel 远程管理：**
   - 为管理域名（如 `pingap-admin.example.com`）启用 **Cloudflare Access**（Zero Trust 身份验证 / 邮箱 / OIDC / 客户端证书策略），确保未通过身份校验的公网请求在 Cloudflare 边缘即被拦截，根本不会进入隧道。
   - 保留 Pingap 自身的认证凭据（`PINGAP_ADMIN_USER` + `PINGAP_ADMIN_PASSWORD` 或 `[plugins.admin]` 的 `authorizations`），形成纵深防御。
   - 可将 `[plugins.admin]` 挂载在独立 location 上并叠加 [`ip_restriction`](../plugins/ip_restriction.md)（仅放行隧道/内网来源 IP），同时确保管理路径不会被通配符公网规则意外代理出去。

---

## 上线前检查清单

1. **严格校验配置语法与键名：**

   ```bash
   pingap -c /etc/pingap/conf -t --strict
   ```

2. **确认真实客户端 IP 透传正常：**
   检查 Pingap 访问日志中的 `{client_ip}` 和 `{remote}`，或通过回显上游验证看到的 IP 是访客真实公网 IP，而不是 `127.0.0.1` 或隧道容器网桥 IP。

3. **确认管理后台未暴露在公网：**
   使用手机流量等外部网络访问业务域名与管理路径，确认未受 Cloudflare Access 或 VPN 保护的入口无法打开 `/api/basic` 或管理登录页。

4. **延伸阅读：**
   - [NAS 部署指南（群晖 DSM & Unraid）](https://github.com/vicanso/pingap/tree/main/packaging/nas)
   - [macOS LaunchDaemon 部署](https://github.com/vicanso/pingap/tree/main/packaging/macos)
   - [配置参考](../crates/config.md) · [使用示例](./examples.md)
