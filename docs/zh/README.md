# Pingap

<p class="hero-logo"><img src="../../asset/pingap-logo.png" alt="Pingap" width="96" height="96" /></p>

基于 [Cloudflare Pingora](https://github.com/cloudflare/pingora) 的高性能反向代理，支持配置热更新、Web 管理界面与 30+ 插件（认证、限流、缓存、可观测性等）。

| | |
| --- | --- |
| **从这里开始** | [快速开始](#快速开始docker) · [独立开发者手册](guide/solo-developer.md) · [插件](plugins/) · [组件](crates/) · [架构](guide/modules.md) · [示例](guide/examples.md) |
| **链接** | [English](/) · [GitHub](https://github.com/vicanso/pingap) · [Releases](https://github.com/vicanso/pingap/releases) |

## 核心特性

- **高性能** — Rust + Pingora；HTTP/1.1、HTTP/2、gRPC-Web
- **热更新** — 零停机配置变更（`--autoreload` / `--autorestart`）
- **Web 管理** — 在 UI 中管理 server、location、upstream 与插件
- **插件** — 认证、访问控制、限流、缓存、CORS、静态文件等
- **服务发现** — 静态列表、DNS、Docker 标签、透明代理
- **ACME** — Let's Encrypt HTTP-01 与 DNS-01（含通配符）
- **可观测性** — Prometheus、OpenTelemetry、访问日志、JA4 TLS 指纹、Pyroscope、Sentry

## 快速开始（Docker）

```yaml
# docker-compose.yml
services:
  pingap:
    image: vicanso/pingap:latest # 也可用 latest-distroless（二进制相同，不含 shell）
    container_name: pingap-instance
    restart: always
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./pingap_data:/opt/pingap
    environment:
      - PINGAP_CONF=/opt/pingap/conf
      - PINGAP_ADMIN_ADDR=0.0.0.0:80/pingap
      - PINGAP_ADMIN_USER=pingap
      - PINGAP_ADMIN_PASSWORD=<YourSecurePassword>
    command: ["pingap", "--autoreload"]
```

```bash
mkdir pingap_data
docker compose up -d
# 管理后台: http://localhost/pingap
```

正式发布镜像标签有 `latest`、`full`、`rustls-full` 与 `<版本>[-full|-rustls-full]`；`main` 每日构建标签为 `nightly`、`nightly-full`、`nightly-rustls-full`（均提供 `-distroless` 变体）。

### 安装二进制

```bash
curl -sSL https://raw.githubusercontent.com/vicanso/pingap/main/install.sh | sh
# 完整特性构建: PINGAP_FULL=1 sh
# rustls TLS 后端（Linux，含全部特性）: PINGAP_TLS=rustls sh
# 同时安装 systemd 服务（Linux）: PINGAP_SERVICE=1 sh
# 每日构建（nightly）: PINGAP_VERSION=nightly sh
```

### 一条命令启动 HTTPS 代理

```bash
# 证书向 Let's Encrypt 申请
pingap --domain=pingap.io --upstream=192.168.1.1:3000

# 或使用自己的证书
pingap --domain=pingap.io --upstream=192.168.1.1:3000 --cert=/etc/ssl/pingap.io
```

不带 `--cert` 时，Pingap 通过 HTTP-01 质询向 Let's Encrypt 申请证书，因此 `pingap.io` 必须解析到本机，且 80 端口可从公网访问。签发的证书保存在 `~/.pingap/acme/<domains>.toml`，重启时复用——申请有速率限制，请勿删除。其余一切仍来自命令行：改动 `--upstream` 在下次启动时生效，不影响证书。

`--cert` 接受证书文件本身或其所在目录——常见的 `fullchain.pem` / `privkey.pem`、`cert.pem` / `key.pem` 与 `tls.crt` / `tls.key` 布局会自动识别，其他命名用 `--key` 指定。有证书时监听默认为 `0.0.0.0:443`，既无证书也无域名时为 `0.0.0.0:80`，`--addr` 可覆盖。`--upstream` 为逗号分隔的后端列表，`--domain` 为逗号分隔的主机名（省略则以明文 http 服务所有主机），未列出的主机的请求返回 404。

默认情况下配置在每次启动时于内存中生成，因此不能通过管理界面持久化修改；如需落盘接管到管理后台，可追加 `--save-conf <path>`（支持文件、目录或 `etcd://` 地址），将生成的配置保存并以该存储启动，之后即可用 `--conf` 加载。超出单个 server 的需求请使用 `--conf`，它不能与这些参数同时使用。

## 架构（crates）

```mermaid
graph TD
    acme --> certificate
    acme --> config
    acme --> core
    cache --> core
    certificate --> config
    certificate --> core
    certificate --> util
    config --> core
    config --> discovery
    config --> util
    discovery --> core
    health --> util
    imageoptim --> config
    imageoptim --> core
    imageoptim --> plugin
    location --> config
    location --> core
    logger --> core
    logger --> util
    performance --> cache
    performance --> core
    performance --> location
    performance --> upstream
    plugin --> cache
    plugin --> config
    plugin --> core
    plugin --> util
    proxy --> acme
    proxy --> cache
    proxy --> certificate
    proxy --> config
    proxy --> core
    proxy --> location
    proxy --> logger
    proxy --> otel
    proxy --> performance
    proxy --> upstream
    proxy --> util
    upstream --> config
    upstream --> core
    upstream --> discovery
    upstream --> health
    upstream --> util
    webhook --> core
```

完整模块关系见 [架构](guide/modules.md)。

## 插件分类

| 分类 | 插件 |
| --- | --- |
| 认证 | `basic_auth`, `key_auth`, `jwt`, `combined_auth`, `hmac_auth`, `forward_auth`, `oidc`, `csrf` |
| 访问控制 | `ip_restriction`, `referer_restriction`, `ua_restriction`, `ja4_restriction`, `geo_restriction`, `uri_block`, `maintenance` |
| 流量控制 | `limit`, `traffic_splitting`, `mirror`, `cache`, `bandwidth_limit` |
| 内容 | `compression`, `accept_encoding`, `directory`, `sub_filter`, `request_headers`, `response_headers`, `cors`, `redirect`, `error_page`, `image_optim` |
| 运维 | `ping`, `health`, `mock`, `request_id`, `stats`, `admin` |

完整索引与配置说明：**[插件](plugins/)**。

## 配置示例

```toml
[servers.main]
addr = "0.0.0.0:6188"
locations = ["api"]

[locations.api]
upstream = "api"
path = "/api"
plugins = ["compression", "jwtAuth"]

[upstreams.api]
addrs = ["10.0.0.1:8080", "10.0.0.2:8080"]
discovery = "dns"
update_frequency = "30s"

[plugins.jwtAuth]
category = "jwt"
header = "Authorization"
secret = "change-me"
algorithm = "HS256"

[plugins.compression]
category = "compression"
gzip_level = 6
br_level = 6
zstd_level = 3
```

支持 **TOML**、**HCL** 与 **KDL**。详见 [pingap-config](crates/config.md)。

## 请求生命周期

插件在代理流水线中的**某一个**步骤运行：

| 步骤 | 时机 | 典型用途 |
| --- | --- | --- |
| `early_request` | 读完请求头、路由之前 | Accept-Encoding、压缩协商 |
| `request` | 匹配到 location 之后 | 认证、限流、缓存、静态文件 |
| `proxy_upstream` | 选择后端之前 | 不应在缓存命中时执行的检查 |
| `upstream_response` | 上游响应头到达时 | 头改写、响应体变换 |
| `response` | 发往客户端之前 | 响应头、sub_filter |

代理只在 `Plugin::step()` 等于当前回调时调用 `handle_request`，默认是 `request`。`directory`、`limit`、`mirror`、`mock`、`request_headers`、`request_id`、`stats` 可以配成 `request` 或 `proxy_upstream`，其他值是配置错误。不读取 `step` 的插件固定在自己的步骤：多数是 `request`，`accept_encoding`、`compression`、`image_optim` 是 `early_request`。

详见 [pingap-proxy](crates/proxy.md) 与 [插件生命周期](plugins/#生命周期步骤)。

## 动态配置

- **热更新（`--autoreload`）**：多数变更（upstream、location、插件等）约 10 秒内就地生效，无需重启。容器环境推荐。
- **平滑重启（`-a` / `--autorestart`）**：监听端口等基础变更时做零停机优雅重启。
- **严格模式（`--strict`）**：不认识的键或分段默认只告警并忽略；加上 `--strict` 后是错误，`pingap -t --strict` 会因此失败（建议在 CI 里使用），运行中的进程也不接受带有这种键的重载。
- **检查与预览（`-t`、`--diff`）**：`pingap -c conf -t` 会构建每个 upstream、location、插件、证书和 server（包括 TLS 设置），不绑定端口。`pingap -c conf --diff new-conf` 输出用 `new-conf` 替换 `conf` 后会发生的变化，密钥显示为校验值。
- **从环境变量和文件读取密钥**：配置里任何文本值都可以整体写成 `$ENV:NAME` 或 `$FILE:/path`，在加载运行用的配置时被替换；admin、`--to-hcl`、`--sync` 保留原样。详见[配置](crates/config.md)。

## 许可证

Apache-2.0。见 [LICENSE](https://github.com/vicanso/pingap/blob/main/LICENSE)。
