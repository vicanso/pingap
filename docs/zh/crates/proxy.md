# Pingap Proxy

[Pingap](https://github.com/vicanso/pingap) 的 HTTP 代理引擎。本 crate 实现 pingora 的 `ProxyHttp` trait，是路由、插件分发、上游选择、缓存、追踪与访问日志真正接线的地方。其他 `pingap-*` crate 都汇入此处；`pingap` 二进制是构建配置并交给本 crate 的薄壳。

## 职责

- 把 `PingapConfig` 变成具体监听器（`ServerConf`），含 TLS 参数、HTTP/2、TCP keepalive、`SO_REUSEPORT` 与 TCP Fast Open。
- 将每个请求匹配到 `Location`，再经其匹配到 `Upstream`。
- 在正确的生命周期步骤运行插件并尊重其决策。
- 拥有每请求 `Ctx`：时序、连接细节、上游状态、缓存状态与日志变量。
- 产出访问日志、`Server-Timing` 头、Prometheus 指标与 OpenTelemetry span。
- 用可配置 HTML 模板渲染错误页。

## 请求生命周期

`server.rs` 将 pingora 回调映射到 Pingap 的 `PluginStep`：

```
                  ┌──────────────────────────────────────────┐
   client ───────▶│ early_request_filter                     │  PluginStep::EarlyRequest
                  ├──────────────────────────────────────────┤
                  │ request_filter        (location matched) │  PluginStep::Request
                  ├──────────────────────────────────────────┤
                  │ proxy_upstream_filter                    │  PluginStep::ProxyUpstream
                  ├──────────────────────────────────────────┤
                  │ upstream_peer         (backend selected) │
                  │ upstream_request_filter                  │
                  ├──────────────────────────────────────────┤
                  │ upstream_response_filter                 │  PluginStep::UpstreamResponse
                  ├──────────────────────────────────────────┤
                  │ response_filter / response_body_filter   │  PluginStep::Response
                  ├──────────────────────────────────────────┤
   client ◀───────│ logging                                  │
                  └──────────────────────────────────────────┘
```

不是插件步骤但运维上重要的额外钩子：

| Callback | Role |
| --- | --- |
| `upstream_peer` | 选择后端并应用 location 的重试预算（`max_retries`、`max_retry_window`）、备用上游（`fallback_upstream`）和超时（`connection_timeout`、`read_timeout`、`write_timeout`，各自替代 upstream 上的同名设置） |
| `connected_to_upstream` | 记录复用、TCP 连接与 TLS 握手时序 |
| `request_body_filter` | 强制 location 的 `client_max_body_size`。`101` 之后客户端发来的是隧道数据而不是请求体，不受这个上限约束：WebSocket 可以发送任意多的数据 |
| `fail_to_proxy` | 对失败分类，并用配置的模板渲染错误页（见[错误响应](#错误响应)） |

插件在请求的**恰好一个**步骤运行。配置插件未实现的步骤是静默空操作——见 [pingap-plugin](../plugins/#生命周期步骤)。

在 `EarlyRequest` 步骤直接应答的插件会在此结束请求。pingora 只允许请求在 `request_filter` 处停止，因此该步骤会识别已经发出的响应，后续步骤不会再叠加执行。

在任何读取发生之前，`early_request_filter` 会把请求的多个 `Cookie` 头合并成一个。HTTP/2 允许客户端把 Cookie 拆成多个头字段发送（RFC 9113 8.2.3），只看第一个字段的读取方（`cookie` 方式的 `jwt`、`csrf`、粘性 Cookie、`match_cookies`、访问日志的 `{~name}`）会漏掉其余的。转发给上游的也是合并后的单个字段。

`X-Request-Id`（以及 tracing 特性的 `X-Trace-Id` / `X-Span-Id`）在 `response_filter` 里写到发给客户端的响应上，不属于缓存保存的内容，所以命中缓存的响应带的是当前请求的 ID。

插件直接返回的响应，如果按定义没有响应体（`HEAD`、`204`、`304`），写完响应头就结束。后两个状态码也不会带自动生成的 `Content-Length`。

`$proxy_add_x_forwarded_for`（`enable_reverse_proxy_headers` 设置的也是它）是请求里所有 `X-Forwarded-For` 行按顺序拼接，再加上对端地址。前置代理把自己的条目单独写成一行，与追加到已有行的效果相同。

`enable_reverse_proxy_headers` 按 nginx 的常见写法设置五个头，用的也是同名变量：`X-Real-IP: $remote_addr`、`X-Forwarded-For: $proxy_add_x_forwarded_for`、`X-Forwarded-Proto: $scheme`、`X-Forwarded-Host: $host`、`X-Forwarded-Port: $server_port`。每一项都取自当前连接。

### 前面有负载均衡器时

前面有一层终结 TLS 的负载均衡器时，Pingap 看到的连接是负载均衡器的：`$remote_addr` 是它的地址，`$scheme` 是 `http`，上游据此会不停地重定向到 `https`。把负载均衡器列进 `basic.trusted_proxies`，再在 location 上设置客户端自己的值，就像在 nginx 里改用 `$http_x_forwarded_proto` 一样：

```toml
[basic]
trusted_proxies = ["10.0.0.0/8"]

[locations.app]
upstream = "app"
enable_reverse_proxy_headers = true
proxy_set_headers = [
    "X-Real-IP: $client_ip",
    "X-Forwarded-Proto: $forwarded_proto",
    "X-Forwarded-Port: $forwarded_port",
]
```

`proxy_set_headers` 在默认值之后应用，会覆盖它们。

| Variable | Value |
| --- | --- |
| `$client_ip` | 客户端地址：可信代理转发的地址，否则是对端地址 |
| `$forwarded_proto` | 代理的 `X-Forwarded-Proto` 给出的 `http` 或 `https`，否则是当前连接的协议 |
| `$forwarded_port` | 代理的 `X-Forwarded-Port`；没有时是代理给出的协议的默认端口（`443`、`80`）；再否则是当前监听的端口 |
| `$forwarded_host` | 代理的 `X-Forwarded-Host`（形式上是一个域名时才采用），否则是当前请求的域名 |

没有经过可信代理的请求——或者没有配置 `trusted_proxies` 时的所有请求——得到的都是当前连接的值：这时转发头只是请求自己的说法。

- 头里有多个值（`https, http`）时取第一个，也就是代理链上最靠近客户端的那一端。最靠近客户端的代理必须自己**写入**这个头；如果它只是透传客户端带来的值，或者只在后面追加，就等于替客户端的说法做了担保。
- `$forwarded_host` 只在前面的代理确实会写 `X-Forwarded-Host` 时使用。会设置这个头的代理不多，不设置的代理会把客户端发来的值原样传下去——而上游可能用它来拼链接，包括重置密码的链接。

这些变量也可以用在请求头、响应头插件里。

### PROXY protocol

工作在连接层的负载均衡器（云厂商的 NLB、TCP 模式的 HAProxy）不会写 `X-Forwarded-For`。它用自己的一个头说明客户端是谁，放在客户端发来的所有内容之前，包括 TLS 握手。server 配上 `proxy_protocol = true` 就会读取它：

```toml
[basic]
trusted_proxies = ["10.0.0.0/8"]      # 负载均衡器连过来时用的地址

[servers.web]
addr = "0.0.0.0:443"
global_certificates = true
proxy_protocol = true
```

- 头里的地址成为这条连接的地址：`$remote_addr`、访问日志的 `{remote}`、`$client_ip`，以及各插件按地址做的判断和限流，用的都是它。不需要再配别的。
- v1（文本）和 v2（二进制）都支持，带不带 TLS 的监听都可以，HTTP/1.1 和 HTTP/2 都可以。v2 的 `LOCAL` 和 v1 的 `UNKNOWN`（负载均衡器自己的连接，比如健康检查）不改变连接的地址。
- 只读取 `basic.trusted_proxies` 里的地址发来的头：谁能发这个头，谁就能自称是任何人。没配这个列表就开 `proxy_protocol` 是配置错误。直接连上来并发送这个头的客户端得到的结果和不读取这个头的 server 一样：`400`，在 TLS 监听上则是握手失败。
- 可信代理没有发这个头时照常服务，地址就是它自己的，所以不会说这个协议的健康检查仍然能通过。以头的样子开始、实际又不是头的内容会让连接被关闭。
- 可信代理的连接按它最先到达的字节来判断，不管这些字节什么时候来：有的负载均衡器要等客户端发出第一个字节才把头一起送过来，而客户端可能早早就把连接建好了。一分钟内什么都没收到的连接会被关闭。
- 只在连接开始时读一次。长连接上后续请求前面再出现的同样内容不是头，而是一个格式错误的请求。
- 头里的目的地址（客户端连的那个地址）没有使用：`$server_addr` 和 `$server_port` 仍是本监听的。
- **不带** TLS 的监听开了 `proxy_protocol` 时，该 server 不上报“被淘汰的上游连接空闲了多久”这项指标。
- 收到的头本身不会转发给上游。上游配置 `send_proxy_protocol = "v1"` 或 `"v2"` 后，会为它建立的每条连接写一个自己的头，其中的客户端地址就是本 server 从收到的头里取得的地址：见 [upstream](upstream.md)。
- **入站 PROXY protocol v2 TLV 解析**：当来自可信代理的 v2 头附带 TLV 扩展（`ALPN`、`AUTHORITY`、`UNIQUE_ID`、`NETNS`、`SSL` 子 TLV、`AWS` VPCE ID 或自定义 TLV；`NOOP` 会被忽略）时，Pingap 会把它们解析到当前连接上：
  - 在 `proxy_set_headers` 与 [`request_headers`](../plugins/request_headers.md) 插件中可使用 `$proxy_protocol_alpn`、`$proxy_protocol_authority`、`$proxy_protocol_unique_id`、`$proxy_protocol_netns`、`$proxy_protocol_tls_version`、`$proxy_protocol_tls_cn`、`$proxy_protocol_tls_cipher`、`$proxy_protocol_aws_vpce_id`，以及按十六进制或十进制类型读取的 `$proxy_protocol_tlv_0x..`（如 `$proxy_protocol_tlv_0xE1`，返回可打印 ASCII 或 `0x<hex>`）。与 `$tls_client_*` 相同，当连接上没有对应 TLV 时会写入空值，避免客户端自带同名请求头伪造。
  - 在 HTTP 访问日志中可使用 `{:proxy_protocol_alpn}`、`{:proxy_protocol_authority}`、`{:proxy_protocol_unique_id}`、`{:proxy_protocol_netns}`、`{:proxy_protocol_tls_version}`、`{:proxy_protocol_tls_cn}`、`{:proxy_protocol_tls_cipher}` 与 `{:proxy_protocol_aws_vpce_id}`（四层 stream 访问日志中对应 `{pp_*}`）。

### 客户端证书（双向 TLS）

配了 `tls_client_ca` 的 server 会在 TLS 握手时向每个客户端要证书，并用这个 CA 校验：

```toml
[servers.devices]
addr = "0.0.0.0:8443"
global_certificates = true
tls_client_ca = "/etc/pingap/device-ca.pem"   # 文件路径、base64 或 PEM 本身
# tls_client_auth = "optional"                # 默认 "require"
locations = ["devices"]

[locations.devices]
upstream = "devices"
proxy_set_headers = [
    "X-Client-Subject: $tls_client_subject",
    "X-Client-Fingerprint: $tls_client_fingerprint",
    "X-Client-Verified: $tls_client_verified",
]
```

| `tls_client_auth` | 客户端没有出示证书 | 证书校验不通过 |
| --- | --- | --- |
| `require`（默认） | 握手失败 | 握手失败 |
| `optional` | 放行，`$tls_client_verified` 为 `false` | 握手失败 |

不是这个 CA 签发的、已过期或尚未生效的证书，根本到不了请求这一步。`optional` 下两类客户端由 location 或插件去区分，代理自己不做区分。

| 变量 | 访问日志 | 取值 |
| --- | --- | --- |
| `$tls_client_subject` | `{:tls_client_subject}` | 证书的 subject，按证书里的顺序：`O=Example, CN=device-42`。值里的 `,`、`+`、`"`、`` \ ``、`<`、`>`、`;`、`=` 前面会加上 `` \ ``（RFC 4514 的写法），所以一个值冒充不了名字里的另一段 |
| `$tls_client_fingerprint` | `{:tls_client_fingerprint}` | 证书的 SHA-256，小写十六进制 |
| `$tls_client_serial` | `{:tls_client_serial}` | 证书序列号，小写十六进制：即 `openssl x509 -noout -serial` 输出的小写形式 |
| `$tls_client_verified` | `{:tls_client_verified}` | 客户端出示了证书时为 `true`，没有出示时为 `false` |

- 作为请求头的值时，客户端没有证书的情况下前三项是**空值**，请求头照样会被设置：客户端自己带来的同名头会被替换掉，不会像是代理担保过一样传给上游。这说的是 `proxy_set_headers` 和 `request_headers` 插件的 `set_headers`，凡是上游会读这些头的 location 都要用它们设置。`proxy_add_headers`、`add_headers`、`set_headers_not_exists` 会保留客户端带来的值，这里不能用。
- 证书属于连接：同一连接上的每个请求、HTTP/2 连接上的每个流，拿到的是同一张。
- **配置热更新与文件自动重载**：在任意开启了 `global_certificates = true` 的 server 上，修改 `tls_client_ca`、`tls_client_auth`、`tls_client_crl`，或直接修改磁盘上引用的 CA/CRL 文件，在 OpenSSL 与 `tls-rustls` 双后端下均可于 `--autoreload` / `--autorestart` 期间就地热更新，立即对新建 TLS 握手生效而不中断已有连接。（仅开关 `global_certificates` 本身仍需重启。）
- **按 SNI 覆盖（`openssl` 构建）**：单个 `[certificates.*]` 条目可以覆盖监听器的客户端 CA/模式/CRL，或以 `tls_client_auth = "none"` 显式豁免；见 [pingap-certificate](certificate.md#按证书-sni-校验客户端证书-双向-tls)。
- **无条件 `421 Misdirected Request` 连接合并与空 SNI 防护**：无论是否启用 `strict_sni`，只要当前 TLS 监听器启用了 mTLS 策略或任意已加载证书覆盖了客户端校验策略，`early_request_filter` 都会把请求 `Host` 解析出的目标策略与当前连接握手实际生效的策略对比（并在目标要求 `require` 时确认连接已实际出示通过校验的客户端证书）。任意不一致——包括跨策略的 HTTP/2 连接复用或客户端省略 SNI 的请求——都会立即返回 `421 Misdirected Request`。
- **`tls_client_crl`**：支持 PEM 文件路径、base64 编码 PEM 或原始 PEM，包含一条或多条 X.509 证书吊销列表（需配合 `tls_client_ca`）。会在双向 TLS 握手期间检查吊销状态，OpenSSL（`CRL_CHECK`）与 rustls（`WebPkiClientVerifier` 终端证书吊销检查）两种后端均支持；无效或非 CRL 的 PEM 会在校验或启动时报错。
- 两种 TLS 后端都支持。`pingap -t` 会读取 CA（以及内联 CRL），解析不了时报错。

上游的中间响应（如 `103 Early Hints`）会原样转发给客户端。响应阶段的插件、访问日志与指标里的状态码、上游耗时都以最终响应为准；`101` 视为最终响应，因为它结束了 HTTP 交互。

## 路由

请求按请求目标里的路径来路由。请求目标不是 HTTP 规定的几种形式之一——路径（`/a?b=1`）、URL（`http://host/a`）或 `*`——时，在路由之前就返回 `400`。不带开头斜杠的 `GET robots.txt HTTP/1.1` 以前会被当成 `/` 来路由、执行插件和缓存，发给上游的却是 `robots.txt`：`GET secret/report` 可以绕过 `/secret` 这个 location 上的插件，这类目标得到的 `404` 还可能被缓存成首页。

挂到 server 的 location 按权重降序排序一次，主机、路径与匹配条件全部成立的第一个获胜。权重为 `LocationConf` 中显式 `weight` 或推导值：

| Component | Weight |
| --- | --- |
| 精确路径（`=/api`） | 1024 |
| 前缀路径（`/api`） | 512 |
| 正则路径（`~^/api`） | 256 |
| 路径长度 | + 最多 64 |
| 精确主机 | + 128 |
| 正则主机 | + 主机字符串长度 |

因此 `=/api/health` 胜过 `/api` 胜过 `~^/api/.*`，带主机限定的 location 胜过其他相同但不带主机的。

无匹配时请求以 `404` 结束，错误信息为 `No matching location, host:<host>`。

匹配到的 location 只有在通过 `client_max_body_size` 检查之后才把请求计入 `max_processing` 限制，计入的每个请求在结束时都会扣回（`429` 也一样）；被 `413` 拒绝的请求不会触碰计数。

## 错误响应

`fail_to_proxy` 把 pingora 错误转成状态码，并在客户端仍在时返回页面：location 上的 [`error_page`](../plugins/error_page.md) 插件为这个状态码配了页面就用它的，否则用 server 的错误模板渲染：

| 失败 | 状态码 | 是否写页面 |
| --- | --- | --- |
| location 或插件以某状态码拒绝请求 | 该状态码 | 是 |
| 上游超时：连接、TLS 握手、读或写 | 504 | 是 |
| 上游的其他失败：连接被拒绝或重置、响应无法解析 | 502 | 是 |
| 下游读超时（`downstream_read_timeout`） | 408 | 是 |
| 请求头格式错误 | 400 | 是 |
| 客户端关闭连接、socket 读写失败或写超时 | 499 | 否 |
| 其他 | 500 | 是 |

`499` 是 nginx 表示客户端已离开的状态码。它会记录到访问日志与指标中，但不会向已断开或卡住的连接写任何内容，事件以 `info` 而非 `error` 级别记录，因为服务端无需修复什么。插件自己写出的响应也是如此——客户端取消了 [`directory`](../plugins/directory.md) 的下载——HTTP/2 下客户端重置流也是如此：以前这两种情况都会以 error 级别记成代理自身的失败（`fail to proxy`、`500`）。一旦最终响应头已发出，之后的失败（例如上游在响应体中途断开）保留客户端实际看到的状态码，且不会向响应体追加任何内容，与 pingora 自身错误响应的规则一致。

`HEAD` 请求只收到错误页的响应头（含 `Content-Length`），不带响应体。

每次失败只由 pingap 记录一条日志，包含客户端地址、方法、主机与路径、pingora 错误类型和状态码；pingora 对同一错误的日志被抑制。`5xx` 以 `error` 级别记录；`4xx`（域名没有对应的 location、请求体超限、location 达到 `max_processing`）是请求方的问题，以 `info` 级别记录（`request refused`）——以前一律是 `error`，扫描流量或被限流的客户端每个请求都会刷一行。

请求在转发之前就被拒绝时（域名没有对应的 location、被插件或限制拒绝），只要请求已经完整读入，错误页发出之后连接保持打开，被拒绝的客户端不必为每个请求重新建连（和 TLS 握手）。请求体还没读完时连接会关闭，请求格式错误或读超时之后也一样。转发途中的失败（没有健康的后端、连接或读取出错、超时）之后连接同样关闭：这种情况下不管错误页怎么写 pingora 都会结束连接，所以错误页带的是 `Connection: close`。

pingap 自身产生的状态码对应的响应头只构建一次然后克隆。

## Server 配置

```toml
[servers.main]
addr = "0.0.0.0:443,[::]:443"
locations = ["api", "web"]
threads = 4
global_certificates = true
ja4 = true
enabled_h2 = true
access_log = "combined"
enable_server_timing = true
tls_min_version = "tlsv1.2"
tls_max_version = "tlsv1.3"
tls_cipher_list = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
tls_ciphersuites = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"
prometheus_metrics = "/metrics"
otlp_exporter = "http://otel-collector:4317"
reuse_port = true
tcp_fastopen = 4096
tcp_idle = "2m"
tcp_interval = "1m"
tcp_probe_count = 9
downstream_read_timeout = "30s"
downstream_write_timeout = "30s"
min_send_rate = "1kb"
total_drain_timeout = "10s"
allow_ips = ["10.0.0.0/8"]
deny_ips = ["192.0.2.0/24"]
modules = ["grpc-web"]
```

部分说明：

- `addr` 可接受逗号分隔的多个监听地址，对应一个逻辑 server。其中可以有一个 unix socket，写作 `unix:/绝对路径`（`127.0.0.1:6188,unix:/var/run/pingap.sock`）。它可以和同一 server 的 TCP 地址共用证书，走 TLS。`tcp_fastopen`、keepalive 和 `reuse_port` 只作用于这些 TCP 地址，unix socket 没有这几项。套接字文件按 pingora 的默认权限 `0666` 创建，没有另一项配置可以改它。`unix:80` 仍然是主机 `unix` 的 80 端口。相对路径、带空格的路径和抽象命名空间（`unix:@name`）会被拒绝。Windows 构建没有 unix socket，这种写法是配置错误。
- `tcp_idle`、`tcp_interval`、`tcp_probe_count`、`tcp_user_timeout`（仅 Linux）四项只要配置了其中一项，就会对接入的连接开启 TCP keepalive。没有配置的项取内核默认值（空闲 7200s、探测间隔 75s、探测 9 次），所以 `tcp_user_timeout` 可以单独设置。空闲时间和间隔按整秒生效，至少 `1s`；探测次数至少为 1。更小的值在配置校验时被拒绝，因为内核会在每个连接上拒绝它们。
- `global_certificates = true` 用 [pingap-certificate](certificate.md) 的动态 SNI 证书存储把监听器切到 TLS。否则为明文 HTTP，此时 `enabled_h2` 表示 h2c。客户端在握手里发送的 SNI 在该连接的每个请求上都可通过请求头/响应头中的 `$tls_server_name` 与访问日志中的 `{:tls_server_name}` 获取（未发 SNI 或明文 HTTP 时为空）。
- `strict_sni = true` 在 TLS 连接上请求的 `Host` 所选证书与握手时 SNI 所选证书不一致（或客户端未发送 SNI）时，在匹配 location 之前返回 `421 Misdirected Request`（RFC 9110 §15.5.20）。共享同一张通配符证书或多域名（SAN）证书的 HTTP/2 连接复用仍可正常通过；兜底默认证书（`is_default = true`）不会让未列出的域名视为匹配。需要 `global_certificates = true`，配置校验会检查。
- `tls_min_version` / `tls_max_version` / `tls_cipher_list` / `tls_ciphersuites` 仅在 **OpenSSL** 构建下生效。版本名接受 `tlsv1.1` / `tlsv1.2` / `tlsv1.3`（大小写不敏感，`TLSv1.2` 亦可）。`tls-rustls` 构建固定提供 TLS 1.2/1.3 与 rustls 默认密码套件；配置了这些字段会在启动 / `--test` / auto-restart 的配置校验阶段失败（见 [pingap-certificate](certificate.md)）。Admin UI 在 rustls 二进制上会禁用对应表单项。
- `keepalive_request_limit` 限制单个 HTTP/1.1 长连接最多服务的请求次数（`>= 1`），达到上限后由 Pingap 主动关闭连接。不设置则不限制单连接请求数；设置上限有助于在长连接场景下周期性回收连接内部缓冲。
- `h2_max_concurrent_streams`、`h2_max_header_list_size`、`h2_initial_window_size`、`h2_initial_connection_window_size` 与 `h2_idle_timeout` 调整监听器面向客户端的 HTTP/2 SETTINGS。不设置即沿用 pingora 的有界默认值（100 个并发流、64 KiB 请求头列表），它们限制单个客户端连接能占用的内存；gRPC 汇聚或大请求头的场景应有意识地调高，而不是去掉上限。
- `ja4 = true` 为每个客户端计算 JA4 TLS 指纹，见 [JA4 指纹](#ja4-指纹)。需要 `global_certificates = true`，配置校验会检查。
- `prometheus_metrics` 在本 server 上暴露 pull 端点；URL 值则配置 push 模式。未开启、pull 路径与 push URL 之间的所有切换均可通过 `--autoreload` 就地热更新。pull 端点和 server 上的其他路径一样：先执行（按 host 和 path）匹配到的 location 的请求阶段插件，所以挂了 `basic_auth` 或 `ip_restriction` 的 location 下的 `/metrics` 受它们保护，该 location 上自己应答请求的插件（`directory`、`mock`、`redirect`）也会应答这个路径。端点本身没有认证：匹配不到任何 location 的请求会直接拿到指标。如果 server 上的 location 都限定了 `host`，换一个 `Host` 的请求就匹配不到它们，所以要让端点对所有请求都受保护，需要给这个路径配一个不限定 host 的 location。
- `enable_server_timing` 添加由请求时序分解构建的 `Server-Timing` 响应头——便于诊断延迟来源。
- `allow_ips` / `deny_ips` 在接入连接后、TLS 握手与 HTTP 解析前执行连接级 IP/CIDR 访问控制（`deny_ips` 优先于 `allow_ips`；来自 `basic.trusted_proxies` 且启用入站 `proxy_protocol` 时按真实客户端地址判定）。
- `min_send_rate` 设置每秒向下游发送响应的最低速率（字节/秒，如 `"1kb"`），读取过慢导致低于该阈值的连接会被关闭（`set_min_send_rate`）。
- `total_drain_timeout` 限制关闭或跳过前排空未读客户端请求体允许的最长总耗时（如 `"10s"`，`set_total_drain_timeout`）。
- `error_template`（在 `[basic]` 下）替换内置 `error.html`。模板在 server 启动时解析一次，每次出错填入三个占位符：

  ```text
  {{version}}     pingap 版本
  {{error_type}}  pingora 的错误类型，同时作为 X-Pingap-EType 响应头发送
  {{content}}     给客户端的说明
  ```

  其他双花括号名称按字面文本保留；首字符为 `{` 的模板按 `application/json` 返回。

  `{{content}}` 只包含可以让客户端知道的内容。pingap 或插件主动返回的 `4xx`，内容是原因：哪个路由没有匹配、超过了哪项限制。其他情况（上游失败或 `5xx`）只给出状态码对应的文本，例如 `Bad Gateway`：错误本身带有上游地址等内部信息，只写入日志，不出现在页面上。各个值会按页面类型转义（HTML，或 JSON 字符串内部），因为原因里可能引用请求的 host 与路径。

## JA4 指纹

在 TLS server 上设置 `ja4 = true`，pingap 会根据客户端的 ClientHello 计算 [JA4](https://github.com/FoxIO-LLC/ja4) 指纹。指纹识别的是客户端的 TLS 实现，不受它声称的 `User-Agent` 影响：

```toml
[servers.main]
addr = "0.0.0.0:443"
global_certificates = true
ja4 = true
access_log = "{client_ip} {status} {:ja4}"

[locations.api]
upstream = "api"
proxy_set_headers = ["X-JA4: $ja4"]
```

| 位置 | 名称 | 值 |
| --- | --- | --- |
| 请求头与响应头 | `$ja4`（或 `:ja4`） | `JA4`，如 `t13d1516h2_8daaf6152771_e5627efa2ab1` |
| 访问日志 | `{:ja4}` | `JA4` |
| 访问日志 | `{:ja4_r}` | `JA4_r`：排序后的列表本身而非哈希 |
| 访问日志 | `{:ja4_o}` | `JA4_o`：按客户端发送顺序的列表计算哈希 |
| 访问日志 | `{:ja4_ro}` | `JA4_ro`：按发送顺序的列表，不做哈希 |
| [`limit`](../plugins/limit.md#按-tls-指纹) 插件 | `tag = "ja4"`、`tag = "ip_ja4"` | 按指纹，或按指纹加客户端地址计数 |
| [`ja4_restriction`](../plugins/ja4_restriction.md) 插件 | `ja4_list` | 按指纹放行或拒绝请求 |

在没有开启 `ja4 = true` 的 server 上用到指纹的配置，`pingap -t`、启动以及引入它的那次重载都会打印告警：这两个插件、用 `$ja4` 设置的请求头或响应头（`proxy_set_headers`、`proxy_add_headers`、请求头/响应头插件），以及访问日志里的 `{:ja4}`。那里的请求都没有指纹。对于已经运行在 TLS 模式（`global_certificates = true`）的 server，切换 `ja4` 支持就地热更新（开启后新建 TLS 连接立即采集，关闭后即使在复用的长连接上也会立即停止暴露 `$ja4`）；只有当运行中的明文 HTTP server 同时开启 `global_certificates = true` 与 `ja4 = true` 时仍需等待重启，该次重载仍会打印告警。

实现说明：

- 按 FoxIO 的 JA4 规范实现（TLS 客户端指纹，BSD 3-Clause 许可）。规范自带的样例就是四种形式的单元测试。JA4+ 的其他指纹未实现。
- ClientHello 在 TLS 握手之前从 TCP 流读取，这段代码由 pingora 的各个 TLS 后端共用，因此 OpenSSL 与 rustls 构建对同一客户端算出的值相同。读取的每个字节都会放回给握手使用。
- 除了读取握手本来就需要的 ClientHello，不会延迟或拒绝任何连接。5 秒内没有发完 ClientHello、超过 16 KiB、拆成多个 record 合计超过 18 KiB 或格式错误的客户端只是没有指纹；明文 HTTP 连接永远没有指纹。没有指纹时访问日志字段为空，用 `$ja4` 设置的请求头会回退为字面文本，与其他无法解析的变量一致。
- 被拆进多个 TLS 记录的 ClientHello 会先重组。使用 Encrypted Client Hello 时，线路上的是外层 ClientHello，指纹也按它计算。
- 指纹属于连接：keep-alive 或 HTTP/2 连接上的每个请求都带有它，连接关闭时释放。
- 开销是每个新 TLS 连接一次 ClientHello 解析和两次 SHA-256，外加每个请求一次查表。默认关闭。

## 四层 TCP、UDP 与 TLS SNI 透传（`[streams.*]`）

`StreamServer`、`StreamApp`（`stream.rs`）与 `UdpStreamService`（`udp_stream.rs`）实现原生四层转发监听器，与现有七层 HTTP `ProxyHttp` 流水线完全隔离：

```toml
[basic]
trusted_proxies = ["10.0.0.0/8"]

[upstreams.db_primary]
addrs = ["10.1.0.10:5432"]
health_check = "tcp://10.1.0.10:5432?connection_timeout=2s"
send_proxy_protocol = "v2"

[upstreams.tls_a]
addrs = ["10.1.0.20:8443"]

[upstreams.dns_backend]
addrs = ["10.1.0.30:53"]
# health_check = "none"        # 可选；仅由 UDP stream 引用且未显式配置时自动设为 "none"
# health_check = "udp://dns_backend?send=ping&expect=pong"

[streams.pg]
addr = "0.0.0.0:5432"
upstream = "db_primary"
fallback_upstream = "db_backup"  # 可选：主上游无健康后端或首连失败时回退一次
proxy_protocol = true
idle_timeout = "5m"
max_connections = 2000

[streams.tls_mux]
addr = "0.0.0.0:9443"
upstream = "db_primary"        # 可选：用于非 TLS 或未匹配 SNI 的回退上游
sni_routes = { "api.example.com" = "tls_a", "*.app.example.com" = "tls_a" }
sni_read_timeout = "5s"
# global_certificates = true   # 开启本地 TLS 终结与可选双向 TLS
# access_log = "combined"      # 可配置的四层访问日志
# send_proxy_protocol = "v2"   # 写出出站 PROXY protocol 头

[streams.dns_udp]
addr = "0.0.0.0:53"
protocol = "udp"
upstream = "dns_backend"
udp_responses = 1              # 当累计回包数 >= 1 × 请求数时回收 UDP Session
idle_timeout = "5s"
max_connections = 10000
# send_proxy_protocol = "v2"   # 为每个转发报文前置 PROXY v2 DGRAM 头
```

- **TLS SNI 透传与本地 TLS 终结**：未设置 `global_certificates` 而配置 `sni_routes` 时，Pingap 不持有任何 TLS 证书，仅在 `sni_read_timeout` 内预读客户端首包 TLS `ClientHello`（支持跨多 TLS Record 重组），经 `pingap_core::ja4::extract_sni` 提取 SNI 后按「精确域名（不区分大小写、去除末尾 `.`）> 最长泛域名（`*.domain`，不匹配根域名）> 可选默认 `upstream`」匹配目标上游，并在建连后原封不动重放已预读的字节。设置 `global_certificates = true` 后，监听器会改用 [pingap-certificate](certificate.md) 的动态证书存储本地终结 TLS（同时支持 OpenSSL 与 rustls）再将明文转发给上游，并支持 `tls_cipher_list`、`tls_ciphersuites`、`tls_min_version`、`tls_max_version`（仅 OpenSSL，`tls-rustls` 下校验拒绝）及双向 TLS（`tls_client_ca`、`tls_client_auth`、`tls_client_crl`，并在转发前拒绝策略不匹配的连接及 `acme-tls/1` 挑战会话）。
- **纯 TCP 与半关闭**：未配置 `sni_routes`（或非 TLS 流量回退到默认 `upstream`）时直接建立双向转发，正确传递 TCP `FIN` 半关闭并在多地址上游间执行建连失败切换。
- **四层 UDP 转发与 `UDP Session` 生命周期**：设置 `protocol = "udp"` 后，按客户端 `SocketAddr` 维护带单调空闲计时的有界临时 `UDP Session` 表。`udp_responses` 按请求数控制提前回收：`0` 表示发送即回收（发后即忘），`N` 表示在累计回包数 `responses >= N × requests` 时回收（如 DNS 设为 `1` 可安全并发查询），留空则等待 `idle_timeout`（默认 `30s`）；并发活跃会话受 `max_connections`（默认 `65536`）限制。仅被 UDP stream 引用且未显式配置 `health_check` 的上游自动设为 `"none"`（也支持 `udp://` 主动探测）。在 Linux 与 macOS 上，通配监听地址通过 `IP_PKTINFO` / `IPV6_RECVPKTINFO` 获取真实目的 IP 写入出站 PROXY v2 头并以匹配本机源地址回包。UDP 监听器在 `reuse_port` 未禁用时于 Unix 默认开启 `SO_REUSEPORT`，重启时旧进程先排空已入队请求并立即释放监听套接字以退出 `SO_REUSEPORT` 组，同时继续排流在途响应。配置校验会对 UDP 地址与通配范围做规范化重叠检查，同时按 `(protocol, addr)` 与 TCP 区分以便共享如 `:53` 端口。UDP 模式不支持 `sni_routes`、TLS 配置、入站 `proxy_protocol`、上游或流级别的 `send_proxy_protocol = "v1"`、TCP socket 调优参数及 `unix:` 地址。
- **PROXY protocol**：TCP stream 的入站 `proxy_protocol = true` 仅从 `basic.trusted_proxies` 读取 v1/v2 头（含 v2 TLV）并先于 `allow_ips` / `deny_ips` 生效；TCP stream 上的 `send_proxy_protocol = "v1"` / `"v2"` 或 UDP stream 上的 `send_proxy_protocol = "v2"`（经 `new_udp_proxy_protocol_v2_header` 编码 `V2_UDP4 = 0x12` / `V2_UDP6 = 0x22`）会在转发报文前写出真实客户端地址。
- **热重载边界**：`upstream`、`fallback_upstream`、`sni_routes`、`proxy_protocol`、`send_proxy_protocol`、`connect_timeout`、`idle_timeout`、`sni_read_timeout`、`max_connections`、`udp_responses`、`allow_ips`、`deny_ips`、`remark`、所有合法的 `access_log` 变更（含格式、过滤条件、文件/写入器目标切换、应用日志与开关，同时覆盖 TCP 与 UDP），以及在 `global_certificates = true` 保持开启时的 `tls_client_ca` / `tls_client_auth` / `tls_client_crl`（含磁盘 CA/CRL 文件更新）均可在 `--autoreload` 下平滑生效且不中断已有会话；`addr`、`protocol`、`threads`、`reuse_port`、TCP socket 参数、开关 `global_certificates` 或修改 TLS 密码套件/版本设置（`tls_cipher_list`、`tls_ciphersuites`、`tls_min_version`、`tls_max_version`）以及新增/删除 stream 项需要重启（记录在 `left_for_restart`）。
- **可观测性**：支持可配置的 `access_log`（预设 `combined` / `common` / `short` / `tiny` / `json` 与 `{stream}`、`{client_ip}`、`{client_addr}`、`{sni}`、`{upstream}`、`{backend}`、`{bytes_rx}`、`{bytes_tx}`、`{duration_ms}`、`{latency}`、`{result}`、`{tls_*}`、`{pp_*}` 等标签，见 [pingap-logger](logger.md#四层-stream-访问日志)），同时以 `pingap::stream_access` 输出结构化连接日志，并通过 Prometheus 导出 `pingap_stream_active_connections`、`pingap_stream_connections_total` 与 `pingap_stream_bytes_total` 指标。

## 每请求上下文

`Ctx` 携带请求累积的一切，是访问日志变量与 `$` 替换的读取源。记录的时序包括上游 TCP 连接、TLS 握手、上游处理与响应、缓存查找与锁、压缩与总服务时间。见 [pingap-core](core.md) 与 [pingap-logger](logger.md) 中的访问日志标签表。

## Features

| Feature | Effect |
| --- | --- |
| `openssl`（默认） | 经 pingora OpenSSL 终止下游 TLS；生效 server 级版本/密码套件 |
| `tls-rustls` | 经 pingora rustls 终止下游 TLS；上述 `tls_*` 字段在配置校验时拒绝 |
| `tracing` | 启用 `tracing.rs` 中的 OpenTelemetry span 集成与缓存指标 |

## 许可证

Apache-2.0。
