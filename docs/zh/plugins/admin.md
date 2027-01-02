# admin

提供内嵌 Web 管理界面与配置 REST API。位于 `pingap` 二进制（`src/plugin/admin.rs`），因为需要配置管理器、证书/上游提供者与重启机制。

- **步骤：** `request`（固定）
- **注册名：** `admin`

多数人从不手写本插件——`--admin` 命令行标志会构建等价配置。显式声明用于把管理 UI 挂在已有 server 的路径前缀下。

## 配置

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | 必须为 `admin`。 |
| `path` | string | `""` | 管理 UI 挂载的 URL 前缀。尾部 `/` 会去掉。 |
| `authorizations` | string[] | `[]` | `user:password` 的 Base64，用户名和密码都不能为空，其他内容会被拒绝。**它和 `readonly_authorizations`、两个 token 列表都为空时，完全没有认证。** |
| `readonly_authorizations` | string[] | `[]` | 格式相同，只能查看、不能修改的账号。 |
| `tokens` | string[] | `[]` | API token，每项是 `名称:<token 的 sha256 十六进制>`。 |
| `readonly_tokens` | string[] | `[]` | 格式相同，只能读取、不能修改的 token。 |
| `max_age` | duration | `2d` | 签名令牌的有效期，从令牌里带的时间算起。 |
| `ip_fail_limit` | int | `10` | 每 IP 失败次数上限，之后封锁 5 分钟。 |
| `enable_mcp` | bool | `false` | 可选启用位于 `<path>/api/mcp` 的无状态 MCP Streamable HTTP 接口。 |
| `totp_secret` | string | `""` | 可选 Base32 RFC 6238 TOTP 密钥（6 位数字、30 秒周期、允许 `±1` 步偏移），为密码登录开启双因素认证（也可通过环境变量 `PINGAP_ADMIN_TOTP_SECRET` 设置）。 |

## 通过命令行

```bash
pingap -c /opt/pingap/conf --admin=pingap:123123@127.0.0.1:3018

# or, mounted under a prefix on an existing listener
pingap -c /opt/pingap/conf --admin=pingap:123123@0.0.0.0:80/pingap
```

等价环境变量：`PINGAP_ADMIN_ADDR`、`PINGAP_ADMIN_USER`、`PINGAP_ADMIN_PASSWORD`。机器上的其他用户能看到进程列表时，建议用环境变量：进程的命令行是公开的，环境变量不是。优雅重启时同样如此——来自环境变量的设置（这三个，以及 `PINGAP_CONF`）由新进程继承，不会被写成命令行参数。

其他账号写在地址后面的参数里，每种有几个就写几次：

```bash
pingap -c /opt/pingap/conf \
  --admin="pingap:123123@127.0.0.1:3018?readonly=bob:s3cret&token=ci:5e88...d8&readonly_token=monitor:9c2b...7d&enable_mcp=true"
```

| 参数 | 含义 |
| --- | --- |
| `readonly` | 只能看、不能改的账号：`user:password`，或者它的 Base64。 |
| `token` | 可写的 API token：`名称:<token 的 sha256>`。 |
| `readonly_token` | 只读的 API token。 |
| `max_age` | 一次登录的有效期（默认 `2d`）。 |
| `enable_mcp` | 是否启用 MCP 接口（`true`/`1` 开启，`false`/`0` 关闭；默认 `false`）。 |
| `totp_secret` | Base32 TOTP 密钥，用于开启后台登录双因素认证（推荐在生产环境中改用 `PINGAP_ADMIN_TOTP_SECRET`）。 |

它们就是插件的 `readonly_authorizations`、`tokens`、`readonly_tokens`（见下文），校验规则也相同。`PINGAP_ADMIN_ADDR` 同样可以带这些参数。写在这里的密码中，`&`、`#`、`%` 要用百分号编码（`%26`、`%23`、`%25`）；其他字符（包括 `+`）按原样读取。

凭证写成 `user:password`，或者在用户名的位置写 `user:password` 的 Base64。只有用户名、没有密码，且用户名又不是这样的 Base64 值时（`--admin=root@127.0.0.1:3018`）是错误，进程不会启动。在 URL 里有特殊含义的字符用百分号编码（`p@ss` 写成 `p%40ss`），密码取解码后的值。

## 作为插件

```toml
[plugins.admin]
category = "admin"
path = "/pingap"
authorizations = ["cGluZ2FwOjEyMzEyMw=="]   # pingap:123123
max_age = "1h"
ip_fail_limit = 5
enable_mcp = true

[locations.admin]
path = "/pingap"
plugins = ["admin"]
weight = 2000

[servers.main]
addr = "0.0.0.0:80"
locations = ["admin", "app"]
```

## 认证

API 不使用 HTTP Basic。每个请求携带：

```
Authorization: <token>:<unix-seconds>
token = hex(sha256("<user>:<password>:<unix-seconds>"))
```

按代理的时钟，`<unix-seconds>` 不能早于 `max_age` 之前，也不能比现在超前 5 分钟以上（`max_age` 更小时以它为准）。这 5 分钟是留给两边时钟误差的。浏览器的时钟比代理快出这么多（或者代理的时钟慢了这么多）时，密码正确也登录不了：这时的 `401` 会在响应体里说明原因，登录页会显示出来，而且不计入登录失败次数，因为根本没有比对凭据。以前这个时间往前往后都允许 `max_age`，所以用两天后的时间做出来的令牌能用四天。令牌按常量时间比较，Web UI 在登录后为你计算。

admin 前缀下的路径分两类。`/api` 及其下的路径是接口，一律需要令牌。其余路径都是内嵌界面的文件，无需认证即可访问（登录页要靠它们加载），没有对应文件时返回 `404`。接口只能通过 `/api` 访问：不带该前缀的 `/configs/...` 不会被当成接口处理。

登录失败达到 `ip_fail_limit` 次后，该 IP 会收到 `403 Forbidden, too many failures` 并封锁 5 分钟。只有带了 `Authorization` 但校验不通过的 API 请求才算一次登录失败；不带凭据的请求返回 `401`，不计数，所以页面在令牌过期后继续轮询不会把用户锁在外面。因为所带的时间太旧或超前而被拒绝的请求同样不计。封锁只作用于 API：UI 的静态文件照常加载，admin 与业务共用一个 server 时，admin 前缀之外的路径不受影响。

## 角色、API token 与审计日志

```toml
[plugins.admin]
category = "admin"
authorizations = ["YWxpY2U6czNjcmV0"]            # alice:s3cret —— 可以修改
readonly_authorizations = ["Ym9iOnMzY3JldA=="]   # bob:s3cret   —— 只能查看
tokens = ["deploy:4f0a...e1"]                    # 名称:sha256(token)
readonly_tokens = ["monitor:9c2b...7d"]
```

- **只读**的账号和 token 可以访问接口的全部 `GET`，不能做任何修改：`/configs` 下的 `POST`、`DELETE`（包括导入）、`POST /restart`、`POST /cache/purge` 以及 `POST /traffic/clear` 返回 `403 Forbidden, this account is read-only`。通过 `/api/configs*`、`/api/config-history*` 和 `/api/configs/snapshots` 返回的配置密钥字段、凭据、私钥/证书以及解析后的 `$ENV:`/`$FILE:` 引用值，会对只读账号和 token 遮蔽为 `crc32:` 校验和；可写账号仍可查看原始值。界面上不再显示这类账号做不了的操作——保存、删除、新建、导入、恢复历史版本、重启——并提示当前账号是只读的。这只是为了看的人方便：这类账号能做什么由接口决定，和页面显示什么无关。
- 一个用户名只能出现在两个列表之一，token 的名称不能重复。只配了只读的账号或 token、没有任何可写的时，插件会被拒绝：那样谁也改不了任何东西。
- **API token** 给不经过登录页的调用方用——部署脚本、监控：

  ```bash
  token=$(openssl rand -hex 32)                 # 把它交给脚本
  printf %s "$token" | shasum -a 256            # 把它写进配置
  curl -H "Authorization: Bearer $token" http://127.0.0.1:3018/api/configs/upstream
  ```

  配置里存的是摘要而不是 token 本身，所以读到配置的人拿不到 token；它有多长就有多难猜，所以应该用工具生成而不是自己想一个。删掉对应的那一项就是吊销，随插件重载生效，不用动密码。不认识的 token 和错误的密码一样算一次登录失败，计入 `ip_fail_limit`。
- **每次修改都会留下一行**应用日志，被拒绝的也算：

  ```text
  INFO main::admin: admin audit user="alice" ip="10.0.0.7" method="POST" path="/configs/upstream/api" status=204
  INFO main::admin: admin audit user="token:monitor" ip="10.0.0.9" method="POST" path="/restart" status=403
  ```

  `user` 是账号名，token 是 `token:<名称>`，没有配凭据的 admin 是 `anonymous`；`ip` 是统计登录失败时用的那个地址。具体改了什么在重载时的输出里——日志行 `current config diff from hot reload config` 和 webhook 的 `diff_config` 通知——那里有差异内容，凭据已遮蔽。
- **页面和接口的响应**都带 `X-Frame-Options: DENY` 和 `Content-Security-Policy: frame-ancestors 'none'`（别的网站不能把它们嵌进 frame，再把在那边的点击变成这边的点击），以及 `X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。由 server 自己的错误页回答的错误（`/api/aes`、`/api/config-history` 收到解析不了的请求）不带这些头。
- `--admin` 参数里写一个可写账号，另外三类写在地址后面的参数里（见上文）。
- **历史记录。** 配置开启 `enable_history=true`（见 [pingap-config](../crates/config.md)）之后，每个条目的页面上可以看到它之前的版本——最新的在前，带着各自被替换的时间——并可以一键把条目恢复成当时的样子。文件配置的每一种布局和 etcd 都支持。每个条目最多显示 20 个版本；和后一个版本相同的不重复显示。

还没有的：除上面这条之外针对页面本身的内容安全策略。

## 不设凭据时

`--admin=127.0.0.1:3018`（不带用户名和密码）是在自己机器上运行 admin 的常见方式。此时 API 对任何到达它的请求都会应答，而这台机器上的浏览器会替用户打开的每一个页面把请求送到它面前。以下两类请求会以 `403` 拒绝，启动日志里也会有一条 admin 没有凭据的警告：

- **来自其他站点的写入。** 其他站点的页面可以发出一个它读不到应答的 `POST`（表单，或 `no-cors` 模式的 `fetch`），而保存配置或触发重启只需要请求被执行。`GET`/`HEAD` 以外的请求，只要浏览器标明它来自其他源就拒绝：`Sec-Fetch-Site` 不是 `same-origin` 或 `none`；浏览器不发送这个头时（访问 localhost 以外的明文 http 地址），则要求 `Origin` 与请求的 `Host` 一致。两个头都没有的客户端（例如 `curl`）不是浏览器，正常处理。
- **不属于本机的域名。** 页面所在的域名被其所有者改指向 `127.0.0.1`（DNS 重绑定）之后，在浏览器看来它就是 admin 自己的页面，可以读出配置和其中的私钥。对于从 loopback 地址进来的连接，`Host` 必须是 IP 地址、`localhost` 或 `.localhost` 下的名字；其他名字访问整个 API 都会被拒绝。UI 的静态文件仍然可以访问。

设置了凭据之后这两条都不再适用：每个请求都需要的令牌，其他站点的页面加不上这个请求头，重绑定的页面也不知道密钥。loopback 上不设凭据的 admin 如果确实要通过域名访问（同一台机器上的反向代理原样转发 `Host`、`/etc/hosts` 里的条目），解决办法同样是设置用户名和密码。

监听在网络地址上且不设凭据的 admin 不在保护范围内：它通过网络里的任意名字被访问，名字无从校验，能连上的人都能使用。容器里的 admin 把端口发布到宿主机的 `127.0.0.1` 也属于这种情况：在容器内部，连接到达的是容器自己的地址而不是 loopback，域名校验不会生效。这种情况请设置凭据。

## API

所有路由相对于 `<path>/api`。

请求体最多读取 8 MiB，超过时返回 `413`。

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/configs/{category}` | 读取某类别配置（`/configs` 与 `/configs/toml` 会附带各条目规范 SHA-256 摘要 `digests`） |
| `GET` | `/configs/{category}/{name}` | 读取单个配置条目并在响应头返回 `ETag`（不存在时返回 `404`） |
| `POST` | `/configs/{category}/{name}` | 创建或更新一条（返回新 `ETag`）。支持可选 `If-Match` / `If-None-Match: *` 实现基于 **Entry Digest** 的单条目乐观并发控制（冲突返回 `409 Conflict` 与最新条目）；传入 `?dry_run=1`（或 `true`）可只校验不落盘，并返回 `{ valid, updated_categories, diff, restart_required, left_for_restart, restart_unsupported }` |
| `POST` | `/configs/import` | 导入整份配置（支持 TOML、HCL 或 KDL）；传入 `?dry_run=1`（或 `true`）可只校验并返回变更预览而不保存 |
| `POST` | `/configs/diff` | 校验候选整份配置（TOML、HCL 或 KDL）而不落盘，返回 `{ valid, updated_categories, diff, restart_required, left_for_restart, restart_unsupported }` |
| `GET` | `/configs/snapshots` | 列出内存中保留的最近至多 20 份完整配置快照（`{ snapshots: [{ id, created_at, source, remark, hash, lines, toml }] }`）；只读账号和 token 收到的 `toml` 中密钥会遮蔽为 `crc32:` 校验和 |
| `POST` | `/configs/snapshots` | 手动为当前已存储配置生成一份内存快照（可选 JSON 请求体 `{ remark }`） |
| `POST` | `/configs/quick-site` | 原子化创建一个完整站点（Upstream、Location、可选证书/推荐插件及 Server 绑定） |
| `POST` | `/configs/apply-plugin-preset` | 原子化创建或复用预设插件、可选保存为 `storages` 中的 `plugin_preset` 模板，并挂载到多个目标 Location |
| `DELETE` | `/configs/{category}/{name}` | 删除一条（支持可选 `If-Match` / `If-None-Match: *`，不匹配返回 `409 Conflict`） |
| `GET` | `/config-history/{category}/{name}` | 历史版本（存储后端支持时） |
| `GET` | `/basic` | 进程信息、启用特性（含 TLS 后端名 `openssl` / `rustls`）、支持的插件、上游健康、`mcp_enabled`、`totp_enabled`、`admin_insecure_http`，以及 `restart_unsupported`：这个进程为什么不能从这里重启（`container`、`foreground`、`platform`），能重启时为空 |
| `GET` | `/portal` | 返回已开启 `portal_show = true` 的服务门户卡片（传 `?include_all=1` 可返回全部 location），含健康状态、后端数与近 1 小时可用率 |
| `POST` | `/notifications/test` | 在 `$ENV:`/`$FILE:` 引用展开前将可选覆盖字段合并到已存储的 `basic` webhook 配置上并发送测试通知（仅可写凭证，空字符串会清空对应可选字段；返回 `200 {"ok": true}`、`400` 或 `502`） |
| `POST` | `/logout` | 注销并清理 `pingap_totp` 双因素会话 Cookie（返回 `204`，同时清理挂载路径与根路径 Cookie） |
| `GET` | `/debug/requests` | 查询实时采样请求环形缓冲区（支持 `host`、`status`、`path_prefix`、`location`、`method`、`limit`、`sample_rate`、`lease_secs`；只读凭证自动遮蔽敏感查询参数且不能修改 `sample_rate`） |
| `GET` | `/debug/requests/stream` | SSE（`text/event-stream`）实时请求流，显式关闭下游 HTTP 压缩，带并发订阅数上限保护（`429`）、15 秒心跳、只读敏感查询参数遮蔽与客户端断开立即清理订阅者 |
| `GET` | `/bans` | 查看当前生效的自动及手动 IP 封禁列表 |
| `POST` | `/bans` | 手动封禁 IP（`{ ip, duration_secs?, reason? }`，仅可写凭证；会触发 `auto_ban` webhook 通知） |
| `DELETE` | `/bans/{ip}` | 解除 URL 编码后的 IP 封禁（仅可写凭证） |
| `GET` / `POST` | `/backup` | 导出全量 `pingap-backup-v1` 备份包（保留 `$ENV:`/`$FILE:`、ACME `.toml`、Local CA 根证书与私钥文件及流量快照），传入 `{ passphrase }` 可加密为 `pingap-backup-encrypted-v1`（仅可写凭证，只读返回 `403`） |
| `POST` | `/restore` | 执行完整配置校验（含 `validate_stored`）、差异预览（`?dry_run=1`，返回 `items_removed` 与 `local_ca_files_count`），或先落盘配置再原子恢复 ACME / Local CA 文件、写入 `before_restore` 快照并触发热更新（`{ backup, passphrase? }`，仅可写凭证） |
| `GET` | `/cache/status` | 查看活跃内存与磁盘缓存后端的实时状态（容量、磁盘占用、Hit/Miss/Stale/Revalidate/Expired/Bypass 原子计数、命中率、元索引条目数以及关联的 `cache` 插件与路由） |
| `POST` | `/cache/lookup` | 按 URL 或原始 Key 无副作用探测缓存条目元数据（状态码、响应头、新鲜度与剩余 TTL、`Cache-Tag`、响应体字节大小、存储层级及分片清单，支持传入 `plugin`/`location` 上下文；只读账号下自动遮蔽敏感头） |
| `POST` | `/cache/purge` | 按 `url`（精确含编码/Vary 变体与分片或 `/*` 前缀）、`key`、`tag`、`namespace` 或 `clear_all: true` 清理缓存（支持传入 `plugin`/`location` 上下文），并同步广播集群失效事件 |
| `GET` | `/traffic` | 读取内存及本地持久化的多窗口流量统计（支持 `?window=15m\|1h\|24h\|7d`，默认 `15m`）：返回 `enabled`、`memory_bytes`、`persistence_enabled`、`persisted_path`、`requests`、状态码统计、`rx_bytes`/`tx_bytes`、延迟统计、按域名（`hosts`）/路由（`locations`）/上游（`upstreams`）多维度分解、四层 `streams` 汇总及 `cache_memory_evictions` |
| `POST` | `/traffic/clear` | 清空全部内存统计窗口并删除本地持久化快照文件（仅可写凭证可用） |
| `GET` | `/certificates` | 已加载证书的 `domains`、`acme`、`not_after`、`not_before`、`issuer`、`issuer_cn`、`is_ca`、`ocsp_stapling`、`ocsp_stapled`、`chain_count` 与 `renewal_days`。不包含证书本身和私钥：以前这两项都在响应里，配置里只写了文件路径的私钥也会从文件里读出来返回。 |
| `GET` | `/certificates/local-ca` | 返回 Pingap 内置本地 Root CA 公钥证书 PEM 与各系统信任安装命令（`{ pem, instructions }`，缺失时自动生成，绝不返回 `rootCA-key.pem`；只读与可写凭证均可调用） |
| `POST` | `/aes` | UI 用于密钥的 AES 加解密辅助 |
| `POST` | `/convert-config` | 将 Nginx 配置或 Caddyfile（`{ format, content, files? }`）转换为 Pingap TOML 与转换告警（`{ toml, warnings }`）供导入前预览；可选 `files` 映射用于在内存中展开 `include` / `import` 与 `.htpasswd` 引用 |
| `POST` | `/debug/route-match` | 无副作用仿真请求路由匹配（复用真实 `normalize_path`、`HostIndex`、条件匹配与 `rewrite`），返回命中路由、插件链与各候选规则判定原因 |
| `GET` | `/debug/events` | 从按类别独立隔离（每类最多 200 条）的内存诊断环中读取近期事件（支持 `kind=5xx` / `slow` / `stream_error` / `dry_run` / `reload_fail`、`limit=1..200`） |
| `POST` | `/mcp` | 无状态 MCP Streamable HTTP 接口（JSON-RPC 2.0，`protocolVersion: "2025-03-26"`）。需配置 `enable_mcp = true` 开启（未启用返回 `404`，非 `POST` 请求返回 `405` 与 `Allow: POST`） |
| `POST` | `/restart` | 触发优雅重启。做不了重启时返回 `400` 并说明原因：pingap 在前台运行或是容器的第一个进程、不是 Linux、新增的监听地址绑不上、接替的进程起不来 |

`/basic` 描述的是进程本身：其中的 `user`、`group`、`config_hash` 取自运行中的配置，而不是存储里的；UI 每隔几秒请求一次，所以它不读存储。控制面板节点不运行配置：那里的 `user`、`group` 每次请求时从存储读取，`config_hash` 是空配置的哈希。

`{category}` 为 `basic`、`server`、`stream`、`location`、`upstream`、`plugin`、`certificate`、`storage` 之一。向其他分类 `POST` 返回 `400`（UI 保存 basic 配置时用的名字 `pingap` 等同于 `basic`）。

### 单条目乐观并发控制（`Entry Digest`）

- `GET /api/configs` 与 `GET /api/configs/full` 会返回按分类和条目名组织的 `digests` 映射（规范化 TOML 条目的 SHA-256 十六进制摘要；只读账号和只读 token 收到的摘要基于遮蔽后的值计算）。`GET /api/configs/{category}/{name}` 会在 `ETag` 响应头中返回该条目的摘要，`POST` 保存成功后也会在响应头返回更新后的 `ETag`。
- **渐进兼容：** 未携带 `If-Match` / `If-None-Match` 的既有自动化脚本仍可无条件写入；携带 `If-Match`（支持强/弱 `ETag`、逗号分隔列表或 `*`）或 `If-None-Match: *` 的 `POST` 与 `DELETE` 请求仅校验目标条目自身摘要——并发修改其他条目互不冲突。
- 摘要不匹配（或底层 `etcd` 键值在读取与事务提交之间发生并发修改）时，接口返回 `409 Conflict`、当前 `ETag` 响应头以及结构化 JSON `{ code: "conflict", message, category, name, expected_digest, current_digest, current_config }`。Web 管理 UI 在保存与删除时会自动携带前置头，并在发生 `409` 冲突时弹出对比弹窗，支持**刷新最新配置**或**强制覆盖/删除**。

### 写入时的校验

如果写入之后存储里的配置通不过 `pingap -t`，`POST` 会以 `400` 拒绝。校验的不只是这一个条目：还包括条目之间的引用（location 的 upstream 和插件、server 的 location），以及只有构建条目才能发现的问题——编译不过的路径或域名正则、类型写错的插件选项、与证书不配对的私钥。`POST /configs/import` 按同样的方式校验，导入的内容本身必须是一份完整有效的配置；内容为空，或者顶层出现 pingap 不认识的分段（把 `[upstreams.x]` 写成 `[upstream.x]`）时会被拒绝，否则存储里的配置会被整体替换成空的。

校验时会像启动时那样构建 upstream、location、插件和证书，但不会影响正在运行的代理：`cache` 插件的校验不创建目录，也不改动正在使用的缓存后端。校验可能要解析域名、读取文件，所以不在处理请求的工作线程上执行。

“写入之后的配置”带来两点：

- 被引用的条目要先存在：先建 upstream，再建引用它的 location。
- 存储里的配置本来就无效时（手工改过，或由旧版本写入），只要条目本身能解析就接受修改，这样可以通过 admin 逐条修复。配置恢复有效之后，完整校验重新生效。

被其他条目引用的条目不能 `DELETE`：被 location、stream 或 `traffic_splitting` 插件引用的 upstream、被 server 列出的 location、被 location 列出的插件、被 `includes` 引用的 storage。检查读的是存储里的配置，而不是进程当前运行的配置，所以在控制面板节点和没有开 `--autoreload` 的节点上同样有效。

```bash
TS=$(date +%s)
TOKEN=$(printf 'pingap:123123:%s' "$TS" | shasum -a 256 | cut -d' ' -f1)
curl -H "Authorization: $TOKEN:$TS" http://127.0.0.1:3018/api/basic
```

## MCP 服务

配置 `enable_mcp = true`（或 `--admin ...?enable_mcp=true`）后，Pingap 会在 `POST <path>/api/mcp` 暴露无状态的 MCP Streamable HTTP 接口（`protocolVersion: "2025-03-26"`，JSON-RPC 2.0）。默认 `enable_mcp` 为 `false`，访问 `/api/mcp` 返回 `404`；启用后非 `POST` 请求返回 `405 Method Not Allowed` 与 `Allow: POST`。

该接口完全复用 Admin REST API 的认证体系、IP 失败封锁、无凭证跨站与域名校验、8 MiB 请求体上限、配置全量校验、快照记录、只读密钥遮蔽与审计日志。

### 客户端配置示例

在 admin 插件中配置只读（`readonly_tokens`）或可写（`tokens`）Bearer API token，并在 MCP 客户端中指向 `<path>/api/mcp`：

```json
{
  "mcpServers": {
    "pingap": {
      "url": "http://127.0.0.1:3018/api/mcp",
      "headers": {
        "Authorization": "Bearer <your-api-token>"
      }
    }
  }
}
```

### 工具与资源概览

- **只读工具（14 个，只读和可写凭证均可调用）：**
  `get_basic`、`get_config`（支持可选 `name` 查询单个条目及其 `digest`，或 `include_digests: true` 返回分类摘要映射）、`get_traffic`（支持可选 `window`：`'15m'`、`'1h'`、`'24h'` 或 `'7d'`）、`list_certificates`、`get_recent_events`（支持按 `all`、`5xx`、`slow`、`stream_error`、`dry_run`、`reload_fail` 在按类型隔离的 200 条诊断环中检索）、`get_recent_requests`（按 `host`、`status`、`path_prefix`、`location`、`method`、`limit` 与可选 `lease_secs` `0..=30`（默认 `15`）检索实时采样请求；只读凭证自动遮蔽敏感查询参数）、`list_banned_ips`（读取当前内存封禁列表）、`simulate_route_match`、`convert_config`、`list_snapshots`、`get_config_history`、`get_upstreams_status`（对应 `GET /api/upstreams/status`，返回每个 upstream 的健康/总计数以及各后端健康状态、熔断器状态与滑动窗口请求/失败率）、`get_cache_status`（对应 `GET /api/cache/status`）、`lookup_cache`（对应 `POST /api/cache/lookup`，无副作用探测缓存元数据）。
- **变更工具（9 个，仅限可写凭证）：**
  `preview_config_diff`、`upsert_config`（支持可选 `expected_digest`：摘要值/`ETag`、`""` 表示仅允许新建、`"*"` 表示仅允许更新；成功返回 `{ saved, category, name, digest }`，冲突返回含 `current_digest` 与 `current_config` 的工具错误）、`delete_config`（支持可选 `expected_digest`）、`quick_site`、`apply_plugin_preset`、`create_snapshot`（创建并持久化带可选 `remark` 的手动全量配置快照）、`restore_snapshot`、`purge_cache`（对应 `POST /api/cache/purge`，按 `url`/`key`/`tag`/`namespace` 或 `clear_all` 清理缓存并同步集群失效广播，支持可选 `plugin`/`location` 上下文）、`clear_traffic`（对应 `POST /api/traffic/clear`，清空全部内存统计桶并删除本地持久化快照文件）。
- **资源与模板：**
  - `pingap://basic`（`application/json`）
  - `pingap://config/full`（`application/toml`，只读凭证下密钥遮蔽为 `crc32:`）
  - `pingap://traffic`（`application/json`）
  - `pingap://certificates`（`application/json`）
  - `pingap://schema/{category}`（`application/json`，返回 `basic`、`server`、`stream`、`location`、`upstream`、`certificate`、`storage` 的已排序已知字段列表）

### 只读限制与安全边界

- **只读工具过滤与密钥遮蔽：** 使用 `readonly_authorizations` 或 `readonly_tokens` 时，`tools/list` 仅返回 14 个只读工具；`get_config`、`get_config_history`、`list_snapshots` 与 `pingap://config/full` 中的密钥字段及解析后的 `$ENV:`/`$FILE:` 引用值都会遮蔽为 `crc32:` 校验和；任何调用变更工具的请求都会被拒绝并以状态 `403` 记入管理审计日志。
- **禁止修改或删除 `admin` 插件：** `upsert_config`、`delete_config`、`quick_site`、`apply_plugin_preset` 与 `restore_snapshot` 均禁止创建、修改、覆盖、挂载或删除 `category = "admin"` 插件（`restore_snapshot` 要求快照中的 `admin` 插件集合与当前已存储配置完全一致），越权尝试会被拒绝并审计为 `403`。
- **不暴露服务重启：** MCP 不提供也不接受任何服务重启工具（调用 `restart_server` 返回 JSON-RPC 错误）。当 `preview_config_diff` 或 `dry_run: true` 返回 `restart_required = true` 时，请通过 Web 管理界面或 `POST /api/restart` 执行重启。

## 双因素认证（TOTP）与明文监听告警

- 配置 `totp_secret`（或环境变量 `PINGAP_ADMIN_TOTP_SECRET`）且存在用户名密码账号（`authorizations` 或 `readonly_authorizations`）时，`/api/basic` 返回 `totp_enabled: true`（仅使用 API Token 时为 `false`）。
- 账号密码登录除携带签名 `Authorization` 外，还需提供绑定了 `(username, password_hash, expiry)` 的签名会话（`X-Pingap-Totp-Session` 请求头或 `pingap_totp` `HttpOnly` Cookie，作用域绑定管理路径且 TLS 下附加 `; Secure`）或 6 位 `X-Pingap-Totp` 动态码。动态码在 90 秒重放窗口内仅限单次有效；携带 `X-Pingap-Totp-Interactive: true` 的交互式登录会要求现场核验新的 6 位动态码，账号改密会立即作废旧会话，可通过 `POST /api/logout` 注销 Cookie，缺失或错误时返回 `401` 与 `X-Pingap-Totp-Required: true`（非空错误验证码计入 `ip_fail_limit`）。`Authorization: Bearer ...` API Token 保持豁免。
- 当管理端以非回环地址（如 `0.0.0.0`、`::` 或局域网/公网 IP，不含 Unix Socket）且未启用 TLS 明文监听时，启动阶段会打印 `warn` 日志并在 `/api/basic` 暴露 `admin_insecure_http: true`。

## 控制面板模式

`pingap --cp --admin=user:pass@127.0.0.1:3018` 只运行管理节点：在共享后端（通常是 etcd）管理配置，自身不代理流量。数据面实例监视同一后端并热更新。

控制面板节点写入时只校验条目之间的引用和 location 的匹配规则，不构建 upstream、插件和证书，也不按自身构建包含哪些插件类别来判断配置：构建需要读取文件（`ca`、以路径给出的证书），而这些文件在实际运行配置的机器上。如果存储里的配置引用了控制面板节点上根本没有的文件，这份配置在该节点上整体通不过校验，此时写入只做逐条校验。

存储里的配置有一项对控制面板节点自身生效：`basic.trusted_proxies`。登录失败是按客户端地址统计的，节点放在 ingress 后面、又没有把 ingress 列进这一项时，客户端地址就是 ingress 的地址：任何人的登录失败都算在所有人头上，5 分钟内 10 次就把所有管理员锁在外面。节点在启动时读取这一项，之后每分钟读一次，通过它修改基础配置时也会立即读取。

这就是数据面用的那份列表，在这里的含义也一样：从列表里的地址连进来的，它说客户端是谁就信谁。如果列的是一个网段——比如把整个子网写进去——那么这个网段里能直接连到 admin 端口的客户端（比如同网段的一个 pod），就可以自己指定登录失败记在哪个地址上：每猜一次换一个地址，或者填上某个管理员的地址把他锁在外面。所以这里应该写代理本身的地址，而不是它们所在的网段；这些网段里的其他机器也不应该能直接访问控制面板节点。

## 使用说明

- **空的 `authorizations` 会禁用认证。** 切勿把此类实例暴露到 localhost 之外；此时哪些请求会被拒绝、哪些不会，见[不设凭据时](#不设凭据时)。
- API 可改证书、上游与 server，并可重启进程。绑定私有接口，或在 admin location 前加 [`ip_restriction`](ip_restriction.md)。
- 经 API 写入的配置进入 `-c` 指向的后端。仅用 `--upstream` 启动的无配置文件快速启动运行在内存存储中，UI 无法持久化修改配置；如同时传入 `--save-conf <path>`，则会自动落盘并以该文件/etcd 存储运行，之后即可在管理后台继续编辑。
- `POST /api/configs/quick-site`（对应 Web Admin 仪表盘与 Servers 页的**快速建站向导**）可在单次请求中原子化校验并生成 Upstream、Location、可选 TLS 证书、可选压缩/安全头插件与 Server 绑定。
- 令牌嵌入时间戳但不绑定请求；它是 bearer 凭证。请通过 TLS 提供管理 UI。
- `/configs/{category}/{name}` 与 `/config-history/{category}/{name}` 都需要 name 段；省略会返回错误而非结果。
