# cache

HTTP 响应缓存，后端可为内存 [TinyUFO](https://github.com/cloudflare/pingora/tree/main/tinyufo) 或文件存储，支持缓存键控制、惊群防护与 IP 限制的 `PURGE` 方法。

- **步骤：** `request`（固定）
- **注册名：** `cache`

## 配置

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | 必须为 `cache`。 |
| `directory` | string | 内存 | 空或 `memory://…` 选内存后端；其他值作为文件缓存目录。 |
| `namespace` | string | — | 隔离条目；文件后端时成为子目录。 |
| `headers` | string[] | — | 追加到缓存键的请求头（变体缓存）。每个头在键里占一个固定位置，请求没带这个头时位置也保留；值里的 `:` 写成 `%3A`，不会被当成两个位置之间的分隔。值在生成缓存键时读取，也就是所有 request 插件都运行完之后，见[缓存键里的请求头](#缓存键里的请求头)。 |
| `vary_headers` | string[] | — | 源站 `Vary` 响应头的白名单：只有这些请求头可以产生缓存变体。不设则按源站列出的全部处理。 |
| `max_ttl` | duration | — | 条目寿命上限，封顶上游 `Cache-Control`。 |
| `max_file_size` | bytesize | `1mb` | 大于此尺寸的响应不缓存。开启 `slice_size` 且未显式配置 `max_file_size` 时，单片上限默认取 `max(1mb, slice_size)`；显式配置时必须 `>= slice_size`。 |
| `lock` | duration | `1s` | 防惊群的缓存锁窗口。任意非零时长都有效；`0s` 关闭锁定。 |
| `lock_age` | duration | `lock` | 缓存锁的最长有效时间，超时后其他请求可接管回源（须大于 `0s`）；配置后替代 `lock` 作为锁时长（关闭锁仍使用 `lock = "0s"`）。 |
| `lock_timeout` | duration | — | 等待缓存锁的请求在放弃前最多等待的时长（须大于 `0s`）。 |
| `lock_retries` | int | `2` | 等锁的请求在放弃、自行回源之前重新查询缓存的次数。 |
| `eviction` | bool | `false` | `true` 附加 16 分片 LRU 淘汰管理器（仅内存后端有效；`memory://` 即使在 `eviction = false` 时也已通过 TinyUFO S3-FIFO 无锁执行 `max_size` 预算限制）。 |
| `predictor` | bool | `false` | `true` 启用可缓存性预测。 |
| `check_cache_control` | bool | `false` | 要求响应带 `Cache-Control`，否则不存储。 |
| `purge_ip_list` | string[] | `[]` | 允许发起 `PURGE` 的 IP / CIDR。既不是 IP 也不是 CIDR 的条目会在配置校验时报错。校验的是哪个地址见[谁可以清理](#谁可以清理)。 |
| `skip` | string | — | 路径+查询串的正则；匹配的请求完全绕过缓存。既按请求发来的路径匹配，也按解读后的路径匹配（去掉 `.`/`..` 段、合并重复的斜杠、解开百分号编码，和选择 location 时一样）：写 `^/api/` 时，`//api/me`、`/%61pi/me` 同样绕过缓存。 |
| `default_ttl` | duration | `1s` | 源站没有给出缓存时间时响应保留多久，适用于默认会缓存的那些状态码。`0s` 表示这些都不缓存。见[自定缓存时间](#自定缓存时间)。 |
| `status_ttl` | string[] | — | `状态码:时长`（`"404:10s"`、`"301:1h"`）：按状态码指定同样的时间，也可以指定默认不缓存的状态码。`0s` 表示该状态码不缓存。 |
| `bypass_headers` | string[] | — | 请求带其中任何一个头时，既不用缓存应答，也不存入缓存。 |
| `bypass_cookies` | string[] | — | 请求带其中任何一个 Cookie 时同上。 |
| `ignore_query` | string[] | — | 不计入缓存键的查询参数（`utm_source`、`fbclid`）。其余参数按名称排序。不能和 `query_allow` 同时配置。 |
| `query_allow` | string[] | — | 只有这些查询参数计入缓存键，按名称排序。 |
| `respect_client_no_cache` | bool | `false` | 为 `true` 时，客户端可以用 `Cache-Control: no-cache` 或 `max-age=0` 让缓存的内容先向源站重新验证。 |
| `cluster_purge` | bool | `true` | 使用 `etcd://` 配置存储时，将成功的 `PURGE` 操作广播给集群内其他实例同步清理对应条目或命名空间。 |
| `stale_if_error` | duration | — | 插件级出错兜底时间窗：上游出错时在此时长内返回已过期缓存（配合源站 `Cache-Control: stale-if-error` 或在源站未声明时生效）。 |
| `stale_while_revalidate` | duration | — | 插件级后台刷新时间窗：过期后在此时长内先返回旧内容同时在后台向源站重新验证（需要非零 `lock`）。 |
| `use_stale` | string[] | — | 允许使用过期缓存应答的条件列表：`error`、`timeout`、`updating`、`http_403`、`http_404`、`http_429`、`http_500`、`http_502`、`http_503`、`http_504`（也接受简写状态码如 `502`）。 |
| `min_uses` | int | — | 同一 URI 至少请求多少次（`1` 到 `1000`）之后才允许写入缓存，防止一次性请求污染缓存。 |
| `bypass_range` | bool | `false` | 为 `true` 时，携带 `Range` 请求头的非 `PURGE` 请求直接绕过缓存查询与写入。不能与 `slice_size` 同时配置。 |
| `slice_size` | bytesize | — | 开启 `Cache Slice` 分片缓存（`> 0`）：将全量与单段 Range 的 `GET`/`HEAD` 请求按对齐分片拆分回源并独立缓存、顺序拼接。不能与 `bypass_range` 同时配置。 |

### 后端选择

```toml
directory = ""                                   # memory, default size
directory = "memory://pingap?max_size=100mb"     # memory, explicit size
directory = "/opt/pingap/cache"                  # file cache
directory = "/opt/pingap/cache?inactive=1h&reading_max=1000"
```

后端查询参数全集见 [pingap-cache](../crates/cache.md)。

## 示例

```toml
[plugins.httpCache]
category = "cache"
directory = "/opt/pingap/cache"
namespace = "web"
headers = ["Accept-Encoding"]
max_ttl = "1h"
max_file_size = "10mb"
lock = "2s"
eviction = true
predictor = true
purge_ip_list = ["127.0.0.1", "10.0.0.0/8"]
skip = "^/api/"

[locations.web]
upstream = "web"
path = "/"
plugins = ["httpCache"]
```

清理：

```bash
# 单个 URL（同时移除 GET 与 HEAD 两个变体）
curl -X PURGE http://127.0.0.1:6188/assets/app.js
# 204 No Content       -> 已移除（幂等：无缓存时同样返回 204）
# 403 Forbidden        -> IP 不在 purge_ip_list 中

# 按当前请求 Host 下的路径前缀清理（同时支持内存与文件后端）
curl -X PURGE http://127.0.0.1:6188/blog/*
# 204 No Content       -> 已移除匹配前缀的条目；响应头带 x-purged-count: <n>

# 按 Cache-Tag / X-Cache-Tag 清理（同时支持内存与文件后端）
curl -X PURGE -H "Cache-Tag: posts, homepage" http://127.0.0.1:6188/
# 204 No Content       -> 已移除命中标签的条目；响应头带 x-purged-count: <n>

# 整个 namespace（仅文件后端且配置了 namespace，且请求未带 Cache-Tag 头时）
curl -X PURGE http://127.0.0.1:6188/*
# 200 "purged: 12, fail: 0"
# 501 Not Implemented  -> 未配置 namespace，或内存缓存后端
```

精确 URL `PURGE` 会清除对应请求的 `GET` 与 `HEAD` 条目（及编码/图片变体）。前缀清理 `PURGE /prefix/*`（长度大于 `/*` 且以 `*` 结尾的路径）会通过有界缓存元数据索引匹配当前 `(namespace, host + prefix)` 下的所有条目，同时从内存和磁盘移除并返回 `204 No Content` 与 `x-purged-count` 响应头。按标签清理（`PURGE` 请求携带 `Cache-Tag` 或 `X-Cache-Tag` 请求头，支持逗号或空白分隔多个标签）会依据源站响应中的 `Cache-Tag` 头清理所有匹配的缓存条目——既查内存元数据索引，也对磁盘文件做仅读头部的冷扫描（不加载响应正文）以覆盖重启前已落盘的旧条目——同样返回 `204 No Content` 与 `x-purged-count`。`PURGE /*`（且未携带 `Cache-Tag` / `X-Cache-Tag` 头）会清空磁盘上该插件 namespace 目录下的全部缓存，并连同内存热层一起清空（而且是整个热层，因为热层无法按 namespace 查找：只在内存里的条目也会被清掉，其他 namespace 的条目之后从磁盘重新读入）。当使用 `etcd://` 配置存储且开启 `cluster_purge`（默认开启）时，成功的 `PURGE` 请求（单个 URL、前缀、标签与 `PURGE /*`）会通过 `<etcd_path>-events/cache_purge` 广播给同集群的其他实例同步清理；使用文件配置或显式配置 `cluster_purge = false` 时仅清理当前节点。

## 自定缓存时间

源站对自己响应的说明优先：`Cache-Control` 里的缓存时间，或者 `Expires`。什么都没说的响应，状态码在[行为](#行为)一节列出的范围内时保留一秒，否则不缓存。下面两项改的就是这一点，也只改这一点：

```toml
[plugins.pageCache]
category = "cache"
default_ttl = "30s"
status_ttl = ["404:10s", "301:1h", "302:1m", "410:0s"]
max_ttl = "1h"
```

- `default_ttl` 替换那一秒，适用的状态码不变。
- `status_ttl` 按状态码指定时间，优先于 `default_ttl`。可以指定默认不缓存的状态码（`302`，甚至 `500`），也可以用 `0s` 把某个状态码排除。`304` 不能写（配置错误）：它是对已存的 `200` 的续期，时间按 `200` 的算。
- `max_ttl` 和对其他缓存时间一样封顶；`check_cache_control` 仍然拒绝完全没有 `Cache-Control` 头的响应。
- 源站标了 `no-store`、`no-cache`、`private` 或 `max-age=0` 的响应、带 `Set-Cookie` 的响应、带 `Authorization` 的请求的响应，和以前一样不缓存：这两项是给没有缓存时间的响应一个时间，不是推翻源站的决定。`max-age` 的值不是数字时，也算源站给过时间。

## 缓存键的组成，以及谁绕过缓存

```toml
[plugins.pageCache]
category = "cache"
ignore_query = ["utm_source", "utm_medium", "utm_campaign", "fbclid", "gclid"]
bypass_cookies = ["session"]
bypass_headers = ["X-Preview"]
```

- 配了 `ignore_query` 或 `query_allow` 时，缓存键里的查询串由保留下来的参数按名称排序组成：`?b=2&a=1` 和 `?a=1&b=2` 是同一个条目，跟踪参数也不会再让每个访问者各占一个条目。同名参数保持原来的先后顺序。名称按书写的原样比较，不做解码。**发往上游的请求用的也是这份查询串**，而不是客户端发来的那份：不在键里的参数到不了上游（指插件处理的请求；`POST`、匹配 `skip` 的请求、被绕过的请求照原样发）。如果照样发过去，响应取决于什么就成了上游说了算，而用规则不认识、上游却认识的写法（`p%61ge=2`、`Page=2`、`x=1;page=2`）带上的参数，会把第 2 页当成不带页码的页面存进缓存、返回给所有人。所以自己会读跟踪参数的上游，在挂了这个插件的 location 上不再能看到它们。改的只是发往上游的请求：访问日志（`{uri}`、`{query}`）和其他插件看到的仍是客户端发来的原样。查询串在请求阶段的插件全部跑完之后才取，所以别的插件删掉的参数（开了 `hide_credentials` 的 `key_auth`）既不在键里、也不会发给上游，不论那个插件排在前面还是后面。两项都不配时键和请求都和以前一样是原样；配上之后键会变，原来键下的缓存会重新回源一次。
- 要求在连接上切换协议的请求（带 `Upgrade` 头，例如 WebSocket 握手）不查缓存，得到的响应也不保存。它的缓存键和同一路径的普通 `GET` 相同，普通请求的响应一旦被缓存，每次握手拿到的都是它。这个头由客户端决定发不发，所以它也是一条绕过缓存的路，`query_allow` 和 `ignore_query` 管不到：握手必须到达上游。
- 带有 `bypass_headers` 或 `bypass_cookies` 里任何一项的请求属于某个人自己（已登录的会话、预览），不查缓存：直接发给上游，得到的响应也不保存。Cookie 按名称精确查找，不受 `Cookie` 头里其他内容影响。除此之外插件不看 Cookie（见下文），所以这是把已登录用户的页面和缓存页面分开的办法。`PURGE` 不受绕过规则影响。
- `respect_client_no_cache` 默认关闭，因为它把决定权交给了客户端：开启后，带 `Cache-Control: no-cache` 或 `max-age=0`（浏览器刷新时发的）或 `Pragma: no-cache` 的请求，会让缓存的响应先向源站重新验证再返回（存下的响应有校验值时用条件请求），而任何人都可以这样让源站干活。公开站点请保持关闭。已经过期、本来会在刷新期间先返回旧内容的响应（`stale-while-revalidate`）同样如此；源站连不上时，这样的客户端得到的是错误而不是存下的副本。


## 缓存键里的请求头

`headers` 列出响应内容所依赖的请求头。它们的值在生成缓存键时读取，也就是这个 location 上所有 request 插件都运行完之后，和 cache 在列表里的位置无关——和缓存键里查询串的确定时机相同。因此别的插件设置的头也会进入缓存键：[`jwt`](jwt.md) 用 `claims_to_headers` 传下去的声明、[`request_headers`](request_headers.md) 写入的头。

在这个版本之前，这些值是在 cache 插件运行时读取的。cache 写在设置这个头的插件前面时，键里没有用户信息（或者是客户端自己在这个名字下发来的内容），一个用户的页面会被返回给下一个用户。

键里放的是发给上游的内容：这个头的每一行；如果某个插件这时已经把它拿掉（对上游隐藏的凭据，上游也就无法按它返回不同内容），键里就没有它。请求头没有被任何插件改动的请求，缓存键和以前完全一样。`PURGE` 通过自己带上这些头来指定要清除的变体，值要和上游会收到的一致。

## 谁可以清理

请求的地址在 `purge_ip_list` 里时才允许 `PURGE`；列表为空时任何人都不能清理。这个地址取哪一个，取决于 `basic.trusted_proxies`：

- **已配置：** 取客户端 IP，按 [`ip_restriction`](ip_restriction.md#客户端-ip-解析) 里说明的规则经可信代理解析。
- **未配置：** 取连接本身的对端地址，不看 `X-Forwarded-For` 和 `X-Real-IP`。没有可信代理时这两个头只是请求自己的说法：允许 `127.0.0.1` 的列表，会放行任何带 `X-Forwarded-For: 127.0.0.1` 的请求。

因此，经过负载均衡或 CDN 发送的 `PURGE`，需要把该代理写进 `trusted_proxies`。否则校验的是代理自己的地址。

## 行为

- 仅处理 `GET`、`HEAD` 与 `PURGE`；其他方法跳过插件。
- 存什么、存多久，取决于源站的 `Cache-Control`：
  - 带 `no-store`、`no-cache` 或 `private` 的响应不存储，有效期为零的响应也不存储。
  - 有效期优先取源站的 `s-maxage`，没有时取 `max-age`，并受 `max_ttl` 限制。
  - 两者都没有时，有效期到源站的 `Expires` 为止，同样受 `max_ttl` 限制。`Expires` 已经过期或者不是日期（源站常用 `0`、`-1` 表示“不要缓存”）时不存储。以前这两种情况都没有处理：`Expires` 在一年之后的响应不管 `max_ttl` 是多少都会保留一年，已过期的响应则每次请求都被写入缓存。
  - 没有给出有效期的响应保留一秒，前提是其状态码属于 HTTP 定义的“可启发式缓存”的一类：200、203、204、206、300、301、308、404、405、410、414、501。其他状态码（如 5xx 或 302）只有在源站给出有效期时才存储。`check_cache_control` 更严格：没有 `Cache-Control` 头的响应一律不存储。`default_ttl` 和 `status_ttl` 可以改这两点，见[自定缓存时间](#自定缓存时间)。
- 有两类响应被认为属于某一个客户端，不会被存储。插件只按这两类判断，不看请求里的 `Cookie`：一个按 cookie 返回不同内容、又没有 `Cache-Control` 的页面，会和其他响应一样被存下来（就是上面说的一秒），再返回给下一个请求的人。这类页面请让源站返回 `Cache-Control: private`，或者打开 `check_cache_control`，或者用 `skip` 把这些路径排除在缓存之外。源站返回 `Vary: Cookie` 则是每个 cookie 各存一份，但只在 `vary_headers` 没有设置、或者其中列了 `Cookie` 时才有效：不在这个列表里的头不参与区分，所有人又回到共用一份。
  - 带 `Set-Cookie` 头的响应：否则所有从缓存取到它的客户端都会收到同一个 cookie。确实要缓存这类响应时，用 `upstream` 模式的 [`response_headers`](response_headers.md) 插件在存储前去掉这个头。
  - 请求带 `Authorization` 头时的响应，除非源站用 `public`、`s-maxage` 或 `must-revalidate` 标明可以共享。开启了 `hide_credentials` 的 [`basic_auth`](basic_auth.md) 或 [`hmac_auth`](hmac_auth.md) 插件会在这项检查之前移除该请求头，因此它保护的站点照常缓存。
- 缓存键由 `namespace`、所列 `headers` 的值、请求方法、域名、路径和查询串组成。域名取小写且不含端口，协议不在键里，所以 `http://Example.com:8080/x` 与 `https://example.com/x` 是同一个条目，HTTP/1.1 与 HTTP/2 一致；`other.com/x` 则是另一个条目。
- `PURGE` 会同时按 `GET` 与 `HEAD` 构建键，因此清理 `/x` 会移除两种方法创建的条目。它清理的是请求所发往的域名：在插件可达的任意监听上发送，并带上要清理的站点的 `Host`。若配置了 `headers`，`PURGE` 请求也要带上相同的头——它们是键的一部分。前缀清理（`PURGE /prefix/*`）与标签清理（携带 `Cache-Tag` / `X-Cache-Tag` 请求头的 `PURGE`）会跨内存与磁盘清除所有匹配条目（返回 `204 No Content` 与 `x-purged-count`），其中标签清理还会扫描磁盘冷条目元数据头。
- 其他插件会把“响应是为谁生成的”加进键里：`upstream` 模式的 `compression` 加的是编码（`zstd`、`br`、`gzip` 或者没有），`image_optim` 加的是客户端接受的图片格式。`PURGE` 会把每一种的条目都清掉，不论它自己的 `Accept-Encoding` 和 `Accept` 是什么；以前只清和自己请求头对应的那一个，对普通的 `curl -X PURGE` 来说就是没有浏览器会请求的未压缩条目。
- 会遵循源站的 `Vary` 响应头：它列出的请求头的每种取值组合在同一个键下存为独立变体，`Vary: *` 则视为不可缓存。`vary_headers` 限制哪些头可以这样做，因为 `Vary: Cookie` 或 `Vary: User-Agent` 意味着每个客户端一个变体。`PURGE` 只清主槽位，其后的变体变得不可达，由淘汰或 inactive 扫描回收。
- `lock` 使同一键上的并发未命中等待第一个，而不是全部打到源站。`lock_age` 可覆盖锁的有效期，超时后允许其他请求接管回源；`lock_timeout` 限制等锁请求的最长等待时长；`lock_retries` 控制放弃前重新查缓存的次数。
- `min_uses`（`1` 到 `1000`）按 `(namespace, host, path, query)` 统计请求次数，只有达到该次数的 URI 才写入缓存，避免只请求一次的冷门资源占用缓存空间。
- 遵循源站的 `Cache-Control: stale-while-revalidate=<seconds>` 或插件配置的 `stale_while_revalidate`；两者都未设置时，条目不会在重新验证期间返回过期内容。新鲜期过后，在该时间窗内 pingap 立即返回旧内容，并由持有锁的一个请求在后台向源站刷新；超出时间窗则等待或执行普通重新验证。SWR 需要非零 `lock`，`lock = "0s"` 会禁用它。`max_ttl` 只限制新鲜期，不限制 SWR 时间窗。后台重新验证会走完整请求管线，产生访问日志、更新指标，并再次执行 request 步骤插件。
- 遵循源站的 `Cache-Control: stale-if-error=<seconds>` 或插件配置的 `stale_if_error`：当上游出现连接/读取错误或返回 `5xx` 状态码（且尚未向客户端发送响应）时，在 `stale-if-error` 时间窗内返回已过期的缓存内容。若源站未声明 `stale-if-error`（且未通过 `must-revalidate`、`proxy-revalidate` 或 `s-maxage` 禁止使用过期副本），Pingap 会应用插件配置的 `stale_if_error` 或默认 `1s` 的兜底窗口（`META_DEFAULTS`）。`use_stale` 用于细粒度控制允许返回过期缓存的条件（`error`、`timeout`、`updating`、`http_403`、`http_404`、`http_429`、`http_500`、`http_502`、`http_503`、`http_504`，也支持直接写状态码如 `502`）。非上游错误（如客户端断开连接或代理内部错误）不会触发过期兜底；返回过期内容时会清除 `sticky` 会话 Cookie，避免客户端继续粘连到故障后端。`max_ttl` 只限制新鲜期，不限制 `stale-if-error` 时间窗。
- 缓存读/写计数写入请求上下文，访问日志中可用 `{:cache_lookup_time}` / `{:cache_lock_time}`。

## Range 请求与分片缓存（Cache Slice）

对于大文件与断点续传场景，可按需二选一开启 `bypass_range` 或 `slice_size`（二者互斥）：

```toml
[plugins.sliceCache]
category = "cache"
directory = "/opt/pingap/cache"
slice_size = "1mb"
max_file_size = "4mb"
default_ttl = "10m"
```

- **`bypass_range = true`：** 非 `PURGE` 请求只要携带 `Range` 头就完全跳过缓存查询与存储，不命中全量条目也不触发部分缓存。
- **`slice_size`（`> 0`）：** 对全量及单段 `Range: bytes=...` 的 `GET`/`HEAD` 请求，拆分为固定对齐的内部 `Range: bytes=start-end` 子请求（键槽位 `slice=start-end`），逐片顺序流式拼接下游（`O(chunk)` 内存）。多段 `Range`（如 `bytes=a-b, c-d`）直接绕过缓存。
- **固定无压缩分片：** 分片子请求回源时移除 `Accept-Encoding` 并不使用编码变体键，保证字节偏移严格对齐且可跨客户端复用（如下游开启了压缩，由响应阶段重新压缩）。
- **强一致性校验与自愈：** 仅当源站返回 `206 Partial Content`、对齐的 `Content-Range`、匹配分片大小的 `Content-Length`、无压缩且带强 `ETag`（非 `W/`）或 `Last-Modified` 时才写入分片缓存。若拼接后续分片发现已缓存分片校验值过期，会剔除旧分片并强制回源重试一次；若传输途中源站未命中且版本切换，则安全中止并联动清理该资源的全部已缓存分片。当 `status_ttl` 未单独写 `206` 时，回退沿用 `200` 的 `status_ttl`，再回退 `default_ttl`。
- **源站降级与完整 HTTP 语义：** 若源站忽略 `Range` 直接返回 `200 OK`、返回未带强 `ETag`/`Last-Modified` 的 `206`，或空资源返回 `416`（`bytes */0`），会自动平滑降级而不污染分片缓存；原生支持 `HEAD`、`If-None-Match`（`304`）、`If-Range`（匹配发 `206`，不匹配发拼接全量 `200`）与越界 `416`（`bytes */<total_len>`）。
- **联动清理（`PURGE`）：** 每个已缓存分片会同步登记至磁盘持久化的 `slice=meta` 清单中；精确 URL `PURGE`、前缀 `PURGE /prefix/*`、`Cache-Tag` / `X-Cache-Tag` `PURGE`、`PURGE /*` 与 `cluster_purge` 均可清掉对应全部已缓存分片及清单，包含文件缓存冷重启后未进内存索引的旧分片。

## 使用说明

- **没有配置 `basic.trusted_proxies` 时，`PURGE` 不再采用 `X-Forwarded-For`。** 到 0.15.0 为止，任何来源的这个头都会被采用。经过未列入可信代理的代理发送的清理请求，升级后会返回 `403`；把该代理加入列表即可，见[谁可以清理](#谁可以清理)。
- **从 0.15.0 及更早版本升级后缓存会清空。** 到该版本为止，只有 HTTP/2 请求的键包含域名，HTTP/1.1 下同一个 `cache` 插件后面的两个站点共用条目。这些版本写入的条目在现在的键下找不到：升级后缓存从空开始，文件缓存里的旧条目留在磁盘上，由 inactive 扫描清除。
- **`eviction` 与 `predictor` 按取值生效。** 以前只要键存在就开启，所以 `eviction = false`（admin 表单选“否”时保存的值）反而会开启。如果配置里靠写 `false` 来表示开启，需要改成 `true`。
- **只带了部分 `headers` 的请求会换一个缓存键。** `headers = ["X-A", "X-B"]` 时，以前各个值直接拼接、不保留位置，只带 `X-A: 1` 的请求和只带 `X-B: 1` 的请求共用一个条目。现在每个头占一个位置。所列的头全带或全不带的请求，键不变；只带了其中一部分的请求以前写入的条目不会再被命中，等过期后回收。头的值里含有 `:` 或 `%`（例如 `Origin`）的条目同理：这两个字符现在在键里会被转义。
- **`example.com.` 与 `example.com` 分开缓存。** 域名末尾写出根标签时，路由按不带点的域名处理，但转发给上游的 `Host` 保持原样，所以它的响应用单独的键保存。
- **`eviction` 需要有界后端。** 仅在后端报告非零 `max_size` 时接线，文件后端没有——因此 `eviction` 实际仅对内存有效。文件缓存条目由 inactive 扫描回收（`?inactive=…`）。在 `memory://` 上，即使 `eviction = false`，`TinyUfoCache` 也已经通过 S3-FIFO 无锁执行 `max_size` 预算限制；开启 `eviction = true` 会附加一个 16 分片的 LRU 淘汰管理器。
- **每个进程只有一个内存后端。** 第一个请求内存缓存的 `cache` 插件创建进程级单例；第二个声明不同 `max_size` 或 `mode` 时会静默复用第一个。用 `namespace` 分隔内容，不要再声明第二个 `directory`。
- 每个不同的 `lock` 时长会在进程生命周期内分配一把共享锁，因此重要的是不同取值的数量，而不是插件实例数。
- 按 `Accept-Encoding` 缓存时请搭配 [`accept_encoding`](accept_encoding.md)，否则变体数量会爆炸。
