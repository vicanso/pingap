# Pingap 插件

[Pingap](https://github.com/vicanso/pingap) 的内置插件。

插件是自包含的请求/响应逻辑单元，在代理生命周期的明确阶段执行。插件声明一次后可挂到任意多个 location，使路由配置不必夹杂认证、限流、缓存或头改写等横切逻辑。

## 如何配置插件

在 `[plugins.<name>]` 下声明插件。`<name>` 可任意取名，供 location 引用；`category` 决定实例化哪一种实现。

```toml
[plugins.pingPath]
category = "ping"
path = "/ping"

[locations.api]
upstream = "api"
path = "/api"
plugins = ["pingPath"]
```

同一插件可用不同配置声明多次；一个 location 可列出多个插件。插件按 `plugins` 列表中的顺序执行。

location 不会在缺少它所列插件的情况下提供服务：

- `plugins` 里的名字既没有在 `[plugins.*]` 下声明，也不是内置的 `pingap:*` 插件时，属于配置错误：`--test`、启动和热更新都会拒绝。
- 插件配置无效（包括 `category` 写错）时进程启动失败。带 `--admin` 时，全新启动的进程保持运行，以便通过 admin 修复配置；修复之前，引用该插件的 location 返回 `500`。用来接替正在运行的进程的新进程（`--upgrade`、`--autorestart` 的重启）则一律退出，原进程继续服务。
- 热更新时，新配置无效的插件继续使用原来的配置运行，错误会写入日志并以 `reload_config_fail` 通知发出。新增的插件创建失败时没有旧实例可用，引用它的 location 返回 `500`。

值的类型写错属于配置无效，不会再按默认值处理：该写整数的地方写了 `max = "100"`，该写布尔值的地方写了 `hide_credentials = "true"`，字符串列表里混了数字，时长解析不了。报错会指出是哪个键、应该是什么类型。到 0.15.0 为止，这类值会被悄悄当成 `0`、`false` 或空列表。

当前构建没有编译进来的插件类别，只是定义它并不算错误，日志里会提示不可用，这样同一份配置可以用于不同的构建。引用它的 location 会怎样，取决于是哪个插件：

- `image_optim`（`imageoptim` / `full` 构建）缺失时不做任何事：图片原样返回。
- `geo_restriction`（`geo` feature）属于访问控制，所以在没有它的构建上，引用它的 location 是配置错误。

亦支持等价的 HCL / KDL 写法——见 [pingap-config](../crates/config.md)。

## 生命周期步骤

Pingap 将 `pingap-proxy/src/server.rs` 中的 pingora 回调映射为五个 `PluginStep`。每个插件实例在请求的**恰好一个**步骤运行：

| 步骤 | 运行时机 | 典型用途 |
| --- | --- | --- |
| `early_request` | 读完请求行与头之后、路由之前 | 协商压缩 / `Accept-Encoding` |
| `request` | 已匹配 location | 认证、限流、缓存、mock、静态文件 |
| `proxy_upstream` | location 已解析、尚未选后端 | 不应在缓存命中时执行的检查 |
| `upstream_response` | 上游响应头到达时 | 改写上游头、响应体变换 |
| `response` | 响应头即将发往下游时 | 添加响应头、正文替换 |

代理只在 `Plugin::step()` 等于当前回调时调用 `handle_request`，默认是 `request`。这些插件读取 `step`，可以在 `request` 或 `proxy_upstream` 运行：`credential_pool`、`directory`、`limit`、`llm_router`、`mirror`、`mock`、`request_headers`、`request_id`、`stats`、`token_quota`（`auto_ban` 可运行在 `request` 或 `early_request`）。其他值是配置错误（`pingap -t` 报 `Invalid step(...)`）。不读取 `step` 的插件固定在它自己的步骤：`request`，以及 `accept_encoding`、`compression`、`image_optim` 的 `early_request`。

请求步骤插件的返回值：

- `Skipped` — 未生效，继续处理
- `Continue` — 已执行，可能修改了请求，继续处理
- `Respond(response)` — 终止请求并返回该响应

## 插件索引

### 认证与授权

| Category | 用途 | 文档 |
| --- | --- | --- |
| `basic_auth` | HTTP Basic 认证 | [basic_auth](./basic_auth.md) |
| `key_auth` | 请求头或查询参数中的 API Key | [key_auth](./key_auth.md) |
| `jwt` | JWT 校验（HMAC、公钥或远程 JWKS）与签发 | [jwt](./jwt.md) |
| `combined_auth` | app id + 时间戳 + HMAC 摘要，可选绑定 IP | [combined_auth](./combined_auth.md) |
| `hmac_auth` | 对方法、路径、查询串、请求头和正文签名的请求（HTTP Signatures） | [hmac_auth](./hmac_auth.md) |
| `forward_auth` | 将决策委托给外部 HTTP 服务 | [forward_auth](./forward_auth.md) |
| `oidc` | 通过 OpenID Connect 身份提供方登录，会话保存在加密的 cookie 里 | [oidc](./oidc.md) |
| `csrf` | 双提交 Cookie CSRF 防护 | [csrf](./csrf.md) |
| `credential_pool` | 上游 API 密钥加权轮换、冷却避让与换 Key 自动重试 | [credential_pool](./credential_pool.md) |

### 访问控制

| Category | 用途 | 文档 |
| --- | --- | --- |
| `ip_restriction` | 按 IP 或 CIDR 允许/拒绝 | [ip_restriction](./ip_restriction.md) |
| `referer_restriction` | 按 `Referer` 主机允许/拒绝 | [referer_restriction](./referer_restriction.md) |
| `ua_restriction` | 按 `User-Agent` 正则允许/拒绝 | [ua_restriction](./ua_restriction.md) |
| `ja4_restriction` | 按 TLS 连接的 JA4 指纹允许/拒绝 | [ja4_restriction](./ja4_restriction.md) |
| `geo_restriction` | 按 GeoIP 国家允许/拒绝，内嵌数据或 `.mmdb` 文件；可把国家码传给上游（feature `geo`） | [geo_restriction](./geo_restriction.md) |
| `uri_block` | 按路径、查询串的规则或请求方法拦截请求 | [uri_block](./uri_block.md) |
| `auto_ban` | 自动封禁超出错误状态阈值或命中扫描器路径的客户端 IP | [auto_ban](./auto_ban.md) |
| `maintenance` | 返回维护通知，白名单地址或带指定请求头的请求放行 | [maintenance](./maintenance.md) |

### 流量控制

| Category | 用途 | 文档 |
| --- | --- | --- |
| `limit` | 速率限制与并发限制 | [limit](./limit.md) |
| `token_quota` | 滑动窗口 LLM Token 配额与零缓冲用量可观测 | [token_quota](./token_quota.md) |
| `llm_router` | 基于模型名的 LLM 智能路由与虚拟别名改写 | [llm_router](./llm_router.md) |
| `traffic_splitting` | 将部分流量导向另一 upstream | [traffic_splitting](./traffic_splitting.md) |
| `mirror` | 把请求复制一份发到另一个地址，响应丢弃 | [mirror](./mirror.md) |
| `cache` | HTTP 缓存，支持 `PURGE` | [cache](./cache.md) |
| `bandwidth_limit` | 限制响应正文的发送速度 | [bandwidth_limit](./bandwidth_limit.md) |

### 内容

| Category | 用途 | 文档 |
| --- | --- | --- |
| `compression` | gzip / brotli / zstd 响应压缩 | [compression](./compression.md) |
| `accept_encoding` | 规范化客户端 `Accept-Encoding` | [accept_encoding](./accept_encoding.md) |
| `directory` | 静态文件，支持 range 与 autoindex | [directory](./directory.md) |
| `sub_filter` | 响应体字面量 / 正则替换 | [sub_filter](./sub_filter.md) |
| `request_headers` | 添加 / 设置 / 删除 / 重命名发往上游的请求头 | [request_headers](./request_headers.md) |
| `response_headers` | 添加 / 设置 / 删除 / 重命名响应头 | [response_headers](./response_headers.md) |
| `cors` | CORS 预检与响应头 | [cors](./cors.md) |
| `redirect` | HTTP↔HTTPS 重定向与路径前缀 | [redirect](./redirect.md) |
| `error_page` | 按 location 定制代理应答的错误页，或返回 JSON | [error_page](./error_page.md) |
| `image_optim` | PNG/JPEG 重编码为 WebP/AVIF（feature `imageoptim`） | [image_optim](./image_optim.md) |

### 运维

| Category | 用途 | 文档 |
| --- | --- | --- |
| `ping` | 存活探测，返回 `pong` | [ping](./ping.md) |
| `health` | 就绪探针：各 upstream 的健康后端数是否足够 | [health](./health.md) |
| `mock` | 返回固定响应，可选延迟，可只对一部分请求生效 | [mock](./mock.md) |
| `request_id` | 生成或透传请求 ID | [request_id](./request_id.md) |
| `stats` | JSON 进程与请求统计 | [stats](./stats.md) |
| `status_page` | 对外状态页，展示站点健康状态与 1 小时可用率 | [status_page](./status_page.md) |
| `admin` | Web 管理界面与配置 API | [admin](./admin.md) |

`stats`、`status_page` 与 `admin` 位于 `pingap` 二进制（`src/plugin/`）而非本 crate，因为它们需要进程与配置管理器。`image_optim` 位于 `pingap-imageoptim`。它们都注册到同一工厂，配置方式完全一致。

本 crate 的插件在第一次调用 `get_plugin_factory()` 时就已在工厂里，`main` 之前不运行任何代码。其他地方的插件要在工厂创建它之前用 `get_plugin_factory().register(category, creator)` 加进去。category 是空的，或者已经登记过，就是错误，原来的构造函数保留。`pingap` 二进制在 `plugin_factory()`（`src/plugin/mod.rs`）里加入自己的插件和 `image_optim`（`pingap_imageoptim::register()`），二进制只通过这个函数使用工厂。

## 编写插件

1. 实现 `pingap_core::Plugin`。只需覆盖需要的钩子——其余方法默认空操作。
2. 在 `TryFrom` 中解析 `&PluginConf`，使用 `src/lib.rs` 中的 `get_*_conf` 辅助函数，在此拒绝非法组合，以便 `pingap -t` 在代理启动前发现错误。辅助函数遇到类型不对的值时返回默认值并记下来，工厂随后据此让插件创建失败，所以各个键的类型不需要自己再检查。
3. 从 `config_key()` 返回 `get_hash_key(conf)`。Pingap 用它判断热更新是否真正改变了该插件实例。
4. 用 `register_plugin!` 宏给模块生成 `register` 函数，并在 `src/lib.rs` 的 `register_builtin_plugins` 里调用它。漏掉的模块，其 `register` 没人调用，`make lint` 会把它当作死代码拒绝。
5. 只设置响应头、并且希望其他插件直接返回的响应也带上这些头的插件（例如 `cors` 之于 `401`），让 `handles_plugin_response()` 返回 `true`。这类响应不经过响应阶段，此时它的 `handle_response` 也会被调用。

```rust
use async_trait::async_trait;
use pingap_core::{Ctx, Plugin, PluginStep, RequestPluginResult};
use pingora::proxy::Session;
use std::borrow::Cow;

pub struct MyPlugin {
    hash_value: String,
}

#[async_trait]
impl Plugin for MyPlugin {
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    async fn handle_request(
        &self,
        step: PluginStep,
        _session: &mut Session,
        _ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if step != PluginStep::Request {
            return Ok(RequestPluginResult::Skipped);
        }
        Ok(RequestPluginResult::Continue)
    }
}

register_plugin!("my_plugin", MyPlugin);

// 并在 `register_builtin_plugins`（src/lib.rs）里：
//     my_plugin::register(factory);
```

### 编译期自定义插件二进制（`pingap` crate 库 API）

外部 Rust crate 可以将 `pingap` 作为库（`src/lib.rs`）依赖，实现 `pingap::Plugin`，通过 `pingap::register_plugin(...)` 注册自定义插件类别，并通过 `pingap::run()`（或 `pingap::run_with_args(...)`）启动完整的 Pingap 代理，而无需复制 `src/main.rs`：

```rust
use pingap::{
    async_trait, Ctx, PingoraResult, Plugin, PluginConf, PluginStep,
    RequestPluginResult, Session,
};
use std::borrow::Cow;
use std::sync::Arc;

struct MyCustomPlugin {
    hash_key: String,
}

#[async_trait]
impl Plugin for MyCustomPlugin {
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_key)
    }

    async fn handle_request(
        &self,
        _step: PluginStep,
        _session: &mut Session,
        _ctx: &mut Ctx,
    ) -> PingoraResult<RequestPluginResult> {
        Ok(RequestPluginResult::Continue)
    }
}

fn main() {
    pingap::register_plugin("my_custom", |conf: &PluginConf| {
        Ok(Arc::new(MyCustomPlugin {
            hash_key: pingap::get_hash_key(conf),
        }))
    })
    .expect("register custom plugin");
    if let Err(err) = pingap::run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
```

以库方式嵌入 `pingap` 时的运行时注意事项：
- 若通过 `git` 或本地路径（而非 crates.io）依赖 `pingap`，请先在仓库目录运行 `make build-web`，确保管理界面资源目录 `dist/` 存在。
- `pingap::run_with_args` 期望首个元素为 `argv[0]`（程序名），例如 `pingap::run_with_args(["my-gw", "-c", "/etc/gw.toml"])`；无效 CLI 参数返回 `Err`，`--help`/`--version` 打印帮助或版本信息后返回 `Ok(())`。
- 实际提供代理服务的分支（`pingap::run()` / `run_with_args` 启动代理后）在退出时会先刷盘遥测与 webhook，再调用 `std::process::exit(0)`。
- `pingap` 重导出了常用插件开发类型（`Bytes`、`http`、`RequestHeader`、`ResponseHeader`、`ResponseBodyPluginResult`、`BError`、`PingoraError`、`PingoraResult` 与 `pingora`），并允许调用方提前安装全局 `tracing` subscriber（此时会打印警告并尽量桥接 `log` 日志）。

## Features

- `geo` — 启用 `geo_restriction` 插件（内嵌 Tor GeoIP 数据库，以及 MaxMind DB 文件的读取）。

## 许可证

Apache-2.0.
