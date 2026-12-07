# Pingap Plugin

[Pingap](https://github.com/vicanso/pingap) 的内置插件 crate。

插件是自包含的请求/响应逻辑单元，在代理生命周期的明确阶段执行。插件声明一次后可挂到任意多个 location。

完整的插件索引、生命周期说明与每个插件的配置文档见 **[插件文档](../plugins/)**。

## 配置方式

在 `[plugins.<name>]` 下声明；`category` 选择实现：

```toml
[plugins.pingPath]
category = "ping"
path = "/ping"

[locations.api]
upstream = "api"
path = "/api"
plugins = ["pingPath"]
```

## 生命周期步骤

| 步骤 | 运行时机 | 典型用途 |
| --- | --- | --- |
| `early_request` | 读完请求行与头之后、路由之前 | 协商压缩 / `Accept-Encoding` |
| `request` | 已匹配 location | 认证、限流、缓存、mock、静态文件 |
| `proxy_upstream` | location 已解析、尚未选后端 | 不应在缓存命中时执行的检查 |
| `upstream_response` | 上游响应头到达时 | 改写上游头、响应体变换 |
| `response` | 响应头即将发往下游时 | 添加响应头、正文替换 |

## 通过 `pingap` 库入口编译自定义插件

外部 Rust 二进制工程可将根 crate `pingap` 作为库依赖引入，利用 `src/lib.rs` 暴露的稳定入口实现 `pingap::Plugin` 并与内置插件一起编译进单一二进制，无需复制启动与重载逻辑：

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

嵌入 `pingap` 时的注意事项：
- 若通过 `git` 或本地路径依赖 `pingap`（非 crates.io 发布包），请先在仓库目录执行 `make build-web` 生成 `dist/` 管理界面静态资源。
- `pingap::run_with_args` 的首个元素按 `argv[0]`（程序名）约定解析，例如 `pingap::run_with_args(["my-gw", "-c", "/etc/gw.toml"])`；非法 CLI 参数会返回 `Err`，而 `--help`/`--version` 在打印信息后返回 `Ok(())`。
- 进入服务运行分支并优雅退出（刷新遥测/Webhook）后，函数会直接调用 `std::process::exit(0)`，其后的主函数收尾代码不会继续执行。
- 根 crate 已重导出编写自定义插件所需的常用类型（`Bytes`、`http`、`RequestHeader`、`ResponseHeader`、`ResponseBodyPluginResult`、`BError`、`PingoraError`、`PingoraResult`、`pingora`），且当宿主二进制已提前注册全局 `tracing` subscriber 时兼容跳过全局初始化而不会报错退出。

## Features

- `geo` — 启用 `geo_restriction` 插件（内嵌 Tor GeoIP 数据库）。

## 许可证

Apache-2.0。
