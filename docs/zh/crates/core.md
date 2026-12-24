# Pingap Core

Pingap Core 是 Pingap 项目的基础库，提供一组核心组件与工具，用于在 Rust 中构建高性能、可扩展的代理与网络应用。

## 概述

本库提供模块化工具包，覆盖 HTTP 请求与响应的完整生命周期。包含强大的请求上下文、灵活的插件架构、高效的 HTTP 头与响应处理、后台任务管理等。构建于 `pingora` 框架之上，并扩展专用能力。

## 核心特性

- **请求上下文（`Ctx`）**：跟踪每个请求的状态，包括时序指标、连接细节、上游信息、缓存状态与自定义变量。并提供生成详细日志与 `Server-Timing` 头的工具。
- **插件系统**：可扩展架构，允许挂接到请求/响应生命周期的各阶段（`PluginStep`），实现认证、限流、改头等自定义逻辑。插件直接返回的响应不经过响应阶段；`handles_plugin_response()` 返回 `true` 的插件仍然可以给它设置响应头。代理只在 `step()` 等于当前回调时调用 `handle_request`（默认是 `request`），也只在 `handles_response_body()` 或 `handles_upstream_response_body()` 为 `true` 时调用对应的 body 钩子。
- **HTTP 辅助**：
  - **头操作**：解析、创建与修改 HTTP 头，支持动态值替换（如 `$hostname`、`$remote_addr`、`$ja4`、`$http_user_agent`）。
  - **响应构建器**：流畅的 `HttpResponseBuilder`，便于构造完整 HTTP 响应，含 JSON、HTML、文本与重定向等常用类型。同名的头写两次以后一次为准，`Set-Cookie`、`WWW-Authenticate`、`Proxy-Authenticate`、`Link` 除外，它们每个值各发一次。
  - **流式响应**：`HttpChunkResponse` 支持分块，高效流式发送大正文。
- **后台任务服务**：通用 `BackgroundTaskService`，用于周期任务，如健康检查、数据同步或清理。
- **限流**：基于 TTL 的高效 LRU 缓存（`TtlLruLimit`），实现时间窗口内最大请求数限制。
- **通知服务**：可扩展的简单 trait（`Notification`），通过多种渠道发送告警与通知。
- **高性能工具**：请求路径上的共用辅助。`now_sec` / `now_ms` 直接读系统时钟，另外还有常量时间比较和时长格式化。

## 模块

- `ctx`：请求生命周期状态管理的核心 `Ctx`。 `CtxLogField` 枚举了访问日志可打印的上下文值；日志格式解析时把名字解析一次，每个请求只调用 `Ctx::append_log_field`。
- `http_header`：HTTP 请求头解析与操作辅助。 `resolve_static_header_value` 在加载配置时就把 `$hostname`、`$ENV_VAR` 折算成固定值；`$http_user_agent` 读取的是 `User-Agent`（下划线代表横线）；`get_host` 会完整保留 IPv6 字面量。
- `http_response`：创建 HTTP 响应的构建器与结构体。
- `plugin`：定义 `Plugin` trait 与 `PluginStep` 枚举。
- `service`：运行后台任务的 `BackgroundTaskService`。同一个服务里的任务各自计时：每一轮只启动空闲的任务，上一轮还没结束的任务本轮跳过（并带着它已运行的时长打 warn），不会拖住其他任务。传给任务的 `count` 是它自己的运行次数，所以按“每 n 次执行一回”调度的任务不会因为跳过某一轮而错过该它执行的那一次。常规周期只记 debug 日志。
- `ttl_lru_limit`：基于 TTL 的 LRU 限流器。 计数器是原子的，同一键的并发递增不会丢失。
- `notification`：发送通知的 trait。
- `identity`：进程是谁，用于它对外说明自己的地方：这套部署的名称和标签（`basic.name`、`basic.labels`），由 `set_identity` 设置一次，webhook、访问日志和 tracer 通过 `get_identity` 读取。`parse_labels` 解析配置里的 `键:值` 条目。
- `proxy_protocol`：连接发起端的 PROXY protocol。`new_proxy_protocol_header` 按客户端地址生成 v1 或 v2 TCP 头，`new_udp_proxy_protocol_v2_header` 为 UDP 报文生成 v2 `DGRAM`（`UDP4`/`UDP6`）头，`ProxyProtocolConnector` 是一个 pingora `Connect`，把这个头作为连接的最初几个字节写出去（`PeerOptions::custom_l4`）。upstream 的 `send_proxy_protocol` 及其健康检查使用它；监听端的读取在 `pingap-proxy`。
- `compression`：pingora 的响应压缩模块，但会把 brotli 流补完整。pingora 0.9.0 压缩出的每个流都漏掉了最后一个块（[#256](https://github.com/vicanso/pingap/issues/256)）。`ResponseCompressionBuilder` 取代 pingora 的 builder；`ResponseCompression` deref 到 pingora 的 `ResponseCompressionCtx`，在 `downstream_modules_ctx` 里要按这个类型取。`BrotliTail` 负责补全 pingora 某个 brotli 编码器的流。只有 `brotli_needs_tail()` 检测到 pingora 的编码器仍然不补全流时，这些才会生效；等 pingora 自己补全了，这个模块就删掉。
- `recent_events`：内存运行异常诊断采样（`RecentEvent`、`RecentEventKind`：`Status5xx`、`Slow`、`StreamError`、`DryRun`、`ReloadFail`），按事件类型拆分为相互隔离的 200 条环形队列，防止高频流量异常挤出控制面配置重载告警。
- `live_requests`：未开启时零开销的实时请求采样模块（`LiveRequestEntry`、`LiveRequestFilter`、`LiveTailGuard`），通过原子订阅计数、租约与可配置采样率控制（`should_sample_live_request`、`touch_live_tail_lease`），内置 500 条有界环形队列与 `tokio::sync::broadcast` 实时广播通道（`subscribe_live_requests`、`MAX_LIVE_TAIL_SUBSCRIBERS`）。
- `auto_ban_store`：进程内有界 IP 违规计数与封禁存储（`BanEntry`、`StrikeOutcome`、`StrikeParams`），支持最多 `MAX_STRIKE_IPS` 个计数窗口与 `MAX_BANNED_IPS` 条生效封禁记录（`is_ip_banned`、`record_ip_strike`、`ban_ip_manual`、`unban_ip`、`list_active_bans`），提供规范化 IP 解析、dry-run 演练及优先淘汰过期条目的有界驱逐策略。
- `util`：杂项工具。`now_sec` / `now_ms` 直接读系统时钟，另外还有主机名获取。

## 许可证

本项目采用 Apache-2.0 许可证。
