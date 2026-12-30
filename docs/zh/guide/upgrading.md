# 升级说明

用新版本替换旧版本、配置保持不变时会发生哪些变化。新增功能见
[更新日志](https://github.com/vicanso/pingap/blob/main/CHANGELOG.md)；这一页只讲可能出问题或让人意外的地方。

## 0.19.0 之后

已经在 `main` 上、还没有发布的变化。

### 插件、路由与健康检查

- **`jwt` 与 `combined_auth` 更早拒绝无效配置。** `jwt` 若在配置 `public_key` 或 `jwks_url` 的同时填写非空 `auth_path` 会在校验阶段报错（`auth_path is only supported with HMAC secret`），且空 `auth_path` 不再匹配空请求路径（如 `CONNECT` 握手目标）；`combined_auth` 在构建时拒绝空 `secret`。
- **`directory` 清理解码后路径中的连续前导 `/` 与 `\`**，使 `//index.html` 等路径正常解析，不再误返回 `403`。
- **路由重写与匹配条件边界收紧。** `Location::rewrite` 改为单趟展开变量，避免捕获文本里的 `$var` 被二次替换；`match_query` 键存在性规则（如 `"debug"`）与空值规则（如 `"debug:"`，要求参数值为空 `""`）均可匹配无值布尔查询参数（如 `?debug`）；`match_headers` 存在非法头名时会在 `Location::new` 阶段报错。
- **健康检查与根点 SNI 归一化。** 主动健康检查在解析阶段拒绝非法请求目标字符，并在探测 IPv6 TLS 上游时移除 `HttpPeer.sni` 的 `[` `]` 方括号（`Host` 头仍保留方括号）。证书查找、按 SNI 校验客户端证书策略以及 ACME ALPN 查找均统一归一化单个尾部根点（`.`）。

### Admin、配置同步与 Web 管理台

- **MCP 写入防线与 `$ENV:`/`$FILE:` 密钥遮蔽。** Admin MCP 拒绝通过直接修改、`includes` 片段或调整 `server.locations` 来新增、修改或绕过 `admin` 插件；只读接口对经由 `$ENV:`/`$FILE:` 解析得到的密钥同样替换为 `crc32:` 校验和。
- **支持 `includes` 延迟地址补全与跨构建 `--sync`。** 由 `includes` 提供地址的 `ServerConf.addr`、`StreamConf.addr` 与 `UpstreamConf.addrs` 在未展开形态下允许默认为空（展开后校验仍要求非空）；`--sync` 不再受当前构建 TLS 后端或 Cargo feature 限制，并放行 `BasicConf`、`ServerConf`、`StreamConf`、`UpstreamConf` 与 `CertificateConf` 枚举/模式字段中未展开的 `$ENV:`/`$FILE:` 占位符。
- **Web 管理台切换为双主题与全新 Sites / Locations 视图。** 引入 Carbon Telemetry（深色）与 slate-teal（浅色）双主题，新增按域名聚合的 `Sites` 检查面板与桌面端 `Locations` 优先级工作区（与 `pingap-config` 的 `LocationConf::get_weight()` 在 `weight = 0` 与 UTF-8 字节长度排序上完全对齐，具备脏表单拦截保护并拆分首屏打包体积）。

### 使用这些 crate 的开发者

- **`pingap_cache::{CACHE_READING_TIME, CACHE_WRITING_TIME}` 变更为 `LazyLock<Option<Box<Histogram>>>`。** 启用 `tracing` 特性后，这两个静态缓存耗时直方图改为以 `Option` 包装结果，不再在指标注册失败时触发 panic。

## 0.19.0

在 `0.19.0` 中已发布的变化。

### 上游、服务发现、路由与插件

- **新增原生 HTTP、Consul 与 Kubernetes（`EndpointSlice`）服务发现。** `[upstreams.*]` 在 `static`、`dns`、`srv`、`docker`、`transparent` 之外新增上述三种服务发现后端。见 [pingap-discovery](../crates/discovery.md)。
- **新增每上游 `Host` 覆盖、非幂等重试与按状态码回退。** `[upstreams.*]` 新增 `host`（覆盖发往上游的 `Host` 头），`[locations.*]` 新增 `retry_non_idempotent` 与 `fallback_on_status`，`[streams.*]` 新增 `fallback_upstream`。
- **全部 41 个一等插件统一纳入静态 `PluginSchema` 注册表。** `--strict` / `unknown_keys()` 支持对 `[plugins.*]` 未知键给出拼写提示，KDL 按插件类别精确解析/序列化列表与 `table_list`（含 `combined_auth.authorizations`），且 `cache`、`limit` / `token_quota`（`cluster_sync`）与 `credential_pool` 热更新现正确初始化运行态缓存并提交 `PluginEffects`（不再滞留在 `dry_run` 中）。
- **新增内置 `llm_router` 与 `auto_ban` 插件，收窄 `credential_pool` 告警范围，并限制 `image_optim` 内存与像素上限。** 新增按需启用的 [`llm_router`](../plugins/llm_router.md) 与 [`auto_ban`](../plugins/auto_ban.md)；[`credential_pool`](../plugins/credential_pool.md) 的上游失败告警现绑定到所属上游；[`token_quota`](../plugins/token_quota.md) 新增 `ensure_stream_usage = true` 与权重选项；[`image_optim`](../plugins/image_optim.md) 新增 `webp_quality` 并限制缓冲预分配与全局像素总数。

### 四层代理、TLS 与热更新

- **TCP 上游套接字参数生效与延迟熔断记账。** `[streams.*]` 的 TCP 上游现完整应用目标上游的 `tcp_recv_buf`、`tcp_fast_open` 与 `tcp_keepalive`（`tcp_idle` / `tcp_interval` / `tcp_probe_count`），并仅在出站 PROXY protocol 头及首包预读/首帧报文写入成功后才向熔断器记入连接成功（UDP 重试与回退亦统一感知关停信号）。见 [pingap-proxy](../crates/proxy.md)。
- **更多热更新支持与默认启用 `mimalloc`。** push 模式 `prometheus_metrics`、磁盘上游 TLS 文件（`ca`、`client_cert`、`client_key`）以及 `error_page` 模板文件 `mtime` 变更均支持不重启热更新；Linux 与 macOS 构建默认启用 `mimalloc` 分配器。

### Admin 与 MCP

- **Admin MCP 新增类型化插件配置 Schema 资源。** 只读凭据可读取 `pingap://schema/plugin`（全部内置与已注册自定义插件 Schema，含 `default_step`、`allowed_steps`、可选 Cargo `feature`、运行态 `available` 状态、排序后的 `keys` 及带 `secret` 标记和 `table_list` 嵌套列的类型化 `fields`）与 `pingap://schema/plugin/{category}`。
- **本地 CA、TOTP、自动备份、配置快照、批量事务 API 与 Docker 容器暴露。** Admin 新增可选 TOTP 双因素认证、内置本地开发 CA 签发、定时 `auto_backup_*` 备份与保留清理、多条目原子批量提交接口以及本地 Docker 容器发现。

### 使用这些 crate 的开发者

- **pingap-config**：新增规范静态插件 Schema（`PluginFieldType`、`PluginFieldSpec`、`COMMON_PLUGIN_FIELDS`、`PluginSchema`、`BUILTIN_PLUGIN_SCHEMAS`、`builtin_plugin_schema`、`plugin_schema`、`all_plugin_schemas`、`register_custom_plugin_schema`，驱动 `kdl.rs` 按插件类别识别列表/表列表及 `--strict` 插件 `unknown_keys()` 校验）及封闭的 `EventObserver` 接缝（`MemoryEventHub`、`MemoryStorage::with_event_hub`、`new_memory_config_manager_with_events`），并新增 `UpstreamConf.host`、`LocationConf.{retry_non_idempotent, fallback_on_status}`、`StreamConf.fallback_upstream` 与 `BasicConf.{auto_backup_interval, auto_backup_max_count}`。
- **pingap-upstream**：`TcpPeer` 新增 `pub tcp_fast_open: Option<bool>`（由 `Upstream::select_tcp_peer` / `select_udp_peer` 填充）。
- **pingap-core**：新增通用 PROXY protocol v1/v2 报文解析与向量化四层连接原语（`MAX_PROXY_PROTOCOL_HEADER_LEN`、`ProxyProtocolTimeouts`、`ProxyHeaderAddress`、`ParsedProxyHeader`、`parse_proxy_header`、`read_proxy_header`、`ConnectedL4Stream`、`L4ConnectOptions`、`connect_l4_stream`）；将 `ConnectionInfo`（`ctx.conn.tls_version` 与 `ctx.conn.tls_cipher` 仍保留在 `ConnectionInfo` 上）、`DigestDetail` 与 `TlsHandshakeInfo` 上的原始状态字段整合为位打包 `TlsHandshakeState`（`tls_handshake_state` / `state`）；新增 `CacheResourceKeyspace`、`VariantSpec`、`CacheTargetUri`、`SliceSlot`、`CacheSlot`、`PrimaryKeyOffsets`、`CacheQueryRule::settle_cow` 与 `CacheInfo.slice_slot`（保留 `CacheInfo::plain_base_keys` 与重导出的缓存键辅助函数）；新增有状态插件副作用延后提交原语（`StagedClusterQuota`、`ClusterQuotaRegistry::stage`、`StagedCredentialPoolMetrics`、`stage_credential_pool_metrics`）。
- **pingap-cache**：移除 `SLICE_META_SLOT`、`format_slice_slot`、`is_slice_of_base`（迁至 `pingap_core::PrimaryKeyOffsets::is_slice_of_base`）与 `HttpCache::purge_slices_for_base`；新增 `ResourcePurgeSpec`、`HeaderMatchScope`、`InspectedSliceManifest`、`InspectedResource` 与 `HttpCache::{inspect_resource, purge_resource, purge_slices}`（`inspect_slice_manifest` 改为返回 `InspectedSliceManifest`）。
- **pingap-plugin**：`PluginFactory` 新增 `register_with_ctx`、`build_staged` 与 `create_with_ctx`，并导出 `PluginBuildCtx`、`PluginEffects` 与 `StagedPlugin`（原有 `PluginFactory::register` 与 `create` 保持源码兼容）。
- **pingap-certificate**：`TlsSettingParams` 将监听器客户端校验统一收敛至 `GlobalCertificate::with_listener_auth`，`validate_tls_config(&PingapConfig)` 统一校验 `servers` / `streams` / `certificates` 的 TLS 后端限制与双证书客户端校验策略一致性（替代原 `validate_servers_tls_for_backend` / `validate_streams_tls_for_backend` / `validate_certificates_tls_for_backend` / `validate_dual_certificate_client_auth`），并新增 `ListenerClientAuthConf`、`PreparedClientAuth` 与 `TlsAccessError`。
- **pingap**（根 crate `src/lib.rs`）：在 `0.18.0` 库 API 基础上新增导出 `register_plugin_with_ctx`、`register_custom_plugin_schema`、`PluginFieldSpec`、`PluginFieldType`、`PluginSchema`、`PluginBuildCtx`、`PluginEffects` 与 `StagedPlugin`。

## 0.18.0

在 `0.18.0` 中已发布的变化。

### 上游、路由与缓存

- **配置慢响应头阈值（`backend_slow_threshold`，`Slow Outlier`）时同样自动启用 `backend_stats`。** 未显式配置 `enable_backend_stats` 时会自动开启后端统计（显式设为 `false` 仍关闭统计并打印校验警告）。
- **`[locations.*]` 新增 `match_methods` 与同权重 `predicate_count` 次级决胜。** `match_methods` 提供不区分大小写的 HTTP 方法谓词列表；当 `get_weight()` 相同时按已启用的 `match_*` 条件维度数（`match_methods`、`match_headers`、`match_query`、`match_cookies`）排序，使条件路由不受 `server.locations` 列表顺序影响而排在无条件兜底路由前面，需要人工指定顺序请显式设置 `weight`。见 [pingap-location](../crates/location.md)。
- **`[upstreams.*]` 新增 `backend_slow_threshold` 与 `h2_ping_interval`。** `backend_slow_threshold` 在上游响应头耗时超阈时触发 `Slow Outlier` 失败计数推动熔断摘除（不中止当前响应、不误伤 SSE 或慢上传）；`h2_ping_interval` 为 `h2`/`h2h1` 上游连接周期发送 HTTP/2 `PING` 心跳并在超时后按 `504` 处理与驱逐。见 [pingap-upstream](../crates/upstream.md)。
- **分段缓存（`Cache Slice`）与集群配额增量同步（`Cluster Quota Sync`）。** [`cache`](../plugins/cache.md) 新增 `bypass_range` 与 `slice_size`（字节分片缓存，含跨分片强 `ETag` / `Last-Modified` 校验、顺序流式拼接与磁盘清单联动 `PURGE`）；[`limit`](../plugins/limit.md)（`type = "rate"` 且 `mode = "exact"`）与 [`token_quota`](../plugins/token_quota.md)（`max > 0`）均新增可选 `cluster_sync` 与 `sync_interval`（默认 `1s`、最小 `100ms`），请求热路径保持本地内存判定，后台服务通过 `<etcd_path>-events/cluster_quota` 异步批量同步增量。

### 服务与 UDP 四层代理

- **新增四层 UDP 代理（`[streams.*]` `protocol = "udp"`）。** 支持按 `responses >= udp_responses * requests` 与单调 `idle_timeout` / `max_connections` 管理有界 `UDP Session`、仅由 UDP 引用的未配置检查上游自动设为 `"none"` 并支持 `udp://` 主动探测、通配地址 `IP_PKTINFO`/`IPV6_RECVPKTINFO` 源/目的地址还原、规范化 UDP 地址重叠校验、Unix 默认 `SO_REUSEPORT` 配合关停即时释放及在途排流、`(protocol, addr)` 判重允许 TCP/HTTP 与 UDP 共享如 `:53` 端口，以及 `v2` `DGRAM` `0x12`/`0x22` `send_proxy_protocol`。四层 TLS 监听器同时拒绝策略不一致的 SNI 与 `acme-tls/1` 挑战握手。见 [pingap-proxy](../crates/proxy.md)。
- **`[servers.*]` 在未开启 `global_certificates = true` 时配置 `tls_cipher_list`、`tls_ciphersuites`、`tls_min_version` 或 `tls_max_version` 会在校验阶段被拒绝。** 此前非 TLS server 监听器会静默忽略这些选项；现在启动、`pingap -t` 与重载均直接报错，行为与 `ja4`、`strict_sni`、`tls_client_ca` 及 `[streams.*]` 一致。

### 热更新、运维与上游就地刷新

- **进一步扩展就地热更新能力（含完整 `access_log` 热更新与 `pid_file` 重启跟踪）：**
  - `[basic]`：`name` 与 `labels`（原子更新 webhook Metadata、动态日志占位符 `{$name}`/`{$label:<key>}` 及活跃 OpenTelemetry tracer 资源属性）、`restart_ready_timeout`、`auto_restart_check_interval`、`log_compress_*`、`docker_labels_*`（关闭或保持运行中的服务；启动时未运行则首次开启仍需重启）与 `upgrade_sock`（同步运行态快照，不再误报需要重启）。
  - `[servers.*]`：`keepalive_request_limit`（作用于新建与已打开的 HTTP/1.x 长连接）、`modules`（实时开关 `grpc-web`）、pull 模式 `prometheus_metrics`、`ja4`（开启 `global_certificates = true` 时）、`tls_client_ca` / `tls_client_auth` / `tls_client_crl`（含磁盘 CA/CRL 轮换）与 `otlp_exporter`（在 `tracing` 构建下后台安全刷盘退役旧 `SdkTracerProvider`）。
  - `[streams.*]`：`udp_responses` 与 `tls_client_ca` / `tls_client_auth` / `tls_client_crl`（保持开启 `global_certificates = true` 时）。
  - **完整 `access_log` 热更新与重启跟踪**：调整输出路径、写入参数（`rolling`、`keep`、`channel_buffer`、`flush_timeout`、syslog 传输参数）、切换应用日志目标或开关日志均可就地生效（打开新目标失败时保留原日志任务不受影响，旧任务在释放后自动刷盘退出，动态文件注册到日志压缩任务）；优雅重启变更 `basic.pid_file` 时同步跟踪新目标 PID 文件确认就绪。
- **`[upstreams.*]` 热重载支持静态端点就地刷新与上游重建状态迁移。** 静态上游仅修改 `addrs`（或权重）时通过 `StaticDiscovery` 就地刷新，保留 `backend_stats`、熔断器状态、`least_conn` 在途计数、连接数、`slow_start` 进度与保留节点健康状态并仅探测新增后端（一对一替换启用滚动回退）；策略变化或切换发现方式时迁移重建并跳过未变探针下的已失败节点；仅改 `remark` 零耗时更新。见 [pingap-upstream](../crates/upstream.md)。

### 证书与 ACME

- **ACME 订单与 CA 动态签发叶证书的默认 ECDSA 密钥由 P-256 切换为 P-384。** 跟随 Let's Encrypt 建议（通过 `instant-acme 0.8.6` / `rcgen 0.14.12`），`acme_key_type = "ecdsa"`（及未设置时）与 CA 动态签发叶证书默认使用 P-384；已有证书在续期前不受影响，`acme_key_type = "rsa"` 仍可显式指定。
- **单证书粒度双向 TLS 覆盖（`[certificates.*]` `tls_client_ca`、`tls_client_auth`、`tls_client_crl`）与无条件 `421` 连接复用防护。** `[certificates.*]` 条目可按 SNI 覆盖客户端校验设置或在 `openssl` 构建下用 `tls_client_auth = "none"` 豁免（`tls-rustls` 构建拒绝单证书级字段）。共享同一域名或 `is_default = true` 的双证书必须声明一致策略，激活 `acme-tls/1` 挑战时自动跳过客户端校验；无论是否开启 `strict_sni`，TLS HTTP 请求的 `Host` 解析出与握手不同的客户端校验策略（或解析为 `require` 但未出示已校验客户端证书）均直接返回 `421 Misdirected Request`。见 [pingap-certificate](../crates/certificate.md#按证书-sni-校验客户端证书-双向-tls)。

### AI 网关内置插件

- **新增 AI 网关内置插件（`token_quota` 与 `credential_pool`），默认按需启用：**
  - [`token_quota`](../plugins/token_quota.md) 基于“预检放行 + 响应流结束（及断连兜底）后扣费”的滑动窗口机制按租户限流大模型 Token 预算（`max = 0` 进入纯观测模式），零缓冲实时识别 OpenAI Chat/Responses、Anthropic Messages（跨 `message_start` 与 `message_delta` 合并）与 Google Gemini（`usageMetadata`）的 JSON 与 SSE 用量，写入 `{:llm_prompt_tokens}` / `{:llm_completion_tokens}` / `{:llm_total_tokens}` 与 OpenTelemetry `gen_ai.usage.*`（`tracing` feature）。
  - [`credential_pool`](../plugins/credential_pool.md) 对上游 API 密钥按权重轮换注入请求头（`Authorization` 默认 `Bearer ` 前缀）或查询参数，对冷却状态码（默认 `429`、`401`、`403`）短暂冷却并在不污染节点健康统计的情况下自动换密钥重试（含 Pingora `64 KiB` 重试缓冲内的 `POST` 请求）；`credentials` 在配置 diff 与只读 Admin/MCP 视图中遮蔽为 `crc32:`。

### Admin 与诊断

- **Admin API、Web UI 与 MCP 支持单条目乐观并发控制（`Entry Digest`）。** `GET /api/configs` 与 `/api/configs/full` 返回按条目计算的规范 SHA-256 `digests` 映射（`GET /api/configs/{category}/{name}` 与成功的 `POST` 响应头返回 `ETag`）。未传 `If-Match` / `If-None-Match` 仍无条件写入，携带前置条件头（Web UI 自动发送、MCP 通过可选 `expected_digest` 传入）时按单条目执行 CAS（`etcd://` 下走原子 `Txn` `mod_revision`），冲突时返回 `409 Conflict` 与当前最新条目状态。见 [admin](../plugins/admin.md#单条目乐观并发控制-entry-digest)。
- **内存诊断环按事件类型分桶隔离（`/api/debug/events` 与 MCP `get_recent_events`）。** 改为按类别独立维护 200 条环形队列防止 `5xx`/`dry_run` 挤出 `reload_fail`，并新增 `slow`（`Slow Outlier` 采样）与 `stream_error`（四层错误）类别。

### 使用这些 crate 的开发者

- **pingap-config**：新增 `UpstreamConf.backend_slow_threshold`、`UpstreamConf.h2_ping_interval`、`UpstreamConf::policy_hash_key`、`LocationConf.match_methods`、`LocationConf::predicate_count`、`LocationConf::priority_key`、`CertificateConf.{tls_client_ca, tls_client_auth, tls_client_crl}`、`listener_tls_files_hash`、`ServerConf::tls_files_hash`、`StreamConf::tls_files_hash`、`PluginCategory::{TokenQuota, CredentialPool}`，以及单条目乐观并发类型与方法（`ConfigDigests`、`ConflictDetail`、`EntryCondition`、`Error::Conflict`、`StoredEntry`、`check_entry_condition`、`ConfigManager::update_checked_with_condition`、`ConfigManager::delete_with_condition`、`Storage` CAS 方法）。
- **pingap-discovery**：新增 `StaticDiscovery`（`with_enablement`、`replace`、`set_enabled`）、`resolve_static_backends` 与 `backend_hash_key`。见 [pingap-discovery](../crates/discovery.md)。
- **pingap-health**：新增 `HealthCheckSchema::{Udp, None}`、`UdpHealthCheck`（`udp://host?send=...&expect=...`）及 `"none"` / `"off"` 禁用模式。
- **pingap-upstream**：新增 `prepare_upstreams` 与 `PreparedUpstreams`、`Upstream::select_udp_peer`、`BackendStats::{with_slow_threshold, slow_threshold, on_response_with_latency}`、为 `BackendStats::matches_config` 增加 `slow_threshold` 参数，并将公开字段 `Upstream.key` 替换为方法 `Upstream::key(&self) -> String`。
- **pingap-core**：新增 `new_udp_proxy_protocol_v2_header`、`UpstreamInfo.header_wait_started_at`、`UpstreamInstance::{on_response_with_latency, slow_threshold, has_slow_threshold}`、`RecentEventKind::{Slow, StreamError}`、`CtxLogField::{LlmPromptTokens, LlmCompletionTokens, LlmTotalTokens}`、`LlmTokenUsage`、`UpstreamAttemptAction`、`UpstreamAttemptHook`、`ExactRate` 集群同步方法与 `QuotaDelta` / `ClusterQuotaEvent` / `ClusterQuotaRegistry` 全局函数；`get_identity` 改为返回 `Arc<Identity>`（通过 `ArcSwap` 原子更新）；新增 `ConnectionInfo.requests_on_connection`、`RequestState.internal_subrequest`、`CacheSliceConfig`、`CacheInfo.slice` 与 `CacheInfo::plain_base_keys`。
- **pingap-cache**：新增 `SLICE_META_SLOT`、`format_slice_slot`、`is_slice_of_base`、`HttpCache::record_slice_cached` 与 `HttpCache::purge_slices_for_base`。
- **pingap-plugin**：新增 `PluginFactory::create_named`。
- **pingap-logger**：新增 `open_async_logger` / `is_file_log_target`、`new_dynamic_log_compress_service`，以及 `{$name}` / `{$label:<key>}` 按 `get_identity()` 动态求值。
- **pingap-certificate**：新增按 SNI / 热更新客户端校验类型（`ClientAuthPolicy`、`ListenerClientAuth`、`TlsCertificate::has_client_auth_override`、`CertificateProvider::has_client_auth_overrides`，以及 `tls-rustls` 下的 `DynamicRustlsClientVerifier`）。
- **pingap-otel**：新增 `OtelService`、`set_resource_attributes`、`current_resource_attributes`、`reload_resource_attributes`、`reload_server_tracer`、`remove_server_tracer` 与 `shutdown_all_providers`。
- **pingap**（根 crate `src/lib.rs`）：新增公开库入口（`register_plugin`、`plugin_factory`、`run`、`run_with_args` 及 `Plugin` / `PluginConf` / `Ctx` / `HttpResponse` / `Session` / `Bytes` / `http` / `RequestHeader` / `ResponseHeader` / `ResponseBodyPluginResult` / `BError` / `PingoraError` / `PingoraResult` / `pingora` 等重导出），支持第三方工程以编译期依赖方式将自定义插件集成进单一可执行文件。

## 0.17.0

在 `0.17.0` 中已发布的变化。

### 上游、路由与缓存

- **HTTP/2 上游的 `max_h2_streams` 默认值为 `100`。** 当上游设置了 `alpn = "H2"` 或 `"H2H1"` 且未显式配置 `max_h2_streams` 时，每条上游连接的并发 HTTP/2 流数默认设为 `100`，不再沿用 pingora 默认的 `1`。若后端要求单连接单流，请显式配置 `max_h2_streams = 1`。
- **配置熔断规则时自动启用 `backend_stats`。** 当配置了 `circuit_break_max_consecutive_failures` 或 `circuit_break_max_failure_percent` 且未设置 `enable_backend_stats` 时会自动开启后端统计；显式设为 `false` 仍关闭统计并打印配置警告。
- **上游地址使用 `:443` 但未配置 `sni` 会发出校验警告。** Pingap 仅在配置了 `sni` 时才对上游发起 TLS 连接，未设置 `sni` 时会向 `:443` 发送明文 HTTP；启动、`pingap -t` 和重载会打印一次警告（`--strict` 下仍为警告）。
- **新增的重试、慢启动与缓存控制选项均为可选**（但 `etcd://` 下的 `cluster_purge` 默认为 `true`）：
  - `[locations.*]` 新增 `retry_status_codes`（逗号分隔 `400..=599`，未设 `max_retries` 时默认允许重试 `1` 次，显式 `max_retries = 0` 可关闭；上游已响应后不再回退 `fallback_upstream`）。见 [pingap-location](../crates/location.md)。
  - `[upstreams.*]` 新增 `slow_start`（在设定时长内将新上线或恢复节点的有效权重从 `10%` 线性爬坡至 `100%`，支持 `round_robin`、`least_conn` 与 `sticky` 会话）。见 [pingap-upstream](../crates/upstream.md)。
  - [`cache`](../plugins/cache.md) 新增 `use_stale`、`stale_if_error`、`stale_while_revalidate`、`lock_age`、`lock_timeout`、`min_uses`、路径前缀 `PURGE /prefix/*` 与响应标签清理（`Cache-Tag` / `X-Cache-Tag`），返回 `204` 与 `x-purged-count`。`etcd://` 下 `cluster_purge` 默认为 `true`（设为 `false` 保留仅本地清理）。

### 服务与四层 TCP/TLS 代理

- **新增四层 TCP 与 TLS 代理（`[streams.*]`）以及 server、PROXY protocol 选项均为可选开启：**
  - `[streams.*]` 新增与 L7 HTTP 流水线隔离的四层监听器，支持纯 TCP 转发（`upstream`）、TLS SNI 透传（`sni_routes`、`sni_read_timeout`）与本地 TLS/双向 TLS 终结（`global_certificates`、`tls_cipher_list`、`tls_ciphersuites`、`tls_min_version`、`tls_max_version`、`tls_client_ca`、`tls_client_auth`、`tls_client_crl`）、`access_log`、`proxy_protocol` 与 `send_proxy_protocol`（`v1`/`v2`）。在 `tls-rustls` 构建下，stream 的 `tls_cipher_list`/`tls_ciphersuites`/`tls_min_version`/`tls_max_version` 会在配置校验阶段拒绝，与 `[servers.*]` 一致。见 [pingap-proxy](../crates/proxy.md)。
  - `[servers.*]` 新增 `tls_client_crl`、TLS 握手前 `allow_ips` / `deny_ips`、`min_send_rate`、`total_drain_timeout` 与 `keepalive_request_limit`。
  - 入站 PROXY protocol v2 头可通过 `$proxy_protocol_*` / `$proxy_protocol_tlv_0x..` 注入请求头并在访问日志中使用 `{:proxy_protocol_*}`（连接无对应 TLV 时头值置空以防伪造）。

### 热更新、优雅退出与命令行

- **`0.17.0` 起新增支持就地热更新的配置项：** `[basic]`（`log_level`、`trusted_proxies`、`error_template`、`shutdown_drain_delay`）、`[servers.*]`（`locations`、`strict_sni`、`enable_server_timing`、`downstream_read_timeout`、`downstream_write_timeout`、`h1_pipelining`、`allow_ips`、`deny_ips`、`min_send_rate`、`total_drain_timeout`、`remark` 及格式/过滤参数级别 `access_log`）与 `[streams.*]`（`upstream`、`sni_routes`、`proxy_protocol`、`send_proxy_protocol`、`connect_timeout`、`idle_timeout`、`sni_read_timeout`、`max_connections`、`allow_ips`、`deny_ips`、`remark` 及格式/过滤参数级别 `access_log`；变更输出路径或写入器参数在 `0.18.0` 之前仍需重启）。
- **`health` 插件在优雅退出排流期间返回 `503` 与 `"draining":true`**，并支持可选 `basic.shutdown_drain_delay` 两阶段 `SIGTERM` 排流（`-d -u` 的 `SIGQUIT` 仍无延迟交接）。见 [health](../plugins/health.md)。
- **新增命令行参数：** `--from-nginx <FILE>`、`--from-caddy <FILE>` 与 `--save-conf <path>`。

### 证书与 ACME

- **使用 Let's Encrypt staging 环境（`https://acme-staging-v02.api.letsencrypt.org/directory`）申请证书会打印警告。**
- **`tls_alpn_challenge = true` 拒绝通配符域名、`dns_challenge` 与 `tls-rustls`。** 见 [pingap-acme](../crates/acme.md)。

### Admin

- **只读账号与只读 token 在 API 响应中对密钥做遮蔽处理（`crc32:`）。** 覆盖 `/api/configs*`、`/api/config-history*` 与快照列表；可写账号仍返回原值。见 [admin](../plugins/admin.md)。
- **新增可选 Admin MCP 服务（`POST <path>/api/mcp`）。** 默认关闭（`enable_mcp = false`）。见 [admin](../plugins/admin.md#mcp-服务)。

### 使用这些 crate 的开发者

- **tokio 可以回到 1.54。** pingora 0.9.1 不再给连接建容量为 0 的缓冲区（[cloudflare/pingora#1059](https://github.com/cloudflare/pingora/issues/1059)），解除了 `tokio = ">=1.53.3, <1.54"` 限制。
- **pingap-config**：`PingapConfig` 新增 `streams: HashMap<String, StreamConf>`、`StreamConf`、`UpstreamConf.slow_start`、`LocationConf.retry_status_codes`、`ServerConf`（`allow_ips`、`deny_ips`、`min_send_rate`、`total_drain_timeout`、`keepalive_request_limit`）、`CertificateConf.tls_alpn_challenge` 与 `BasicConf`（`shutdown_drain_delay`、`docker_labels_enabled`、`docker_labels_server`、`docker_labels_tls_server`）。
- **pingap-core**：`ConnectionInfo::{remote_addr, server_addr}` 从 `Option<String>` 改为 `Option<AddrStr>`，新增 `get_remote_addr_str`，`UpstreamInfo.address` 改为 `Arc<str>`，`OtelTracer::new_upstream_span` 接受 `impl Into<Cow<'static, str>>`，并新增 `proxy_protocol_tlvs` 与 `CtxLogField::ProxyProtocol*`。
- **pingap-location**：`LocationHostIndex::candidate_indices` 返回类型由 `Vec<usize>` 改为 `CandidateIndices<'_>`。
- **pingap-logger**：`Parser` 新增 `needs_latency`，并新增 `StreamLogContext`、`StreamLogParser` 与 `StreamLogger`。
- **pingap-certificate**：`TlsSettingParams` 新增 `client_crl`，并导出 `validate_streams_tls_for_backend` / `validate_certificates_tls_for_backend`（在 `0.19.0` 中已统一收敛至 `validate_tls_config`）。

## 0.16.0 升级到 0.16.2

在 `0.16.1` 与 `0.16.2` 中已发布的变化。

### 插件

- **`image_optim` 输出的 png 不再是原来的字节。** png 的调色板原来由 `imagequant` 生成，现在由 `color_quant`（NeuQuant）生成，颜色的统计、抖动以及用多少种颜色由 Pingap 自己完成。在用来对比的六张图片上，默认 `png_quality` 下有五张的体积在小 14% 到大 8% 之间，另一张（`imagequant` 只用了 20 种颜色的图标）大了一半；信噪比有五张相差在 2 dB 以内，一张高 4 dB。`png_quality` 的取值范围和方向不变，含义是对调色板误差的限制：见 [image_optim](../plugins/image_optim.md#png)。颜色不超过 256 种的图片在任何取值下都保留全部颜色，而 `imagequant` 在取值较低时会减少颜色。缓存里已有的内容是旧编码器写的，到期之前不会变。
- **`image_optim` 重新编码没有收益时发送原图**：png 仍以 png 返回、jpeg 仍以 jpeg 返回，而结果并不更小的情况。以前会发出重新编码后的结果，比原图还大。

- **`br` 响应现在是完整的 brotli 流。** pingora 0.9.0 压缩的每个流都漏掉了最后一个块，`compression` 的两种模式都受影响：浏览器能正常显示，严格的解码器（Node 的 `fetch`、`brotli -t`）会拒绝（[#256](https://github.com/vicanso/pingap/issues/256)）。上游模式之前存进缓存的仍是不完整的流，直到过期：请 purge。上游模式下，`Content-Length: 0` 的响应也不再在零个字节上标 `Content-Encoding`。
- **`oidc` 和 `stats` 写错的 `step` 会被拒绝。** 不是 step 名字的值以前被当成 `request`，插件照常运行。插件不支持的真实 step 本来就会报错。现在 `pingap -t` 报 `Invalid step(...)`。

### 缓存

- **内存缓存在 `eviction = true` 时把响应头算进权重。** `finish` 以前只把 body 的长度交给 LRU，存下来的对象在 `get_weight` 里还算上 meta。靠近容量上限的条目会稍早被换出。文件缓存不用这个权重。`max_file_size` 仍然只看 body。

### 许可证

- 所有构建都不再链接 copyleft 许可证的代码。`imagequant`（GPL-3.0-or-later）原来在 `-full`、`-rustls-full` 压缩包以及 `:full`、`:rustls-full` 镜像里；`option-ext`（MPL-2.0，经 `dirs` 引入）原来在每一个构建里。
- 去掉 `dirs` 之后，路径开头的 `~/` 用标准库的 home 目录展开，在 Linux 和 macOS 上与原来相同：`HOME`，没有设置或设置为空时取系统里该用户的记录。

### 通知

- **崩溃后的启动会报出来。** 进程启动时发现上一次运行没有结束——崩溃、panic，或者因内存不足被结束——会以 error 级别写日志，并发出 `Error` 级别的 `abnormal_exit` 通知，管理后台首页也会显示。配置了 `webhook_notifications = ["*"]` 的部署不用改配置就会收到；不想要的话请逐项列出类别。为此进程会在 pid 文件所在目录留下一个小文件 `pingap-<hash>.state`：见[异常退出](../crates/webhook.md#异常退出)。

### 地址

- **写成 IPv4 映射形式的网段就是对应的 IPv4 网段。** `ip_list`、`basic.trusted_proxies`，以及用同一套匹配的其他列表（`maintenance`、`combined_auth`、cache 的 `purge_ip_list`）里的 `::ffff:192.168.1.0/120` 以前匹配不到任何地址：查询被收成 IPv4，网段却仍按 IPv6 保存。现在它匹配 `192.168.1.0/24`，包括被看成 `::ffff:192.168.1.7` 的客户端。写成 IPv4 的网段不变。短于 96 的前缀（`::/0`）仍然只匹配 IPv6。

### 使用这些 crate 的开发者

- **pingap-util**：新增 `home_dir()`，`resolve_path` 展开 `~` 用的就是它。`IpRules` 把 IPv4 映射前缀存成对应的 IPv4 网段：`::ffff:192.168.1.0/120` 匹配 `192.168.1.7`。
- **pingap-core**：`basic.trusted_proxies` 对映射前缀做同样的处理。代理只在 `Plugin::step()` 等于当前回调时调用 `handle_request`，默认是 `request`。请求阶段不是 `request`、又没有实现 `step()` 的插件不再被调用。`handle_response_body` 和 `handle_upstream_response_body` 只在 `handles_response_body()` 或 `handles_upstream_response_body()` 返回 `true` 时调用，默认都是 `false`。改响应头的回调不变。
- **pingap-imageoptim**：`image_optim` 插件不再由 `main` 之前的构造函数注册。自己写程序使用这个 crate 的，要在创建插件之前调用 `pingap_imageoptim::register()`；不调用的话，工厂里没有 `image_optim`。
- **pingap-plugin**：它的插件改为在第一次调用 `get_plugin_factory()` 时放进工厂，不再在 `main` 之前，对调用方没有影响。`PluginFactory` 现在是公开导出的。这些 crate 不再依赖 `ctor`。`PluginFactory::register` 返回 `Result`，category 为空或已经登记过就拒绝（`Plugin {category} invalid, message: category is already registered`），不再换掉原来的构造函数。
- **pingap-proxy**：服务器的压缩模块换成了 `pingap_core::ResponseCompression`（它会补全 brotli 流，[#256](https://github.com/vicanso/pingap/issues/256)），不再是 pingora 的。自己写的插件如果要调整压缩，得按这个类型取：`downstream_modules_ctx.get_mut::<pingap_core::ResponseCompression>()`。按 pingora 的 `ResponseCompression` 取会拿到空，插件也就静默地不再调整压缩，不会报错。它 deref 到 pingora 的 `ResponseCompressionCtx`，上面的调用不用改。
- **0.16.2 中限制 tokio 低于 1.54**：`0.16.1` 与 `0.16.2` 因 pingora 0.9.0 会为连接创建容量为 0 的缓冲区，将 `tokio` 限制为 `>=1.53.3, <1.54`（[cloudflare/pingora#1059](https://github.com/cloudflare/pingora/issues/1059)）；`0.16.2` 之后升级到 pingora 0.9.1 已解除该限制（见上文）。

## 从 0.15 升级到 0.16

0.16 改动很大，其中很大一部分是“变严格”：0.15 接受了、但实际上没有生效的配置，现在会被拒绝；一些原来相信客户端所发内容的判断，现在不再相信。

### 升级之前

1. **用新版本的二进制对正在使用的配置执行 `pingap -t`**。`-t` 现在会像启动时一样构建每个 upstream、location、插件、证书和 server，所以启动时会报的错它都会报。systemd unit 一直把它作为 `ExecStartPre`：检查变严格之后，0.15 能启动（只是打了一条 error 日志）的配置，现在会让 unit 启动失败。
2. **如果客户端和 Pingap 之间还有别的东西（CDN、负载均衡），配置 `basic.trusted_proxies`**。不配的话，按地址做的规则不再读取 `X-Forwarded-For`，见[客户端地址](#客户端地址)。
3. **缓存会从空开始**：缓存键变了，0.15 存下的内容都找不到。见[缓存](#缓存)。
4. **有按 `502` 告警的吗？** 上游超时现在返回 `504`。
5. 留着旧版本的二进制。`install.sh` 可以用 `PINGAP_VERSION=0.15.0` 安装指定版本，见[回退](#回退)。

### 现在会被拒绝的配置

被拒绝的表现是：启动和 `-t` 报错；重载不生效（保持运行中的配置）；admin 返回 `400`。

| 情况 | 0.15 | 0.16 |
| --- | --- | --- |
| location 引用了不存在的插件、插件的 `category` 不认识、插件构建失败 | 打日志；location 在**没有**这个插件的情况下提供服务 | 启动失败，例如 `plugin(<name>) of location(<location>) is not found` |
| 插件选项的类型不对（`status = "503"`、`max = "100"`、`lock = 2`） | 悄悄用默认值 | `<key> must be an integer, got string "503"` |
| `access_log` 里没有任何请求字段（`access_log = "/var/log/pingap/access.log"`） | 每个请求把这段文字原样打印一次 | 拒绝；写成 `"<路径> combined"` 或带 `{...}` 的格式 |
| upstream 的 `discovery` 不是 `static`、`dns`、`srv`、`docker`、`transparent` 之一 | 当成静态地址 | 拒绝；大写的 `DNS` 现在就是 DNS 发现 |
| `dns`、`srv`、`docker` 发现配了 `update_frequency = "0s"` | 只解析一次，之后不再更新 | 拒绝 |
| `tcp_idle` / `tcp_interval` 小于 1 秒、`tcp_probe_count = 0` | 接受，然后每条连接都失败 | 拒绝 |
| `dns_server` 不是 `ip` 或 `ip:port` | 悄悄丢弃 | 拒绝 |
| `directory` 插件没有 `path` | 以工作目录作为根目录 | 拒绝：`path is required` |
| 在没有 `geo` 特性的构建（发布的二进制都是）里，location 用了 `geo_restriction` | 不做限制地提供服务 | 拒绝 |
| `--admin=user@addr`（没有密码）、格式不对的 `authorizations` 条目 | admin **无认证**运行 | 拒绝 |
| 证书和私钥不配对 | 校验通过 | `-t` 和 admin 保存时拒绝 |
| `log_compress_algorithm` 不是 `gzip` 或 `zstd`、`circuit_break_max_failure_percent` 大于 100、`auto_restart_check_interval` 小于 1 秒 | 接受 | 拒绝 |
| `webhook_type = "ntfy"`，而 `webhook` 不是 topic 的地址（没有路径，或者最后一段不是 ntfy 能接受的 topic 名：`/hook.php`） | 和 0.15 不认识的其他类型一样，向这个地址发通用 JSON | 拒绝：`the url of ntfy names no topic`。想保留通用 JSON 的话，把类型改成别的名字 |

**Pingap 不读取的键**（`trusted_proxy` 这类拼写错误，或从来不存在的键，比如 `basic.cache_directory`、server 上的 `tcp_fast_open`）以前被悄悄丢弃。现在在启动、`-t` 和重载时给出警告：`basic: unknown key "trusted_proxy", did you mean "trusted_proxies"?`。加上 `--strict`（或设置 `PINGAP_STRICT`）之后是错误。插件内部的键不做检查。

**整个值写成 `$ENV:NAME` 或 `$FILE:/path`** 时，现在在所有文本字段里都会被替换成环境变量或文件的内容；0.15 把它们当成字面文本（`dns_service_url` 除外）。变量没有设置、文件读不到都是错误。

### 客户端地址

按客户端地址做判断的规则——`ip_restriction`、按 ip 的 `limit`、`geo_restriction`、`combined_auth` 的 `ip_list`、`basic_auth` 和 admin 的失败锁定、缓存 `PURGE` 的白名单——以前会取任何人发来的 `X-Forwarded-For` 的第一项。客户端想写什么地址都可以。

- **没有配 `basic.trusted_proxies` 时**，现在按连接的对端地址来。如果前面有一层没有列出的代理，这个地址就是代理的地址：白名单要么放行所有人、要么谁都不放行，所有客户端共用一个限流额度，输错几次密码会把所有人都锁住。
- **配了 `basic.trusted_proxies` 时**，客户端是 `X-Forwarded-For` 里从右往左第一个不是可信代理的地址；0.15 取的是最左边那一项，而那一项是客户端自己写的。要把每一跳都列出来：CDN 在负载均衡前面、只列了负载均衡时，客户端地址就是 CDN 的地址。

没有配可信代理时，访问日志的 `{client_ip}`、`hash:ip` 和 `forward_auth` 发出的地址仍然读取任何人发来的 `X-Forwarded-For`。配了 `basic.trusted_proxies` 之后，它们和上面一样取从右往左第一个不是可信代理的地址，而以前取的是最左边那一项。

### 缓存

- **缓存键变了**（键里有了 host，HTTP/1.1 和 HTTP/2 下的键也一致了），所以缓存从空开始。0.15 的文件留在磁盘上，直到被淘汰或清理（`inactive`，默认 48 小时）；想马上腾出空间就清空目录。
- **`PURGE` 按 host 生效**：发给 `127.0.0.1` 的清除请求要带 `-H 'Host: <站点>'`。
- **存什么**：带 `Set-Cookie` 的响应不再存；带 `Authorization` 的请求的响应只有在源站声明 `public`、`s-maxage` 或 `must-revalidate` 时才存；默认的 1 秒有效期只用于默认可缓存的状态码，不再用于 `302`、`401`、`502`。
- **`headers`**（进缓存键的请求头）在生成缓存键时读取，也就是所有 request 插件运行完之后：键里放的是发给上游的内容。别的插件设置的头在键里，被插件删掉的头不在；见 [cache](../plugins/cache.md)。
- 带 `Upgrade` 头的请求（WebSocket 握手）不查缓存，也不保存。
- `eviction = false` 和 `predictor = false` 现在表示关闭；以前只要写了这个键就是开启。

### 路由与请求

- **location 按规范化之后的路径匹配**：解一次百分号编码、处理 `.` 和 `..`、合并 `//`、去掉 `;参数`、把 `\` 当成 `/`。以前换一种写法就会落到兜底 location 的请求，现在会经过它本来所属 location 的插件。按编码后的写法写的正则（`~^/a%20b`）不再匹配。请求仍然按客户端发来的样子转发。
- 请求目标既不是路径也不是 url 时返回 `400`。
- **上游超时返回 `504`**；上游的其他失败仍然是 `502`。
- 低于 `500` 的错误以 `info` 级别记录为 `request refused`，不再以 `error` 级别记录为 `fail to proxy`；错误页不再显示上游地址和错误链。
- 访问日志的 `{status}` 和状态码指标记录的是客户端实际收到的状态：缓存的重新验证不再记成 `304`。
- 重试会换一个后端，不再回到刚刚失败的那个。
- `basic.threads = 0` 表示每个核一个线程，和文档一致；0.15 里它表示一个线程。

### 插件

- **`limit`** 的 rate 模式：`max` 是任意一个 `interval` 内允许的请求数，按滑动窗口计算。0.15 在第一个 `429` 之前会放过大约两倍的请求，而且一直重试的客户端会一直被拒绝。`weight` 不再使用，配了会有警告。
- **`jwt`** 使用 `secret` 时：没有 `exp` 的令牌被拒绝（`401`），`require_exp = false` 恢复原来的行为。上游返回的声明里没有 `exp` 时，`auth_path` 不签发令牌。过期判断现在有 60 秒的 `leeway`。
- **`directory`**：名字以点开头的文件和目录返回 `404`（`hidden = true` 可以放开，`.well-known` 始终可以访问）；`GET`、`HEAD` 之外的方法返回 `405`；目录路径不带结尾的斜杠时重定向。
- **`compression`**：编码按 zstd、brotli、gzip 的顺序选择，和客户端列出的顺序无关；`min_length` 在默认模式下也生效；`text/event-stream`、`Cache-Control: no-transform` 和部分内容（`206`）不压缩。`mode = "upstream"` 时，同一 location 上别的插件要读取响应体的响应也不压缩：[`sub_filter`](../plugins/sub_filter.md) 要改写的内容（按它的 `path` 和 `types`），以及 `jwt` 在 `auth_path` 上要签名的声明。
- **`redirect`**：只有 `http_to_https = true` 才会改变协议。以前 TLS 监听上只配了 `prefix` 的插件会把所有请求重定向到 `http://`。
- **按路径提供的 Prometheus 指标**（`prometheus_metrics = "/metrics"`）：匹配到的 location 的 request 插件会先运行，所以带认证的 location 后面的采集器需要带凭据，或者给这个路径单独配一个 location。
- 应该是列表的选项写成了一个字符串（`ip_list = "1.2.3.4"`）时，按只有一项的列表处理；以前是空列表。

### 健康检查、定时任务、日志

- 以前小于 1 秒的检查周期只会运行一次；现在是 10 秒，也就是定时器的一个节拍（所有周期都向上取整到它的整数倍）。
- `health_check` 的 url 里的 `expect_status`、`check_port`、`expect_body` 现在是检查的设置；0.15 把它们当成查询参数发给后端。
- `tcp_idle`、`tcp_interval`、`tcp_probe_count` 只要配了其中一项就开启 TCP keepalive；0.15 要三项都配（或者配 `tcp_user_timeout`）。
- **ACME**：没有配 `buffer_days` 的证书在到期前 14 天续期（以前是 2 天；最多不超过有效期的三分之一），所以剩余时间不足 14 天的证书会在升级后的第一次检查时全部申请。
- **日志输出位置**：`--log stdout` 和 `access_log = "stdout ..."` 是标准输出（`stderr` 同理）；0.15 会写到名为 `stdout.<日期>` 的文件里。`syslog://<host>` 现在是远程服务器，以前 host 被忽略。
- **压缩后的日志归档**按它包含的文件命名（`access.log.2026-10-05.zst`），而且只压缩和删除这份日志自己滚动出来的文件；0.15 会遍历整个目录。
- 文本格式的访问日志会转义请求所提供内容里的引号、反斜杠和控制字符。不含这些字符的行没有变化。
- **Webhook**：通知的发送方是 `basic.name`。以前不管它设成什么，通知里都写 `pingap`，所以配置里有自己名称的，现在会显示出来：聊天消息的第一行、JSON 里的 `name`。JSON 里还多了 `version` 和 `labels`，聊天消息多了一行 `version`。
- **访问日志**：`{$name}` 是 `basic.name`，`{$label:<键>}` 是这套部署的一个标签。`{$name}` 以前读的是名为 `name` 的环境变量。
- **链路追踪**：资源属性里多了 `service.version`、这套部署的标签，以及 `service.namespace`（设置了 `basic.name` 时）；`OTEL_RESOURCE_ATTRIBUTES` 里已经有的不会被覆盖。
- `basic.name` 只能是一行，最长 64 字节，否则会被拒绝。
- **Webhook**：`webhook_type = "ntfy"` 现在是一个独立的类型，对应 [ntfy](https://ntfy.sh/) 的 topic。0.15 把它和其他不认识的名字一样，当成发往 `webhook` 的通用 JSON POST。碰巧用了这个名字的配置，现在发送的是 ntfy 的 JSON，并且发到去掉最后一段（topic）之后的地址；`webhook` 不是 topic 地址时会被[拒绝](#现在会被拒绝的配置)。

### 重载、重启与配置文件

- 重载要么全部生效，要么全部不生效：先构建 upstream、location 和插件，任何一个失败，这次改动都不应用。
- `-t`、`--to-hcl`、`--to-kdl`、`--sync` 不再改写配置目录的布局；配置加载失败时它们会报错，以前会带着空配置继续执行。
- `--sync` 和 admin 的导入，在目标是 etcd 或带 `?separation` 的目录时，会**删除**目标里有而来源里没有的条目。
- 配置历史每个条目只保留最新的 100 个版本；升级后的第一次保存会删掉更早的。
- 同一个条目在目录的两个文件里都有定义时报错，并指出是哪两个文件。
- `--autoreload` 下，只有重启才能生效的变更（server 的 `addr`、`[basic]` 的大部分键）现在会说出来：日志里一条 warning，外加一条 `reload_config_fail` 通知。以前是不声不响地略过。
- 存储里的配置新增了一个绑不上的监听地址时，重启会被拒绝，运行中的进程继续服务。以前会照常重启，最后没有进程在服务。
- 改了 `basic.upgrade_sock` 要等 pingap 停止再启动之后才生效。重启时沿用正在使用的路径；以前这样的重启会让服务中断。
- **重启需要守护进程**（`-d`，Linux）。在前台运行时（容器、不带 `-d` 的 unit、终端），admin 的重启和 `--autorestart` 以前会把监听套接字交给一个守护进程，然后让原来启动的进程退出：容器在几分钟后结束，接替的进程也一起没了。现在 admin 会拒绝并说明原因；`--autorestart` 和 `--autoreload` 一样只做热更新，并报告哪些变更在等重启。要让这些变更生效，请重启容器或服务。
- 没有 `tracing` 的构建会对 `prometheus_metrics`、`otlp_exporter`、`basic.sentry` 给出 warning，没有 `pyro` 的构建会对 `basic.pyroscope` 给出 warning：这些键在这样的构建里和以前一样不起作用。加了 `--strict` 时它们是错误。前三个请使用 `-full` 构建。

### Admin

- **不带 `/api` 的接口路径**（`/configs/...`、`/basic`、`/restart`）返回 `404`。`GET /api/certificates` 不再返回证书和私钥。
- **没有配凭据的 admin** 会拒绝从本机发来、但 host 不是 `localhost` 或 ip 地址的 API 请求，也会拒绝来自其他站点的写请求。前面有一层本机的反向代理、并且把公网域名作为 host 传过来时，页面能打开，但所有 API 调用都是 `403`：给 admin 配上凭据。
- `--admin` 里的密码会做百分号解码：`p%40ss` 表示 `p@ss`。
- 保存时按 `-t` 的标准校验“保存之后的配置”，失败返回 `400` 和原因（以前返回 `500`，或者存下一份再也加载不了的配置）。先创建 upstream，再创建引用它的 location。
- 新增：只读账号和 API 令牌（`readonly_authorizations`、`tokens`、`readonly_tokens`），每次修改在日志里留一条审计记录。

### Docker、安装包与 systemd unit

- 镜像改为基于 `debian:trixie-slim`（以前是 `ubuntu:24.04`）；entrypoint、命令和路径不变。每个 tag 都有对应的 `-distroless` 版本，里面没有 shell，也没有 entrypoint 脚本。
- `:latest`、`:full`、`:rustls-full` 镜像在该提交的测试通过之后才推送；以前是和测试同时推送的。
- `pingap.service` 由 systemd 自己发 `SIGTERM` 停止。
- `pingap.service` 改为 `Type=forking`（以前是 `Type=simple`，它不适合用 `-d` 启动的守护进程：pid 文件还没写好时，服务可能被当成已经结束）。已经安装的 unit 不会随新的二进制更新：手工改这一行，或者重新安装 unit（`install.sh` 加 `PINGAP_SERVICE=1`），然后执行 `systemctl daemon-reload`。
- 构建需要的 Rust 版本（1.96）和两种 TLS 后端都没有变化。

### 回退

0.15 读取 0.16 的配置时有下面这些差异，它都不会报错：

- 0.16 新增的键被忽略，它们的作用也就没有了。其中有些是保护措施：没有 `tls_client_ca`，监听不再向客户端要证书；没有 `proxy_protocol`，仍在发送这个头的负载均衡器发来的头会被当成格式错误的请求。其余的有 `send_proxy_protocol`、`fail_open`、`client_cert`、location 的超时、`acme_*`、`ocsp_stapling`、`labels`，以及 webhook 的 `webhook_min_level`、`webhook_headers`、`webhook_secret`、`webhook_template`、`webhook_retries`。
- **只配了令牌作为凭据的 admin**（`tokens`，或 `--admin` 上的 `?token=`）会在**没有认证**的情况下运行：0.15 不认识它们。
- 用了 0.16 新增插件（`oidc`、`hmac_auth`、`uri_block`、`maintenance` 等）的 location 会在**没有**这个插件的情况下提供服务。回退前先把这些 location 下线。
- `discovery = "srv"` 被当成静态地址。
- `$ENV:` 和 `$FILE:` 的值被当成字面文本使用。
- `webhook_notifications = ["*"]` 会被当成一个并不存在的类别：不发送任何通知。`webhook_type = "ntfy"` 又变回通用 JSON，直接发到 topic 的地址，订阅者看到的是一段原始 JSON。
- 缓存再次从空开始。

### 使用这些 crate 的开发者

公开的结构体没有标 `#[non_exhaustive]`，所以新增了字段的结构体，用字面量构造的代码会编译不过。除了新增字段之外的变化：

- **pingap-core**：`get_cache_key` 的参数从 `Uri` 改成 `RequestHeader`；`RequestState.guard` 改成 `guards: Vec<Guard>`；`LocationInstance::rewrite` 返回 `pingora::Result<bool>`；`HttpChunkResponse` 多了 `status` 和 `pace`；`get_client_ip` 取从右往左第一个不可信的地址。
- **pingap-upstream**：`PeerAttempt` 多了 `location`。
- **pingap-proxy**：`ServerServices.lb` 是 `Box<dyn ServiceWithDependents>`，用 `add_boxed_service` 添加。
- **pingap-logger**：`AsyncLoggerTask::get_dir()` 去掉了（改用 `get_log_files()`）；`LogCompressParams::new` 的参数是 `Vec<LogFiles>`；`logger_try_init` 返回 `Option<LogFiles>`。
- **pingap-plugin**：`get_*_conf` 这组函数遇到类型不对的值会返回错误，使用它们的自定义插件同样受影响。
- **pingap-health**：`HealthCheckConf` 多了 `expect_status`、`check_port`、`expect_body`；`new_health_check_with_peer` 接收检查从它的 upstream 继承的内容。
