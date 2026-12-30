# Upgrading

What changes for a deployment that replaces one release with the next and
keeps its configuration. New features are in the
[changelog](https://github.com/vicanso/pingap/blob/main/CHANGELOG.md); this
page is about what can break or surprise.

## After 0.19.0

What is on `main` and in no release yet.

### Plugins, routing, and health checks

- **`jwt` and `combined_auth` reject invalid configs earlier.** `jwt` now fails validation if a non-empty `auth_path` is paired with `public_key` or `jwks_url` (`auth_path is only supported with HMAC secret`), and an empty `auth_path` no longer matches empty request paths (such as `CONNECT` authorities). `combined_auth` rejects empty `secret` entries at build time.
- **`directory` trims multiple leading slashes and backslashes** in decoded request paths so URLs like `//index.html` resolve normally rather than triggering false `403` responses.
- **Route rewrites and predicates tighten edge-case handling.** `Location::rewrite` now expands `$var` captures in a single pass so captured values containing `$...` are never re-expanded, `match_query` key-presence (`"debug"`) and empty-value (`"debug:"`, requiring empty value `""`) rules match valueless query flags such as `?debug`, and invalid header names in `match_headers` fail `Location::new`.
- **Health checks and trailing-dot SNI normalization are stricter.** Active health checks reject malformed request-target characters at config parse time and strip `[` `]` around IPv6 addresses when setting TLS `HttpPeer.sni` while keeping brackets in `Host`. Certificate lookup, per-SNI client-auth policy resolution, and ACME ALPN matching consistently normalize a single trailing root dot (`.`).

### Admin, config sync, and Web UI

- **MCP write guards cover `admin` routes and read-only masking covers `$ENV:` / `$FILE:` secrets.** Admin MCP refuses mutations that add, alter, or remove `admin` plugins (including indirectly through `includes` fragments or changing `server.locations` around an admin location). Read-only endpoints also mask values resolved from `$ENV:` / `$FILE:` references with `crc32:` checksums.
- **Partial `includes` addresses and cross-build `--sync` validation.** `ServerConf.addr`, `StreamConf.addr`, and `UpstreamConf.addrs` may stay empty in raw storage when supplied via `includes` (expanded validation still requires non-empty addresses). `--sync` skips local TLS-backend and Cargo feature-gate rejections and permits unexpanded `$ENV:` / `$FILE:` placeholders in enum/mode fields across `BasicConf`, `ServerConf`, `StreamConf`, `UpstreamConf`, and `CertificateConf`.
- **Web Admin redesigned with dual themes and unified Sites/Locations views.** Replaces the single framed UI with paired Carbon Telemetry (dark) and slate-teal (light) themes, adds a responsive domain-centric `Sites` inspector and desktop `Locations` priority workspace (matching `LocationConf::get_weight()` in `pingap-config` for `weight = 0` and UTF-8 byte lengths, with dirty-form navigation guards and split initial bundles).

### For crate users

- **`pingap_cache::{CACHE_READING_TIME, CACHE_WRITING_TIME}` are now `LazyLock<Option<Box<Histogram>>>`.** Under the `tracing` feature, the static cache timing histograms wrap their initialized `Box<Histogram>` in `Option` rather than panicking on metric registration.

## 0.19.0

Changes released in `0.19.0`.

### Upstreams, discovery, routing, and plugins

- **Native HTTP, Consul, and Kubernetes (`EndpointSlice`) service discovery.** `[upstreams.*]` adds `http`, `consul`, and `kubernetes` discovery providers alongside `static`, `dns`, `srv`, `docker`, and `transparent`. See [pingap-discovery](../pingap-discovery/README.md).
- **Per-upstream `Host` override, non-idempotent retries, and status fallback.** `[upstreams.*]` adds `host` (overriding the outbound `Host` header), `[locations.*]` adds `retry_non_idempotent` and `fallback_on_status`, and `[streams.*]` adds `fallback_upstream`.
- **Canonical static `PluginSchema` registry across all 41 first-party plugins.** Unknown keys inside `[plugins.*]` are now flagged by `--strict` / `unknown_keys()` with edit-distance suggestions, KDL parses/serializes per-category list and `table_list` fields (including `combined_auth.authorizations`) accurately, and live hot reloads of stateful plugins (`cache`, `limit` / `token_quota` `cluster_sync`, and `credential_pool`) initialize runtime caches and commit `PluginEffects` properly instead of running under `dry_run`.
- **Built-in `llm_router` and `auto_ban` plugins, scoped `credential_pool`, and `image_optim` caps.** Adds [`llm_router`](../pingap-plugin/docs/llm_router.md) and [`auto_ban`](../pingap-plugin/docs/auto_ban.md) (opt-in); scopes [`credential_pool`](../pingap-plugin/docs/credential_pool.md) upstream failure alerts to its configured upstream and adds `ensure_stream_usage = true` and weight options to [`token_quota`](../pingap-plugin/docs/token_quota.md); and adds `webp_quality` alongside bounded buffer preallocation and global pixel limits in [`image_optim`](../pingap-plugin/docs/image_optim.md).

### Layer 4 streams, TLS, and reload

- **TCP stream socket options and deferred circuit-breaker success.** TCP `[streams.*]` upstreams honor the target upstream's `tcp_recv_buf`, `tcp_fast_open`, and `tcp_keepalive` (`tcp_idle` / `tcp_interval` / `tcp_probe_count`) options, and record circuit-breaker connect success only after outbound PROXY protocol headers and initial peeked/datagram bytes are sent (while UDP retry/failover now checks shutdown watch state consistently). See [pingap-proxy](../pingap-proxy/README.md).
- **Additional hot reloads and default `mimalloc` allocator.** Push-mode `prometheus_metrics`, on-disk upstream TLS files (`ca`, `client_cert`, `client_key`), and `error_page` template/file mtime changes reload without restart. Linux and macOS builds also enable `mimalloc` by default.

### Admin & MCP

- **Admin MCP serves typed plugin configuration schemas.** Read-only credentials can query `pingap://schema/plugin` (all built-in + custom registered plugin schemas with `default_step`, `allowed_steps`, optional Cargo `feature`, runtime `available` status, sorted `keys`, and typed `fields` including `secret` flags and nested `table_list` columns) and `pingap://schema/plugin/{category}`.
- **Local CA, TOTP, auto-backup, snapshots, batch API, and Docker exposure.** Admin adds optional TOTP 2FA, built-in local dev CA generation, scheduled `auto_backup_*` snapshots with retention pruning and restore, atomic multi-entry batch writes, and Docker container discovery endpoints.

### For users of the crates

- **pingap-config**: adds canonical static plugin schemas (`PluginFieldType`, `PluginFieldSpec`, `COMMON_PLUGIN_FIELDS`, `PluginSchema`, `BUILTIN_PLUGIN_SCHEMAS`, `builtin_plugin_schema`, `plugin_schema`, `all_plugin_schemas`, `register_custom_plugin_schema`) powering schema-aware `kdl.rs` list/table-list parsing and `--strict` plugin `unknown_keys()`, and the sealed `EventObserver` seam (`MemoryEventHub`, `MemoryStorage::with_event_hub`, `new_memory_config_manager_with_events`), plus new config fields (`UpstreamConf.host`, `LocationConf.{retry_non_idempotent, fallback_on_status}`, `StreamConf.fallback_upstream`, `BasicConf.{auto_backup_interval, auto_backup_max_count}`).
- **pingap-upstream**: `TcpPeer` adds `pub tcp_fast_open: Option<bool>` (populated by `Upstream::select_tcp_peer` / `select_udp_peer`).
- **pingap-core**: adds unified inbound/outbound PROXY protocol v1/v2 parsing and vectored Layer 4 connection helpers (`MAX_PROXY_PROTOCOL_HEADER_LEN`, `ProxyProtocolTimeouts`, `ProxyHeaderAddress`, `ParsedProxyHeader`, `parse_proxy_header`, `read_proxy_header`, `ConnectedL4Stream`, `L4ConnectOptions`, and `connect_l4_stream`), replaces raw policy/ALPN fields on `ConnectionInfo` (`ctx.conn.tls_version` and `ctx.conn.tls_cipher` remain on `ConnectionInfo`), `DigestDetail`, and `TlsHandshakeInfo` with bit-packed `TlsHandshakeState` (`tls_handshake_state` / `state`), adds `CacheResourceKeyspace`, `VariantSpec`, `CacheTargetUri`, `SliceSlot`, `CacheSlot`, `PrimaryKeyOffsets`, `CacheQueryRule::settle_cow`, and `CacheInfo.slice_slot` (preserving `CacheInfo::plain_base_keys` and re-exported key helpers), and adds deferred plugin commit primitives (`StagedClusterQuota`, `ClusterQuotaRegistry::stage`, `StagedCredentialPoolMetrics`, and `stage_credential_pool_metrics`).
- **pingap-cache**: removes `SLICE_META_SLOT`, `format_slice_slot`, `is_slice_of_base` (moved to `pingap_core::PrimaryKeyOffsets::is_slice_of_base`), and `HttpCache::purge_slices_for_base`; adds `ResourcePurgeSpec`, `HeaderMatchScope`, `InspectedSliceManifest`, `InspectedResource`, and `HttpCache::{inspect_resource, purge_resource, purge_slices}` (with `inspect_slice_manifest` returning `InspectedSliceManifest`).
- **pingap-plugin**: `PluginFactory` adds `register_with_ctx`, `build_staged`, and `create_with_ctx` alongside `PluginBuildCtx`, `PluginEffects`, and `StagedPlugin` for explicit dependency injection and deferred commit of stateful plugin side effects (`PluginFactory::register` and `create` remain source-compatible).
- **pingap-certificate**: `TlsSettingParams` delegates listener client auth to `GlobalCertificate::with_listener_auth`, `tls_handshake_info` takes `TlsHandshakeState`, `validate_tls_config(&PingapConfig)` unifies `servers` / `streams` / `certificates` TLS backend checks and dual-certificate `Client Auth Policy` validation (replacing `validate_servers_tls_for_backend` / `validate_streams_tls_for_backend` / `validate_certificates_tls_for_backend` / `validate_dual_certificate_client_auth`), and listener client-auth helpers (`ListenerClientAuthConf`, `PreparedClientAuth`, `TlsAccessError`) are added.
- **pingap** (root crate `src/lib.rs`): exposes `register_plugin_with_ctx`, `register_custom_plugin_schema`, `PluginFieldSpec`, `PluginFieldType`, `PluginSchema`, `PluginBuildCtx`, `PluginEffects`, and `StagedPlugin` alongside the `0.18.0` library API.

## 0.18.0

Changes released in `0.18.0`.

### Upstreams, routing, and cache

- **`backend_stats` also enables automatically for `backend_slow_threshold` (`Slow Outlier`).** When `backend_slow_threshold` is configured and `enable_backend_stats` is unset, backend stats collection turns on automatically alongside circuit-breaker thresholds (`enable_backend_stats = false` still disables tracking with a validation warning).
- **`[locations.*]` `match_methods` and equal-weight `predicate_count` tie-breaking.** `match_methods` adds case-insensitive HTTP method predicates, and server route sorting now breaks equal-weight ties by active `match_*` predicate dimensions (`match_methods`, `match_headers`, `match_query`, `match_cookies`) so conditional routes precede unconditional routes sharing the same weight regardless of `server.locations` order; set an explicit `weight` if manual precedence is required. See [pingap-location](../pingap-location/README.md).
- **`[upstreams.*]` `backend_slow_threshold` and `h2_ping_interval`.** `backend_slow_threshold` triggers `Slow Outlier` ejection when upstream response-header latency exceeds the threshold without aborting active streams or penalizing slow client uploads, and `h2_ping_interval` sends periodic HTTP/2 `PING` keep-alive frames on `h2`/`h2h1` upstream connections (classifying ping timeouts as `504`). See [pingap-upstream](../pingap-upstream/README.md).
- **Segmented `Cache Slice` and `Cluster Quota Sync`.** [`cache`](../pingap-plugin/docs/cache.md) adds `bypass_range` and `slice_size` (`Cache Slice` byte-range segmented caching with cross-slice strong `ETag` / `Last-Modified` validation, sequential streaming stitch, and linked `PURGE` including cold-disk manifests). Both [`limit`](../pingap-plugin/docs/limit.md) (`type = "rate"`, `mode = "exact"`) and [`token_quota`](../pingap-plugin/docs/token_quota.md) (`max > 0`) add opt-in `cluster_sync` / `sync_interval` (`1s` default, minimum `100ms`) to batch hashed usage deltas asynchronously via `<etcd_path>-events/cluster_quota` while keeping request evaluation local-first.

### Servers & UDP Streams

- **Layer 4 UDP stream proxy (`[streams.*]` `protocol = "udp"`).** Adds connectionless UDP datagram forwarding (`UDP Session` reclamation per forwarded request where `responses >= udp_responses * requests`, monotonic `idle_timeout`, `max_connections`, automatic `"none"` health check default for UDP-only upstreams alongside optional `udp://` probes, wildcard `IP_PKTINFO`/`IPV6_RECVPKTINFO` source/destination fidelity, normalized UDP overlap checks, default Unix `SO_REUSEPORT` handover with immediate listener close on shutdown drain, `(protocol, addr)` listener uniqueness so TCP/HTTP and UDP can share ports such as `:53`, and `v2` `DGRAM` `0x12`/`0x22` `send_proxy_protocol`). L4 TLS listeners also reject mismatched policies and `acme-tls/1` challenge sessions. See [pingap-proxy](../pingap-proxy/README.md).
- **`[servers.*]` now rejects `tls_cipher_list`, `tls_ciphersuites`, `tls_min_version`, and `tls_max_version` when `global_certificates` is not `true`.** Previously those options were silently ignored on non-TLS server listeners; config validation (`pingap -t`, startup, and reload) now rejects them unless `global_certificates = true`, matching `ja4`, `strict_sni`, `tls_client_ca`, and `[streams.*]`.

### Reload, operations, and upstream refresh

- **Expanded hot-reload support (including full `access_log` sinks and `pid_file` restart tracking):**
  - `[basic]`: `name` and `labels` (atomically updating webhook/notification metadata, dynamic `{$name}` / `{$label:<key>}` access log tags, and active OpenTelemetry resource attributes on `tracing` builds), `restart_ready_timeout`, `auto_restart_check_interval`, `log_compress_*`, `docker_labels_*` (stopping/keeping running services; starting a service that was off at boot still requires restart), and `upgrade_sock` (syncs into the running snapshot without triggering a false restart; the replacement handshake still uses the startup socket until a cold stop/start).
  - `[servers.*]`: `keepalive_request_limit` (updates both new and open HTTP/1.x keep-alive connections), `modules` (toggles `grpc-web` live), pull-mode `prometheus_metrics`, `ja4` (when `global_certificates = true`), `tls_client_ca` / `tls_client_auth` / `tls_client_crl` (with on-disk CA/CRL rotation), and `otlp_exporter` (`tracing` builds swap the per-server OTLP tracer and flush retiring `SdkTracerProvider` instances in the background).
  - `[streams.*]`: `udp_responses` and `tls_client_ca` / `tls_client_auth` / `tls_client_crl` (when `global_certificates = true` remains enabled).
  - **Full `access_log` hot reload & restart `pid_file` tracking**: changing targets/files, writer parameters (`rolling`, `keep`, `channel_buffer`, `flush_timeout`, syslog transport options), application-log routing, or toggling logging all apply live without disturbing the active logger on open error; graceful restarts (`--autorestart`) also follow `basic.pid_file` changes.
- **Live `[upstreams.*]` reloads refresh static endpoints in place and migrate state across upstream rebuilds.** Changing only static `addrs` (or weights) performs an in-place Endpoint Refresh via `StaticDiscovery`, preserving `backend_stats`, open circuit breakers, `least_conn` inflight counts, active connection counts, `slow_start` progress, and surviving backend health across weight changes while probing only newly added endpoints (with rolling fallback on 1-to-1 replacements). Policy changes and discovery-mode switches trigger a state-migrating Upstream Rebuild (skipping re-probes of dead surviving static backends when probe settings are unchanged), while `remark`-only changes update without probing. See [pingap-upstream](../pingap-upstream/README.md).

### Certificates & ACME

- **Default ECDSA keys for ACME orders and CA-issued leaf certificates now use P-384 instead of P-256.** Following Let's Encrypt's recommendations (via `instant-acme 0.8.6` / `rcgen 0.14.12`), `acme_key_type = "ecdsa"` (and unset `acme_key_type`) as well as dynamically CA-issued leaf certificates generate P-384 keys by default. Existing certificates remain untouched until renewal, and `acme_key_type = "rsa"` remains available.
- **Per-certificate mTLS overrides (`[certificates.*]` `tls_client_ca`, `tls_client_auth`, `tls_client_crl`) and unconditional `421` coalescing guard.** `[certificates.*]` entries can override listener client verification by SNI or opt out with `tls_client_auth = "none"` on `openssl` builds (and are rejected at config validation under `tls-rustls`). Dual ECDSA/RSA certificates sharing any domain or `is_default = true` must declare identical client-auth policies, active `acme-tls/1` challenge handshakes skip client verification automatically, and any TLS HTTP request whose `Host` resolves to a different client-auth policy than the connection's handshake (or resolves to `require` without a verified client certificate) is rejected with `421 Misdirected Request` even when `strict_sni = false`. See [pingap-certificate](../pingap-certificate/README.md#per-certificate-client-authentication-mtls).

### AI Gateway plugins

- **Built-in `token_quota` and `credential_pool` plugins are opt-in.**
  - [`token_quota`](../pingap-plugin/docs/token_quota.md) enforces sliding-window per-tenant LLM token budgets via post-debit accounting (`max = 0` for telemetry-only mode) while scanning `2xx` JSON and SSE bodies in place with zero response buffering across OpenAI Chat/Responses, Anthropic Messages (`message_start` + `message_delta`), and Google Gemini (`usageMetadata`), populating `{:llm_prompt_tokens}` / `{:llm_completion_tokens}` / `{:llm_total_tokens}` access log tags and OpenTelemetry `gen_ai.usage.*` span attributes (`tracing` feature).
  - [`credential_pool`](../pingap-plugin/docs/credential_pool.md) rotates weighted upstream API keys (`round_robin` / `random`) injected into outbound upstream headers or query parameters (`Authorization: Bearer ` by default), places keys rejected with cooldown status codes (`429`, `401`, `403` by default) into cooldown, and retries healthy credentials per attempt — including buffered `POST` LLM requests — without penalizing backend addresses. `credentials` entries are masked as `crc32:` in diffs and read-only Admin/MCP views.

### Admin & diagnostics

- **Per-entry optimistic concurrency (`Entry Digest`) across Admin API, Web UI, and MCP.** `GET /api/configs` (and `/api/configs/full`) includes canonical per-entry SHA-256 `digests` (and `GET /api/configs/{category}/{name}` / successful `POST` writes emit `ETag`). Writes omitting `If-Match` / `If-None-Match` remain unconditional for script compatibility, while conditional writes (sent automatically by the Web Admin UI and optionally via MCP `expected_digest`) enforce per-entry CAS — using atomic etcd `Txn` `mod_revision` checks on `etcd://` — and return `409 Conflict` with latest entry state on mismatch. See [admin](../pingap-plugin/docs/admin.md#per-entry-optimistic-concurrency-entry-digest).
- **Per-kind isolated diagnostic event rings (`/api/debug/events` & MCP `get_recent_events`).** In-memory diagnostic events use independent `200`-entry rings per category so `5xx` or `dry_run` spikes no longer evict control-plane `reload_fail` events, and add `slow` (`Slow Outlier` breaches) and `stream_error` (Layer 4 failures) categories.

### For users of the crates

- **pingap-config**: adds `UpstreamConf.backend_slow_threshold`, `UpstreamConf.h2_ping_interval`, `UpstreamConf::policy_hash_key`, `LocationConf.match_methods`, `LocationConf::predicate_count`, `LocationConf::priority_key`, `CertificateConf.{tls_client_ca, tls_client_auth, tls_client_crl}`, `listener_tls_files_hash`, `ServerConf::tls_files_hash`, `StreamConf::tls_files_hash`, `PluginCategory::{TokenQuota, CredentialPool}`, and per-entry optimistic concurrency (`ConfigDigests`, `ConflictDetail`, `EntryCondition`, `Error::Conflict`, `StoredEntry`, `check_entry_condition`, `ConfigManager::update_checked_with_condition`, `ConfigManager::delete_with_condition`, and `Storage` CAS methods).
- **pingap-discovery**: adds `StaticDiscovery` (`with_enablement`, `replace`, `set_enabled`), `resolve_static_backends`, and `backend_hash_key` for live static endpoint updates; see [pingap-discovery](../pingap-discovery/README.md).
- **pingap-health**: adds `HealthCheckSchema::{Udp, None}`, `UdpHealthCheck` (`udp://host?send=...&expect=...`), and `"none"` / `"off"` active health check opt-out.
- **pingap-upstream**: adds `prepare_upstreams` and `PreparedUpstreams`, `Upstream::select_udp_peer`, `BackendStats::with_slow_threshold`, `BackendStats::slow_threshold`, `BackendStats::on_response_with_latency`, adds a `slow_threshold` parameter to `BackendStats::matches_config`, and replaces the public `Upstream.key` field with `Upstream::key(&self) -> String`.
- **pingap-core**: adds `new_udp_proxy_protocol_v2_header`, `UpstreamInfo.header_wait_started_at`, `UpstreamInstance::{on_response_with_latency, slow_threshold, has_slow_threshold}`, `RecentEventKind::{Slow, StreamError}`, `CtxLogField::{LlmPromptTokens, LlmCompletionTokens, LlmTotalTokens}`, `LlmTokenUsage`, `UpstreamAttemptAction`, `UpstreamAttemptHook`, `ExactRate` cluster sync helpers (`current_rate`, `add_tokens`, `new_clustered`, `interval_ms`, `drain_local_deltas`, `merge_remote_deltas`, `requeue_local_deltas`, `QuotaDelta`, `ClusterQuotaEvent`, `ClusterQuotaRegistry`, `global_cluster_quota_registry`, `register_cluster_quota`, `drain_due_cluster_quota_events`, `apply_cluster_quota_event`), switches `get_identity` to return `Arc<Identity>` (backed by `ArcSwap`), adds `ConnectionInfo.requests_on_connection`, and adds `RequestState.internal_subrequest`, `CacheSliceConfig`, `CacheInfo.slice`, and `CacheInfo::plain_base_keys`.
- **pingap-cache**: adds `SLICE_META_SLOT`, `format_slice_slot`, `is_slice_of_base`, `HttpCache::record_slice_cached`, and `HttpCache::purge_slices_for_base`.
- **pingap-plugin**: adds `PluginFactory::create_named`.
- **pingap-logger**: adds `open_async_logger`, `is_file_log_target`, `new_dynamic_log_compress_service`, and dynamic `get_identity()` resolution for `{$name}` / `{$label:<key>}`.
- **pingap-certificate**: adds per-SNI / live-reload client auth types (`ClientAuthPolicy`, `ListenerClientAuth`, `TlsCertificate::has_client_auth_override`, `CertificateProvider::has_client_auth_overrides`, plus `DynamicRustlsClientVerifier` under `tls-rustls`).
- **pingap-otel**: adds `OtelService`, `set_resource_attributes`, `current_resource_attributes`, `reload_resource_attributes`, `reload_server_tracer`, `remove_server_tracer`, and `shutdown_all_providers`.
- **pingap** (root crate `src/lib.rs`): introduces the library entry point (`register_plugin`, `plugin_factory`, `run`, `run_with_args`, and re-exported plugin authoring types `Plugin`, `PluginConf`, `Ctx`, `HttpResponse`, `Session`, `Bytes`, `http`, `RequestHeader`, `ResponseHeader`, `ResponseBodyPluginResult`, `BError`, `PingoraError`, `PingoraResult`, `pingora`, and config getters) so downstream Rust binaries can compile custom plugins alongside Pingap.

## 0.17.0

Changes released in `0.17.0`.

### Upstreams, routing, and cache

- **`max_h2_streams` defaults to `100` for HTTP/2 upstreams.** When `alpn` is `H2` or `H2H1` and `max_h2_streams` is unset, Pingap now allows up to `100` concurrent HTTP/2 streams per upstream connection instead of pingora's default of `1`. Set `max_h2_streams = 1` explicitly if a backend requires a single stream per connection.
- **`backend_stats` is enabled automatically for circuit breakers.** When `circuit_break_max_consecutive_failures` or `circuit_break_max_failure_percent` is configured and `enable_backend_stats` is unset, backend stats collection turns on automatically so circuit breaking works without a separate `enable_backend_stats = true`. Setting `enable_backend_stats = false` explicitly still disables stats (and therefore circuit breaking) and emits a validation warning at startup, `pingap -t`, and reload.
- **Upstreams targeting port `443` without `sni` log a warning.** Pingap only opens TLS to an upstream when `sni` is set; omitting `sni` sends plain HTTP to `:443`. Startup, `pingap -t`, and reloads now warn once per distinct set when an upstream `addrs` entry uses port `443` without `sni` (it remains a warning under `--strict`).
- **Opt-in retry, slow-start, and cache controls** (except `cluster_purge`, which defaults to `true` under `etcd://`):
  - `[locations.*]` adds `retry_status_codes` (`400..=599` codes, defaulting `max_retries` to `1` when unset unless `max_retries = 0` is explicit; never falls back to `fallback_upstream` once an upstream responds). See [pingap-location](../pingap-location/README.md).
  - `[upstreams.*]` adds `slow_start` (linear weight ramp from `10%` to `100%` for `round_robin`, `least_conn`, and new `sticky` sessions). See [pingap-upstream](../pingap-upstream/README.md).
  - [`cache`](../pingap-plugin/docs/cache.md) adds `use_stale`, `stale_if_error`, `stale_while_revalidate`, `lock_age`, `lock_timeout`, `min_uses`, prefix `PURGE /prefix/*`, and `Cache-Tag` / `X-Cache-Tag` invalidation, returning `204` with `x-purged-count`. With `etcd://`, `cluster_purge` defaults to `true` (`cluster_purge = false` restores local-only purge).

### Servers & TCP/TLS Streams

- **Native Layer 4 TCP and TLS proxy (`[streams.*]`) plus new server and PROXY protocol options (all opt-in):**
  - `[streams.*]` adds Layer 4 listeners isolated from the L7 HTTP proxy for plain TCP forwarding (`upstream`), TLS SNI passthrough (`sni_routes`, `sni_read_timeout`), and local TLS termination / mTLS (`global_certificates`, `tls_cipher_list`, `tls_ciphersuites`, `tls_min_version`, `tls_max_version`, `tls_client_ca`, `tls_client_auth`, `tls_client_crl`), along with `access_log`, `proxy_protocol`, and `send_proxy_protocol` (`v1`/`v2`). Under `tls-rustls`, stream TLS cipher/version options are rejected at config validation, matching `[servers.*]`. See [pingap-proxy](../pingap-proxy/README.md).
  - `[servers.*]` adds `tls_client_crl`, pre-TLS `allow_ips` / `deny_ips`, `min_send_rate`, `total_drain_timeout`, and `keepalive_request_limit`.
  - Inbound PROXY protocol v2 headers expose `$proxy_protocol_*` / `$proxy_protocol_tlv_0x..` in header rules and `{:proxy_protocol_*}` in access logs (cleared when absent so clients cannot spoof them).

### Reload, shutdown, and CLI

- **Settings that begin hot-reloading in place in `0.17.0`:** `[basic]` (`log_level`, `trusted_proxies`, `error_template`, `shutdown_drain_delay`), `[servers.*]` (`locations`, `strict_sni`, `enable_server_timing`, `downstream_read_timeout`, `downstream_write_timeout`, `h1_pipelining`, `allow_ips`, `deny_ips`, `min_send_rate`, `total_drain_timeout`, `remark`, sink-compatible `access_log`), and `[streams.*]` (`upstream`, `sni_routes`, `proxy_protocol`, `send_proxy_protocol`, `connect_timeout`, `idle_timeout`, `sni_read_timeout`, `max_connections`, `allow_ips`, `deny_ips`, `remark`, sink-compatible `access_log`). Changing the `access_log` sink path or writer options still required a restart until `0.18.0`.
- **The `health` plugin answers `503` with `"draining":true` during graceful shutdown**, alongside opt-in `basic.shutdown_drain_delay` for two-phase `SIGTERM` draining (`SIGQUIT` during `-d -u` still passes immediately). See [health](../pingap-plugin/docs/health.md).
- **New CLI import and persistence flags:** `--from-nginx <FILE>`, `--from-caddy <FILE>`, and `--save-conf <path>`.

### Certificates & ACME

- **ACME orders against Let's Encrypt staging log a warning** (`https://acme-staging-v02.api.letsencrypt.org/directory`).
- **`tls_alpn_challenge = true` rejects wildcards, `dns_challenge`, and `tls-rustls`.** See [pingap-acme](../pingap-acme/README.md).

### Admin

- **Read-only accounts and tokens mask secrets in API responses.** `readonly_authorizations` and `readonly_tokens` receive `crc32:` checksums in place of secrets across `/api/configs*`, `/api/config-history*`, and snapshots. See [admin](../pingap-plugin/docs/admin.md).
- **Opt-in Admin MCP Server (`POST <path>/api/mcp`).** Disabled by default (`enable_mcp = false`); see [admin](../pingap-plugin/docs/admin.md#mcp-server).

### For users of the crates

- **tokio 1.54 is allowed again.** pingora 0.9.1 no longer builds a connection with a buffer of no capacity ([cloudflare/pingora#1059](https://github.com/cloudflare/pingora/issues/1059)), lifting the `tokio = ">=1.53.3, <1.54"` cap.
- **pingap-config**: adds `PingapConfig.streams: HashMap<String, StreamConf>`, `StreamConf`, `UpstreamConf.slow_start`, `LocationConf.retry_status_codes`, `ServerConf` (`allow_ips`, `deny_ips`, `min_send_rate`, `total_drain_timeout`, `keepalive_request_limit`), `CertificateConf.tls_alpn_challenge`, and `BasicConf` (`shutdown_drain_delay`, `docker_labels_*`).
- **pingap-core**: changes `ConnectionInfo::{remote_addr, server_addr}` from `Option<String>` to `Option<AddrStr>`, adds `get_remote_addr_str`, changes `UpstreamInfo.address` to `Arc<str>`, `OtelTracer::new_upstream_span` accepts `impl Into<Cow<'static, str>>`, and adds `proxy_protocol_tlvs` plus `CtxLogField::ProxyProtocol*`.
- **pingap-location**: `LocationHostIndex::candidate_indices` returns `CandidateIndices<'_>` (`Deref<Target = [usize]>` + `IntoIterator`) instead of `Vec<usize>`.
- **pingap-logger**: adds `Parser.needs_latency`, `StreamLogContext`, `StreamLogParser`, and `StreamLogger`.
- **pingap-certificate**: adds `TlsSettingParams.client_crl` and `validate_streams_tls_for_backend` / `validate_certificates_tls_for_backend` (subsequently unified into `validate_tls_config` in `0.19.0`).

## 0.16.0 to 0.16.2

Changes released in `0.16.1` and `0.16.2`.

### Plugins

- **`image_optim` writes a png that is not the bytes it used to be.** The
  palette of a png came from `imagequant`; it comes from `color_quant`
  (NeuQuant) now, with the counting of the colours, the dithering and the
  choice of how many colours done by Pingap. On the six images the two were
  compared on at the default `png_quality`, five come out between 14% smaller
  and 8% larger, and one - an icon `imagequant` made do with 20 colours for -
  half as large again; the signal-to-noise ratio is within 2 dB on five and
  4 dB higher on one. `png_quality` keeps its range and its direction, and
  reads as a limit on the error of the palette: see
  [image_optim](../pingap-plugin/docs/image_optim.md#png). An image of no
  more than 256 colours keeps them at every value, where `imagequant` made
  do with fewer at a lower one. What a cache holds was written by the old
  encoder and stays until it expires.
- **`image_optim` sends the original where writing it again gains nothing**:
  a png answered as png, or a jpeg as jpeg, that would not be smaller. It
  used to go out re-encoded, larger than it came.

- **A `br` response is a whole brotli stream.** pingora 0.9.0 left out the
  last block of every stream it compressed, in both modes of `compression`:
  browsers rendered the page, and a strict decoder (Node's `fetch`,
  `brotli -t`) refused it ([#256](https://github.com/vicanso/pingap/issues/256)).
  What upstream mode stored in the cache before is still the unfinished
  stream, until it expires: purge it. In upstream mode a response with
  `Content-Length: 0` is no longer given a `Content-Encoding` over its zero
  bytes.
- **A misspelt `step` on `oidc` or `stats` is refused.** A value that is
  not a step name used to be read as `request`, and the plugin ran. A step
  the plugin does not implement was already an error. `pingap -t` now
  reports `Invalid step(...)`.

### Cache

- **A memory cache with `eviction = true` counts the headers in the
  weight.** `finish` used to tell the LRU the size of the body alone,
  while the stored object weighs the body and its meta. An entry near the
  budget is evicted a little sooner. The file cache does not use this
  weight. `max_file_size` is still the size of the body.

### Licenses

- No build links code under a copyleft license any more. `imagequant`
  (GPL-3.0-or-later) was in the `-full` and `-rustls-full` archives and in
  the `:full` and `:rustls-full` images; `option-ext` (MPL-2.0, through
  `dirs`) was in every build.
- With `dirs` gone, `~/` at the start of a path is expanded from the standard
  library's home directory, which is the same one on Linux and macOS: `HOME`,
  or the user's entry where that is not set or set to nothing.

### Notifications

- **A start after a crash says so.** A process that finds the run before it
  did not end - it crashed, panicked or was killed out of memory - logs it as
  an error and sends an `abnormal_exit` notification at level `Error`; the
  home page of the admin shows it. A deployment with
  `webhook_notifications = ["*"]` gets these without a change; list the
  categories to leave it out. A process leaves a small file for this,
  `pingap-<hash>.state`, in the directory of its pid file: see
  [Abnormal exits](../pingap-webhook/README.md#abnormal-exits).

### Addresses

- **An IPv4-mapped prefix is the IPv4 network.** `::ffff:192.168.1.0/120` in
  an `ip_list`, in `basic.trusted_proxies`, and in the other lists that use
  the same matching (`maintenance`, `combined_auth`, a cache
  `purge_ip_list`) used to match nothing: the address was compared as IPv4
  and the prefix was kept as IPv6. It now matches `192.168.1.0/24`, including
  a client seen as `::ffff:192.168.1.7`. A prefix written as IPv4 is
  unchanged. A prefix shorter than 96 (`::/0`) still matches IPv6 only.

### For users of the crates

- **pingap-util**: `home_dir()` is new, and what `resolve_path` expands `~`
  with. `IpRules` stores an IPv4-mapped prefix as the IPv4 network:
  `::ffff:192.168.1.0/120` matches `192.168.1.7`.
- **pingap-core**: `basic.trusted_proxies` stores a mapped prefix the same
  way. The proxy calls `handle_request` only when `Plugin::step()` is that
  callback (the default is `request`); a plugin that runs at another step
  and does not implement `step()` is no longer called. `handle_response_body`
  and `handle_upstream_response_body` are called only when
  `handles_response_body()` or `handles_upstream_response_body()` is true
  (both default to false). The header callbacks are unchanged.
- **pingap-imageoptim**: the `image_optim` plugin is no longer registered by
  a constructor before `main`. A program of its own that uses the crate calls
  `pingap_imageoptim::register()` before it creates the plugin; one that does
  not finds no `image_optim` in the factory.
- **pingap-plugin**: its plugins are put into the factory the first time
  `get_plugin_factory()` is called, instead of before `main`, which changes
  nothing for a caller. `PluginFactory` is exported. The crates no longer
  depend on `ctor`. `PluginFactory::register` returns a `Result` and refuses
  a category that is empty or already registered (`Plugin {category} invalid,
  message: category is already registered`) instead of replacing the creator.
- **pingap-proxy**: the compression module of the server is
  `pingap_core::ResponseCompression`, which finishes the brotli streams
  ([#256](https://github.com/vicanso/pingap/issues/256)), no longer
  pingora's. A plugin of your own that adjusts compression must look it up
  as that type: `downstream_modules_ctx.get_mut::<pingap_core::ResponseCompression>()`.
  A lookup of pingora's `ResponseCompression` finds nothing, and your
  plugin leaves compression as it is without an error. It derefs to
  pingora's `ResponseCompressionCtx`, so the calls on it stay the same.
- **tokio below 1.54 (in 0.16.2)**: `0.16.1` and `0.16.2` required
  `tokio = ">=1.53.3, <1.54"` because pingora 0.9.0 created zero-capacity
  connection buffers
  ([cloudflare/pingora#1059](https://github.com/cloudflare/pingora/issues/1059));
  that constraint is lifted after `0.16.2` with pingora 0.9.1 (see above).

## From 0.15 to 0.16

0.16 is a large release, and much of it is strictness: configuration that
0.15 accepted and then quietly did not apply is refused, and several
decisions that trusted what a client sent no longer do.

### Before you upgrade

1. **Run `pingap -t` with the new binary** against the configuration in use.
   `-t` now builds every upstream, location, plugin, certificate and server
   the way a start does, so it reports what a start would. The systemd unit
   has always run it as `ExecStartPre`: with the stricter check, a
   configuration 0.15 started with (and logged an error for) leaves the unit
   failed.
2. **Set `basic.trusted_proxies`** if anything stands between the clients and
   Pingap (a CDN, a load balancer). Without it, address rules no longer read
   `X-Forwarded-For`; see [Client addresses](#client-addresses).
3. **Expect a cold cache**: the cache key has changed, so nothing stored by
   0.15 is found. See [Cache](#cache).
4. **Alerting on `502`?** An upstream that times out now answers `504`.
5. Keep the old binary at hand. `install.sh` takes `PINGAP_VERSION=0.15.0` to
   install a given release; see [Going back](#going-back).

### Configuration that is now refused

Refusals are an error at start and with `-t`, a reload that is not applied
(the running configuration stays), and a `400` from the admin.

| What | 0.15 | 0.16 |
| --- | --- | --- |
| A location names a plugin that does not exist, a plugin has an unknown `category`, or a plugin does not build | Logged; the location served **without** the plugin | The start fails, e.g. `plugin(<name>) of location(<location>) is not found` |
| A plugin option of the wrong type (`status = "503"`, `max = "100"`, `lock = 2`) | The default was used silently | `<key> must be an integer, got string "503"` |
| `access_log` that names no request field (`access_log = "/var/log/pingap/access.log"`) | That text was printed once per request | Refused; write `"<path> combined"` or a format with `{...}` |
| Upstream `discovery` that is not one of `static`, `dns`, `srv`, `docker`, `transparent` | Taken for static addresses | Refused; `DNS` in upper case now means DNS discovery |
| `update_frequency = "0s"` with `dns`, `srv` or `docker` discovery | Resolved once and never again | Refused |
| `tcp_idle` / `tcp_interval` under one second, `tcp_probe_count = 0` | Accepted, then every connection failed | Refused |
| `dns_server` that is not `ip` or `ip:port` | Dropped silently | Refused |
| `directory` plugin without `path` | Served the working directory | Refused: `path is required` |
| `geo_restriction` on a location, in a build without the `geo` feature (the released binaries) | Served without the restriction | Refused |
| `--admin=user@addr` (no password), a malformed `authorizations` entry | The admin ran **without authentication** | Refused |
| A certificate whose key does not belong to it | Passed validation | Refused by `-t` and by an admin save |
| `log_compress_algorithm` other than `gzip` or `zstd`, `circuit_break_max_failure_percent` above 100, `auto_restart_check_interval` under one second | Accepted | Refused |
| `webhook_type = "ntfy"` with a `webhook` that is not the url of a topic (no path, or a last part ntfy takes for no topic: `/hook.php`) | A generic JSON post to that url, like any type 0.15 did not know | Refused: `the url of ntfy names no topic`. Name the type anything else to keep the generic post |

**Keys Pingap does not read** (a typo such as `trusted_proxy`, a key that
never existed such as `basic.cache_directory` or `tcp_fast_open` on a server)
were dropped silently. They are now a warning at start, with `-t` and at a
reload: `basic: unknown key "trusted_proxy", did you mean "trusted_proxies"?`.
With `--strict` (or `PINGAP_STRICT` set) they are an error. Keys inside a
plugin are not checked.

**`$ENV:NAME` and `$FILE:/path`** as a whole value are now replaced by the
variable or the file in every text field, where 0.15 took them literally
(except in `dns_service_url`). A variable that is not set and a file that
cannot be read are errors.

### Client addresses

Rules that go by the client's address - `ip_restriction`, `limit` by ip,
`geo_restriction`, the `ip_list` of `combined_auth`, the lockouts of
`basic_auth` and of the admin, the `PURGE` allow list of the cache - used to
take the first entry of `X-Forwarded-For` from anyone. A client could write
whatever address it liked.

- **Without `basic.trusted_proxies`** they now go by the address the
  connection comes from. Behind a proxy that is not listed, that is the
  proxy: an allow list admits everyone or nobody, every client shares one
  rate limit, and a few wrong passwords lock everybody out.
- **With `basic.trusted_proxies`** the client is the right-most entry of
  `X-Forwarded-For` that is not a trusted proxy, where 0.15 took the
  left-most one, which the client writes. List every hop: with a CDN in front
  of a load balancer and only the load balancer listed, the client is the CDN.

The access log's `{client_ip}`, `hash:ip` and the address `forward_auth`
sends still read `X-Forwarded-For` from anyone when no proxy is trusted. With
`basic.trusted_proxies` they follow the same rule as above: the right-most
entry that is not a trusted proxy, where they used to be the left-most one.

### Cache

- **The key has changed** (it has the host in it, and is the same over
  HTTP/1.1 and HTTP/2), so the cache starts empty. Files of 0.15
  stay on disk until they are evicted or swept (`inactive`, 48 hours by
  default); empty the directory to have the space back at once.
- **`PURGE` is per host**: a purge sent to `127.0.0.1` needs
  `-H 'Host: <site>'`.
- **What is stored**: a response with `Set-Cookie` never is; one to a request
  with `Authorization` only when the origin says `public`, `s-maxage` or
  `must-revalidate`; the one-second default lifetime applies to the statuses
  that are cacheable by default and no longer to a `302`, a `401` or a `502`.
- **`headers`** (request headers in the key) are read when the key is made,
  after every request plugin has run: the key has what the upstream is asked
  with. A header another plugin sets is in it, one a plugin removes is not;
  see [cache](../pingap-plugin/docs/cache.md).
- A request with an `Upgrade` header (a WebSocket handshake) is neither
  answered from the cache nor stored.
- `eviction = false` and `predictor = false` now mean off; their presence
  used to mean on.

### Routing and requests

- **Locations are matched by the normalised path**: percent-decoded once,
  `.` and `..` resolved, `//` merged, `;params` dropped, `\` read as `/`. A
  request that used to fall through to a catch-all location under another
  spelling now gets the plugins of the location it belongs to. A regular
  expression written against an encoded spelling (`~^/a%20b`) no longer
  matches. The request is still forwarded as it was sent.
- A request target that is neither a path nor a url is answered `400`.
- **An upstream that times out answers `504`**; other upstream failures stay
  `502`.
- Errors below `500` are logged at `info` as `request refused`, not at `error`
  as `fail to proxy`; an error page no longer shows the upstream's address or
  the error chain.
- `{status}` in the access log and the status metrics are what the client
  received: a cache revalidation no longer counts as a `304`.
- A retry goes to another backend than the one that just failed the request.
- `basic.threads = 0` means one thread per core, as documented; in 0.15 it
  meant one.

### Plugins

- **`limit`** in rate mode: `max` is the number of requests in any one
  `interval`, over a sliding window. 0.15 let about twice as many through
  before the first `429` and kept a client that retried refused. `weight` is
  no longer used and warns.
- **`jwt`** with a `secret`: a token without `exp` is refused (`401`);
  `require_exp = false` brings the old behaviour back. `auth_path` signs
  nothing when the upstream's claims have no `exp`. Expiry now has sixty
  seconds of `leeway`.
- **`directory`**: files and directories whose name begins with a dot are
  `404` (`hidden = true` serves them, `.well-known` is always served);
  methods other than `GET` and `HEAD` get `405`; a directory without its
  closing slash is redirected.
- **`compression`**: the coding is chosen zstd, then brotli, then gzip,
  whatever order the client lists them in; `min_length` applies in the
  default mode too; `text/event-stream`, `Cache-Control: no-transform` and
  partial content (`206`) are never compressed. With `mode = "upstream"`, a
  response whose body another plugin of the location reads is not compressed
  either: what [`sub_filter`](../pingap-plugin/docs/sub_filter.md) rewrites
  (by its `path` and `types`) and the claims `jwt` signs at its `auth_path`.
- **`redirect`**: only `http_to_https = true` changes the scheme. A plugin
  with just a `prefix` on a TLS listener used to send every request to
  `http://`.
- **Prometheus metrics by path** (`prometheus_metrics = "/metrics"`): the
  request plugins of the matching location run first, so a scraper behind a
  location with authentication needs credentials, or the path a location of
  its own.
- An option that takes a list and is written as one string (`ip_list =
  "1.2.3.4"`) is a list of one; it used to be empty.

### Health checks, timers, logs

- A check's period under one second used to run once and never again; it is
  now ten seconds, the tick of the timer every period is rounded up to.
- `expect_status`, `check_port` and `expect_body` in a `health_check` url are
  settings now; 0.15 sent them to the backend as query parameters.
- TCP keepalive is on as soon as one of `tcp_idle`, `tcp_interval`,
  `tcp_probe_count` is set; 0.15 needed all three (or `tcp_user_timeout`).
- **ACME**: a certificate that does not set `buffer_days` is renewed 14 days
  before it expires (it was 2; at most a third of its lifetime), so every one
  with less than that is ordered at the first check after the upgrade.
- **Log targets**: `--log stdout` and `access_log = "stdout ..."` are the
  streams; 0.15 wrote a file named `stdout.<date>`. `syslog://<host>` is a
  remote server now, where the host used to be ignored.
- **Compressed log archives** are named after the file they hold
  (`access.log.2026-10-05.zst`), and only the log's own rolled files are
  compressed and removed; 0.15 walked the whole directory.
- Text access logs escape quotes, backslashes and control characters in what
  a request supplies. Lines without those are unchanged.
- **Webhook**: a notification is from `basic.name`. It used to say `pingap`
  whatever that was set to, so a configuration with a name of its own now
  shows it: in the first line of a chat message, in `name` of the JSON. The
  JSON also has `version` and `labels`, and a chat message a `version` line.
- **Access log**: `{$name}` is `basic.name`, and `{$label:<key>}` a label of
  the deployment. `{$name}` used to be the environment variable `name`.
- **Traces**: the resource has `service.version`, the labels of the
  deployment, and `service.namespace` where `basic.name` is set, unless
  `OTEL_RESOURCE_ATTRIBUTES` says them already.
- `basic.name` is one line of at most 64 bytes; anything else is refused.
- **Webhook**: `webhook_type = "ntfy"` is a type of its own, for a topic of
  [ntfy](https://ntfy.sh/). 0.15 read it like any name it did not know, as
  the generic JSON post to `webhook`. A configuration that happened to use
  that name now posts the JSON of ntfy, and posts it to the url without its
  last part (the topic); a `webhook` that is not the url of a topic is
  [refused](#configuration-that-is-now-refused).

### Reload, restart and the configuration files

- A reload is all or nothing: upstreams, locations and plugins are built
  first, and one that fails applies none of the change.
- `-t`, `--to-hcl`, `--to-kdl` and `--sync` no longer rewrite the layout of a
  configuration directory, and fail on a configuration that does not load
  where they used to go on with an empty one.
- `--sync`, and an import through the admin, into etcd or a directory with
  `?separation` **delete** entries of the destination that the source does
  not have.
- Configuration history keeps the 100 newest versions of each entry; the
  first save after the upgrade removes older ones.
- An entry that is defined in two files of a directory is an error that
  names both.
- With `--autoreload`, a change that only a restart applies (a server's
  `addr`, most of `[basic]`) is said: a warning in the log and a
  `reload_config_fail` notification. It used to be passed over in silence.
- A restart is refused, and the running process goes on, when the stored
  configuration listens on a new address that cannot be bound. It used to go
  ahead and end with no process serving.
- A changed `basic.upgrade_sock` applies after pingap is stopped and started.
  A restart keeps the path in use, where it used to take the service down.
- **A restart needs a daemon** (`-d`, on Linux). In the foreground - a
  container, a unit without `-d`, a terminal - the admin's restart and
  `--autorestart` used to hand the sockets to a daemon and let the process
  that was started exit: the end of the container, the replacement
  included, some minutes later. Now the admin refuses with the reason, and
  `--autorestart` reloads like `--autoreload` and reports what waits for a
  restart. Restart the container or the service to apply that.
- A build without `tracing` warns about `prometheus_metrics`, `otlp_exporter`
  and `basic.sentry`, and one without `pyro` about `basic.pyroscope`: it does
  nothing with them, as before. With `--strict` they are an error. Use a
  `-full` build for the first three.

### Admin

- **API paths without `/api`** (`/configs/...`, `/basic`, `/restart`) are
  `404`. `GET /api/certificates` no longer returns certificates and keys.
- **An admin without credentials** refuses API requests that arrive from the
  same machine under a host name other than `localhost` or an ip address,
  and writes that come from another site. Behind a reverse proxy on that
  machine that passes the public host, the page loads and every API call is
  `403`: give the admin credentials.
- A password in `--admin` is percent-decoded: `p%40ss` means `p@ss`.
- Saves are validated like `-t`, against the configuration as it would be
  stored, and answer `400` with the reason (they used to answer `500`, or
  store what could not be loaded again). Create an upstream before the
  location that names it.
- New: read-only accounts and API tokens (`readonly_authorizations`,
  `tokens`, `readonly_tokens`), and one audit line in the log for each change.

### Docker, packages and the unit

- The image is built on `debian:trixie-slim` (it was `ubuntu:24.04`);
  entrypoint, command and paths are the same. Every tag has a `-distroless`
  twin, which has no shell and no entrypoint script.
- `:latest`, `:full` and `:rustls-full` are pushed once the tests of the
  commit have passed; they used to be pushed alongside them.
- `pingap.service` is stopped by systemd's own `SIGTERM`.
- `pingap.service` is `Type=forking` (it was `Type=simple`, which does not
  fit a daemon started with `-d`: the service could be taken for ended while
  the pid file was not written yet). A unit that was installed earlier is not
  rewritten by a new binary: change the line, or install the unit again
  (`PINGAP_SERVICE=1` with `install.sh`), then `systemctl daemon-reload`.
- The Rust toolchain needed to build (1.96) and both TLS backends are
  unchanged.

### Going back

0.15 reads a 0.16 configuration with these differences, none of which it
reports as an error:

- Keys that are new in 0.16 are ignored, and with them what they did. Some
  of that is protection: without `tls_client_ca` a listener asks no client
  for a certificate, and without `proxy_protocol` the header of a load
  balancer that still sends one is a broken request. The others are
  `send_proxy_protocol`, `fail_open`, `client_cert`, the timeouts of a
  location, `acme_*`, `ocsp_stapling`, `labels`, and the webhook's `webhook_min_level`,
  `webhook_headers`, `webhook_secret`, `webhook_template`, `webhook_retries`.
- **An admin whose only credentials are tokens** (`tokens`, `?token=` on
  `--admin`) runs **without authentication**: 0.15 does not know them.
- A location with a plugin that is new in 0.16 (`oidc`, `hmac_auth`,
  `uri_block`, `maintenance`, ...) is served **without** it. Take such
  locations out of service first.
- `discovery = "srv"` is taken for static addresses.
- `$ENV:` and `$FILE:` values are used as the literal text.
- `webhook_notifications = ["*"]` names a category there is none of: no
  notification is sent. `webhook_type = "ntfy"` is the generic JSON post
  again, to the url of the topic, where it shows as a message of raw JSON.
- The cache is cold again.

### For users of the crates

Public structs are not `#[non_exhaustive]`, so a struct literal breaks where a
field was added. The changes that are more than an added field:

- **pingap-core**: `get_cache_key` takes the `RequestHeader`, not the `Uri`;
  `RequestState.guard` is `guards: Vec<Guard>`; `LocationInstance::rewrite`
  returns `pingora::Result<bool>`; `HttpChunkResponse` has `status` and
  `pace`; `get_client_ip` picks the right-most untrusted address.
- **pingap-upstream**: `PeerAttempt` has `location`.
- **pingap-proxy**: `ServerServices.lb` is a `Box<dyn ServiceWithDependents>`,
  added with `add_boxed_service`.
- **pingap-logger**: `AsyncLoggerTask::get_dir()` is gone (`get_log_files()`);
  `LogCompressParams::new` takes `Vec<LogFiles>`; `logger_try_init` returns
  `Option<LogFiles>`.
- **pingap-plugin**: the `get_*_conf` helpers fail on a value of the wrong
  type, also for plugins of your own that use them.
- **pingap-health**: `HealthCheckConf` has `expect_status`, `check_port` and
  `expect_body`; `new_health_check_with_peer` takes what a check inherits
  from its upstream.
