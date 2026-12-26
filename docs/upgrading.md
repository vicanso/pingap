# Upgrading

What changes for a deployment that replaces one release with the next and
keeps its configuration. New features are in the
[changelog](https://github.com/vicanso/pingap/blob/main/CHANGELOG.md); this
page is about what can break or surprise.

## After 0.16.2

What is on `main` and in no release yet.

### Upstreams, routing, and cache

- **`max_h2_streams` defaults to `100` for HTTP/2 upstreams.** When `alpn`
  is `H2` or `H2H1` and `max_h2_streams` is unset, Pingap now allows up to
  `100` concurrent HTTP/2 streams per upstream connection instead of
  pingora's default of `1`. Set `max_h2_streams = 1` explicitly if a backend
  requires a single stream per connection.
- **`backend_stats` is enabled automatically for circuit breakers and
  Slow Outliers.** When `circuit_break_max_consecutive_failures`,
  `circuit_break_max_failure_percent`, or `backend_slow_threshold` is
  configured and `enable_backend_stats` is unset, backend stats collection
  turns on automatically so circuit breaking and `Slow Outlier` tracking work
  without a separate `enable_backend_stats = true`. Setting
  `enable_backend_stats = false` explicitly still disables stats (and
  therefore circuit breaking / slow outlier tracking) and emits a validation
  warning at startup, `pingap -t`, and reload.
- **Upstreams targeting port `443` without `sni` log a warning.** Pingap
  only opens TLS to an upstream when `sni` is set; omitting `sni` sends
  plain HTTP to `:443`. Startup, `pingap -t`, and reloads now warn once per
  distinct set when an upstream `addrs` entry uses port `443` (`host:443`,
  `ipv4:443`, or `[ipv6]:443`) without `sni`. It remains a warning under
  `--strict`.
- **New retry, slow-start, and cache controls are opt-in** (except
  `cluster_purge`, which defaults to `true` when running against `etcd://`):
  - `[locations.*]` adds `match_methods` (case-insensitive HTTP method
    predicate list, falling through when unmatched), and server route sorting
    now breaks equal-weight ties by active `match_*` predicate dimensions
    (`match_methods`, `match_headers`, `match_query`, `match_cookies`) so
    conditional routes precede unconditional routes sharing the same weight
    regardless of `server.locations` order; set an explicit `weight` if manual
    precedence is required. See [pingap-location](../pingap-location/README.md).
  - `[locations.*]` adds `retry_status_codes` (comma-separated `400..=599`
    codes) for idempotent cross-backend retries before response headers are
    sent downstream (defaulting `max_retries` to `1` when unset while
    `retry_status_codes` is configured; set `max_retries = 0` explicitly to
    disable retries). Once an upstream responds, the request never falls back
    to `fallback_upstream`. See [pingap-location](../pingap-location/README.md).
  - `[upstreams.*]` adds `slow_start`, linearly ramping a backend's
    effective weight from `10%` to `100%` over that duration after
    health-check recovery, circuit-breaker closure, or post-startup
    discovery (`round_robin`, `least_conn`, and new `sticky` sessions).
    Unset keeps full weight immediately. See
    [pingap-upstream](../pingap-upstream/README.md).
  - `[upstreams.*]` adds `backend_slow_threshold` (`Slow Outlier` ejection when
    upstream response-header latency exceeds the threshold, without aborting the
    response or penalizing streaming bodies / slow client uploads) and
    `h2_ping_interval` (periodic HTTP/2 `PING` keep-alive frames on `h2`/`h2h1`
    upstream connections, classifying ping timeouts as `504`). See
    [pingap-upstream](../pingap-upstream/README.md).
  - The [`cache`](../pingap-plugin/docs/cache.md) plugin adds `use_stale`,
    `stale_if_error`, `stale_while_revalidate`, `lock_age`, `lock_timeout`,
    `min_uses` (`1..=1000` requests before storing a URI), `bypass_range`, and
    `slice_size` (`Cache Slice` byte-range segmented caching with cross-slice
    strong `ETag` / `Last-Modified` validation, sequential streaming stitch,
    and linked `PURGE` including cold-disk manifests). `PURGE` now
    also supports path prefixes (`PURGE /prefix/*`) and response tag headers
    (`Cache-Tag` / `X-Cache-Tag`), returning `204` with `x-purged-count`.
    With `etcd://` storage, `cluster_purge` defaults to `true` and
    broadcasts successful `PURGE` operations to peers (`cluster_purge =
    false` keeps purges local to the receiving node).
  - Both [`limit`](../pingap-plugin/docs/limit.md) (`type = "rate"`,
    `mode = "exact"`) and [`token_quota`](../pingap-plugin/docs/token_quota.md)
    (`max > 0`) add opt-in `cluster_sync` / `sync_interval` (`1s` default,
    minimum `100ms`) for local-first `Cluster Quota Sync`: requests continue to
    evaluate strictly against local in-memory windows while `cluster_quota`
    batches hashed usage deltas asynchronously via `<etcd_path>-events/cluster_quota`,
    falling back seamlessly to standalone enforcement when `etcd` is unavailable.

### Servers & Streams

- **Native Layer 4 TCP, UDP, and TLS proxy (`[streams.*]`) plus new server and
  PROXY protocol options are opt-in.** Existing configurations behave
  unchanged when unset:
  - `[streams.*]` adds Layer 4 listeners isolated from the L7 HTTP proxy
    for plain TCP forwarding (`upstream`), connectionless UDP datagram forwarding
    (`protocol = "udp"`, bounded ephemeral `UDP Session` reclamation per
    forwarded request where `responses >= udp_responses * requests`, monotonic
    `idle_timeout`, `max_connections`, automatic `"none"` health check default
    for UDP-only upstreams when unset alongside optional `udp://` probes,
    wildcard `IP_PKTINFO`/`IPV6_RECVPKTINFO` source/destination fidelity,
    normalized UDP overlap checks, default Unix `SO_REUSEPORT` handover with
    immediate listener close on shutdown drain, and `(protocol, addr)` listener
    uniqueness so TCP/HTTP and UDP can share ports such as `:53`), TLS SNI
    passthrough (`sni_routes`, `sni_read_timeout`), and local TLS termination /
    mTLS (`global_certificates`, `tls_cipher_list`, `tls_ciphersuites`,
    `tls_min_version`, `tls_max_version`, `tls_client_ca`,
    `tls_client_auth`, `tls_client_crl`, rejecting mismatched policies and
    `acme-tls/1` challenge sessions), along with `access_log` (presets
    `combined`/`common`/`short`/`tiny`/`json` and `{stream}`, `{tls_*}`,
    `{pp_*}`, etc.), `proxy_protocol` (TCP), and `send_proxy_protocol` (`v1`/`v2`
    on TCP; `v2` `DGRAM` header `0x12`/`0x22` on UDP). Under `tls-rustls`, stream `tls_cipher_list` / `tls_ciphersuites` /
    `tls_min_version` / `tls_max_version` are rejected at config validation,
    matching `[servers.*]`. TCP stream upstreams also honor the target
    upstream's `tcp_recv_buf`, `tcp_fast_open`, and `tcp_keepalive`
    (`tcp_idle` / `tcp_interval` / `tcp_probe_count`) options, and record
    circuit-breaker connect success only after outbound PROXY protocol headers
    and initial peeked/datagram bytes are sent (while UDP retry/failover now
    checks shutdown watch state consistently). See [pingap-proxy](../pingap-proxy/README.md).
  - `[servers.*]` adds `tls_client_crl` (mTLS CRL verification across OpenSSL
    and rustls), pre-TLS `allow_ips` / `deny_ips`, `min_send_rate`,
    `total_drain_timeout`, and `keepalive_request_limit`.
  - Inbound PROXY protocol v2 headers expose `$proxy_protocol_*` /
    `$proxy_protocol_tlv_0x..` in header rules and `{:proxy_protocol_*}` in
    access logs. Like `$tls_client_*`, when a `$proxy_protocol_*` variable is
    set on a header and no matching TLV is present on the connection, the
    header is written empty instead of forwarding a client-supplied value.
- **`[servers.*]` now rejects `tls_cipher_list`, `tls_ciphersuites`,
  `tls_min_version`, and `tls_max_version` when `global_certificates` is not
  `true`.** Previously those options were silently ignored on non-TLS server
  listeners; config validation (`pingap -t`, startup, and reload) now rejects
  them unless `global_certificates = true`, matching `ja4`, `strict_sni`,
  `tls_client_ca`, and `[streams.*]`.

### Reload, shutdown, and CLI

- **More settings hot-reload in place** under `--autoreload` (and under
  `--autorestart` without triggering a process restart):
  - `[basic]`: `name` and `labels` (atomically updating webhook/notification
    metadata, dynamic `{$name}` / `{$label:<key>}` access log tags, and active
    OpenTelemetry resource attributes on `tracing` builds), `log_level`
    (reloads the tracing filter live, including on etcd watch updates),
    `trusted_proxies`, `error_template`, `shutdown_drain_delay`,
    `restart_ready_timeout`, `auto_restart_check_interval`,
    `log_compress_algorithm` / `log_compress_level` / `log_compress_days_ago` /
    `log_compress_time_point_hour`, `docker_labels_server` /
    `docker_labels_tls_server`, `docker_labels_enabled` (disabling a running
    service or keeping an active service; enabling `docker_labels_enabled`
    when the service was not started at boot still requires a restart), and
    `upgrade_sock` (syncs into the running snapshot without triggering a false
    restart; the replacement handshake still uses the startup socket until a
    cold stop/start).
  - `[plugins.*]`: all 41 first-party plugin categories now share a canonical
    static `PluginSchema` registry (`pingap-config`): unknown keys inside
    `[plugins.*]` are flagged on `--strict` / `unknown_keys()` with
    edit-distance hints, KDL parses/serializes list fields accurately per
    plugin category (including `combined_auth.authorizations` table lists),
    and live hot reloads of `cache`, `limit`/`token_quota` (`cluster_sync`),
    and `credential_pool` plugins now initialize live cache backends and
    staged `PluginEffects` properly instead of executing inside `dry_run`.
  - `[servers.*]`: `locations`, `strict_sni`, `enable_server_timing`,
    `downstream_read_timeout`, `downstream_write_timeout`, `h1_pipelining`,
    `allow_ips`, `deny_ips`, `min_send_rate`, `total_drain_timeout`,
    `keepalive_request_limit` (updates both new and open HTTP/1.x keep-alive
    connections), `modules` (toggles `grpc-web` live), pull-mode
    `prometheus_metrics` (switching scrape path or toggling pull mode live
    without push mode), `ja4` (when `global_certificates = true`, collecting JA4
    on new TLS connections when enabled and stopping `$ja4` immediately even on
    reused connections when disabled), `tls_client_ca` / `tls_client_auth` /
    `tls_client_crl` (when `global_certificates = true`, including on-disk
    CA/CRL file rotation), `otlp_exporter` (on `tracing` builds, swapping the
    per-server OTLP tracer and flushing any retiring `SdkTracerProvider` on a
    background OS thread), `remark`, and any valid `access_log` change.
  - `[streams.*]`: `upstream`, `sni_routes`, `proxy_protocol`,
    `send_proxy_protocol`, `connect_timeout`, `idle_timeout`,
    `sni_read_timeout`, `max_connections`, `udp_responses`, `allow_ips`,
    `deny_ips`, `tls_client_ca` / `tls_client_auth` / `tls_client_crl` (when
    `global_certificates = true` remains enabled, including on-disk CA/CRL
    file rotation), `remark`, and any valid `access_log` change (TCP and UDP).
  - **Full `access_log` hot reload & restart tracking**: changing format
    strings, filter query parameters (`skip`, `min_status`, `min_latency`,
    `sample`), application-log routing, enabling/disabling logging, or
    switching output targets/files and writer parameters (`rolling`, `keep`,
    `channel_buffer`, `flush_timeout`, syslog transport options) all apply
    live — invalid new targets fail open without disturbing the active logger,
    previous senders drain/flush on exit, relative paths resolve against the
    captured working/startup directory, and dynamic file targets register with
    log compression. Graceful restarts (`--autorestart`) also track the new
    `basic.pid_file` during the readiness check when `pid_file` changes.
    Structural listener settings (`addr`, `protocol`, `threads`, `reuse_port`,
    flipping `global_certificates`, TLS version/cipher settings, push-mode
    `prometheus_metrics`, starting `docker_labels_enabled` when off at boot,
    and added/removed servers or streams) still require a restart.
- **The `health` plugin answers `503` with `"draining":true` during graceful
  shutdown, with opt-in `basic.shutdown_drain_delay` for two-phase draining.**
  Once `SIGTERM` or `SIGQUIT` starts draining, readiness checks immediately
  return `503 Service Unavailable` with `"ready":false,"draining":true` (even
  while upstreams remain healthy; `draining` is omitted during normal serving).
  By default (`basic.shutdown_drain_delay` unset), `SIGTERM` closes listening
  sockets immediately as before; setting e.g. `shutdown_drain_delay = "10s"`
  holds listeners open during the drain window while `/health` immediately
  answers `503`, a second `SIGTERM` or `SIGINT` cuts the delay short, and
  `SIGQUIT` (`-d -u`) passes straight through without delay. See
  [health](../pingap-plugin/docs/health.md).
- **New CLI import and quick-start persistence flags:**
  - `--from-nginx <FILE>` and `--from-caddy <FILE>` convert an Nginx config
    or Caddyfile into Pingap TOML on stdout (warnings on stderr) without
    requiring `-c`.
  - `--save-conf <path>` persists a `--upstream` quick-start configuration to
    a file, directory, or `etcd://` URL and boots from that storage so admin
    changes and restarts survive across runs.
- **Live `[upstreams.*]` reloads refresh static endpoints in place and
  migrate state across upstream rebuilds.** Changing only static `addrs`
  (or weights) performs an in-place Endpoint Refresh via `StaticDiscovery`,
  preserving `backend_stats`, open circuit breakers, `least_conn` inflight
  counts, active connection counts, `slow_start` progress, and surviving
  backend health across weight changes while probing only newly added
  endpoints (with rolling fallback on 1-to-1 replacements). Policy changes
  and discovery-mode switches trigger a state-migrating Upstream Rebuild
  (skipping re-probes of dead surviving static backends when health-check
  probe settings are unchanged), while `remark`-only changes update without
  probing. See [pingap-upstream](../pingap-upstream/README.md).

### Certificates & ACME

- **Default ECDSA keys for ACME orders and CA-issued leaf certificates now
  use P-384 instead of P-256.** Following Let's Encrypt's cryptography
  recommendations (via `instant-acme 0.8.6` / `rcgen 0.14.12`),
  `acme_key_type = "ecdsa"` (and unset `acme_key_type`) as well as
  dynamically CA-issued leaf certificates now generate P-384 keys by default.
  Existing certificates remain untouched until renewal, and
  `acme_key_type = "rsa"` stays available for clients that cannot verify
  ECDSA.
- **ACME orders against Let's Encrypt staging log a warning.** Using
  `https://acme-staging-v02.api.letsencrypt.org/directory` logs a warning
  that issued certificates are not trusted by browsers.
- **`tls_alpn_challenge = true` rejects wildcards, `dns_challenge`, and
  `tls-rustls`.** Enabling RFC 8737 TLS-ALPN-01 (see
  [pingap-acme](../pingap-acme/README.md)) fails config validation when
  combined with `dns_challenge = true`, when any domain starts with `*.`, or
  when built with `tls-rustls` (Pingora's rustls listener does not support
  multi-protocol custom ALPN; use `http-01` / `dns-01` or an `openssl`
  build).
- **Per-certificate mTLS overrides (`[certificates.*]` `tls_client_ca`,
  `tls_client_auth`, `tls_client_crl`) and unconditional `421` coalescing
  guard.** `[certificates.*]` entries can override listener client verification
  by SNI or opt out with `tls_client_auth = "none"` on `openssl` builds (and
  are rejected at config validation under `tls-rustls`, where listener-level
  mTLS hot reload still applies). Dual ECDSA/RSA certificates sharing any
  domain or `is_default = true` must declare identical client-auth policies
  (`validate_tls_config`), active ACME `acme-tls/1`
  challenge handshakes automatically skip client verification, and any TLS
  HTTP request whose `Host` resolves to a different client-auth policy than
  the connection's handshake (or resolves to `require` without a verified
  client certificate) is rejected with `421 Misdirected Request` even when
  `strict_sni = false`. See
  [pingap-certificate](../pingap-certificate/README.md#per-certificate-client-authentication-mtls).

### AI Gateway plugins

- **Built-in `token_quota` and `credential_pool` plugins are opt-in.**
  - [`token_quota`](../pingap-plugin/docs/token_quota.md) enforces sliding-window per-tenant LLM token budgets via post-debit accounting (`max = 0` for telemetry-only mode) while scanning `2xx` JSON and SSE bodies in place with zero response buffering across OpenAI Chat/Responses, Anthropic Messages (`message_start` + `message_delta`), and Google Gemini (`usageMetadata`), populating `{:llm_prompt_tokens}` / `{:llm_completion_tokens}` / `{:llm_total_tokens}` access log tags and OpenTelemetry `gen_ai.usage.*` span attributes (`tracing` feature).
  - [`credential_pool`](../pingap-plugin/docs/credential_pool.md) rotates weighted upstream API keys (`round_robin` / `random`) injected into outbound upstream headers or query parameters (`Authorization: Bearer ` by default), places keys rejected with cooldown status codes (`429`, `401`, `403` by default) into cooldown, and retries healthy credentials per attempt — including buffered `POST` LLM requests — without penalizing backend addresses. `credentials` entries are masked as `crc32:` in diffs and read-only Admin/MCP views.

### Admin

- **Read-only accounts and tokens mask secrets in API responses.**
  `readonly_authorizations` and `readonly_tokens` receive `crc32:` checksums
  in place of secret fields, credentials, private keys/certificates,
  sensitive URLs, and resolved `$ENV:` / `$FILE:` values across
  `/api/configs*`, `/api/config-history*`, and `/api/configs/snapshots`.
  Writable accounts continue to receive raw values. See
  [admin](../pingap-plugin/docs/admin.md).
- **Opt-in Admin MCP Server (`POST <path>/api/mcp`).** Disabled by default
  (`enable_mcp = false`, returning `404`); enable with `enable_mcp = true` or
  `--admin ...?enable_mcp=true` to expose a stateless MCP Streamable HTTP
  (`2025-03-26`) endpoint with 9 read-only tools, 6 write-scoped tools, and
  read-only resources/schema templates. Read-only credentials only see the 9
  read-only tools and receive `crc32:` masked secrets; MCP never exposes server
  restarts and refuses creating, modifying, or deleting `admin` plugins. See
  [admin](../pingap-plugin/docs/admin.md#mcp-server).
- **Per-entry optimistic concurrency (`Entry Digest`) across Admin API, Web UI,
  and MCP.** `GET /api/configs` (and `/api/configs/full`) now includes canonical
  per-entry SHA-256 `digests` (and `GET /api/configs/{category}/{name}` /
  successful `POST` writes emit `ETag`). Writes omitting `If-Match` /
  `If-None-Match` remain unconditional for script compatibility, while conditional
  writes (sent automatically by the Web Admin UI and optionally via MCP
  `expected_digest`) enforce per-entry CAS — using atomic etcd `Txn`
  `mod_revision` checks on `etcd://` — and return `409 Conflict` with latest
  entry state on mismatch. See
  [admin](../pingap-plugin/docs/admin.md#per-entry-optimistic-concurrency-entry-digest).
- **Per-kind isolated diagnostic event rings (`/api/debug/events` & MCP
  `get_recent_events`).** In-memory diagnostic events are now stored in
  independent `200`-entry rings per category so `5xx`, `dry_run`, or traffic
  spikes can no longer evict control-plane `reload_fail` events, and two new
  categories — `slow` (`Slow Outlier` response-header threshold breaches) and
  `stream_error` (Layer 4 stream routing/connect/relay failures) — are captured
  and filterable across the API, MCP tool, and Web Admin Diagnostics view.
- **Admin MCP serves typed plugin configuration schemas.** Read-only
  credentials can query `pingap://schema/plugin` (all built-in + custom
  registered plugin schemas with `default_step`, `allowed_steps`, optional
  Cargo `feature`, runtime `available` status, sorted `keys`, and typed
  `fields` including `secret` flags and nested `table_list` columns) and
  `pingap://schema/plugin/{category}`.

### For users of the crates

- **tokio 1.54 is allowed again.** pingora 0.9.1 no longer builds a
  connection with a buffer of no capacity, so the requirement is no longer
  `tokio = ">=1.53.3, <1.54"`
  ([cloudflare/pingora#1059](https://github.com/cloudflare/pingora/issues/1059)).
  A project that pins tokio below 1.54 can move to 1.54.1.
- **pingap-config**: `PingapConfig` adds `streams: HashMap<String, StreamConf>`,
  alongside `StreamConf`, canonical static plugin schemas (`PluginFieldType`,
  `PluginFieldSpec`, `COMMON_PLUGIN_FIELDS`, `PluginSchema`,
  `BUILTIN_PLUGIN_SCHEMAS`, `builtin_plugin_schema`, `plugin_schema`,
  `all_plugin_schemas`, `register_custom_plugin_schema`) powering schema-aware
  `kdl.rs` list/table-list parsing and `--strict` plugin `unknown_keys()`, and
  the sealed `EventObserver` seam (`MemoryEventHub`,
  `MemoryStorage::with_event_hub`, `new_memory_config_manager_with_events`),
  plus `UpstreamConf.slow_start`,
  `UpstreamConf.backend_slow_threshold`, `UpstreamConf.h2_ping_interval`,
  `UpstreamConf::policy_hash_key`, `LocationConf.match_methods`,
  `LocationConf::predicate_count`, `LocationConf::priority_key`,
  `LocationConf.retry_status_codes`,
  `ServerConf` (`allow_ips`, `deny_ips`, `min_send_rate`, `total_drain_timeout`,
  `keepalive_request_limit`), `CertificateConf` (`tls_alpn_challenge`,
  `tls_client_ca`, `tls_client_auth`, `tls_client_crl`), `BasicConf`
  (`shutdown_drain_delay`, `docker_labels_enabled`, `docker_labels_server`,
  `docker_labels_tls_server`), `listener_tls_files_hash`,
  `ServerConf::tls_files_hash`, and `StreamConf::tls_files_hash`, plus per-entry
  optimistic concurrency (`ConfigDigests`, `ConflictDetail`, `EntryCondition`,
  `Error::Conflict`, `StoredEntry`, `check_entry_condition`,
  `ConfigManager::update_checked_with_condition`,
  `ConfigManager::delete_with_condition`, and `Storage` CAS methods).
- **pingap-discovery**: adds `StaticDiscovery` (`with_enablement`, `replace`,
  `set_enabled`), `resolve_static_backends`, and `backend_hash_key` for
  live static endpoint updates; see
  [pingap-discovery](../pingap-discovery/README.md).
- **pingap-health**: adds `HealthCheckSchema::{Udp, None}`, `UdpHealthCheck`
  (`udp://host?send=...&expect=...`), and `"none"` / `"off"` active health check
  opt-out.
- **pingap-upstream**: adds `prepare_upstreams` and `PreparedUpstreams` for
  two-phase live upstream reloads (in-place Endpoint Refresh and
  state-migrating Upstream Rebuild), adds `TcpPeer.tcp_fast_open` (`Option<bool>`,
  populated by `Upstream::select_tcp_peer` / `select_udp_peer`), adds
  `Upstream::select_udp_peer`, adds `BackendStats::with_slow_threshold`,
  `BackendStats::slow_threshold`, `BackendStats::on_response_with_latency`,
  and a `slow_threshold` parameter to `BackendStats::matches_config`, and
  replaces the public `Upstream.key` field with `Upstream::key(&self) -> String`.
- **pingap-core**: `ConnectionInfo::remote_addr` and
  `ConnectionInfo::server_addr` changed from `Option<String>` to
  `Option<AddrStr>` (stack-inlined up to 45 bytes with
  `Deref<Target = str>`), `get_remote_addr_str` is available alongside
  `get_remote_addr` to avoid per-request `String` allocations,
  `new_udp_proxy_protocol_v2_header` and unified inbound/outbound PROXY
  protocol v1/v2 parsing and vectored Layer 4 connection helpers are added
  (`MAX_PROXY_PROTOCOL_HEADER_LEN`, `ProxyProtocolTimeouts`,
  `ProxyHeaderAddress`, `ParsedProxyHeader`, `parse_proxy_header`,
  `read_proxy_header`, `ConnectedL4Stream`, `L4ConnectOptions`, and
  `connect_l4_stream`),
  `UpstreamInfo.address` is `Arc<str>` (like `location` and `name`),
  `UpstreamInfo` adds `header_wait_started_at: Option<Instant>`,
  `UpstreamInstance` adds default `on_response_with_latency`, `slow_threshold`,
  and `has_slow_threshold` methods,
  `RecentEventKind` adds `Slow` and `StreamError` with per-kind isolated
  200-entry ring buffers,
  `OtelTracer::new_upstream_span` takes `impl Into<Cow<'static, str>>`,
  `ConnectionInfo` adds `proxy_protocol_tlvs: Option<Arc<ProxyProtocolTlvs>>`,
  `ConnInfo` and `DigestDetail` add `tls_handshake_state: TlsHandshakeState`,
  `TlsHandshakeInfo` adds `state: TlsHandshakeState` (a bit-packed
  `acme-tls/1` ALPN and `Client Auth Policy` witness),
  `CtxLogField` adds `ProxyProtocol*` and `LlmPromptTokens` /
  `LlmCompletionTokens` / `LlmTotalTokens`,
  `LlmTokenUsage`, `UpstreamAttemptAction`, and `UpstreamAttemptHook` are
  added, `ExactRate` adds `current_rate`, `add_tokens`, `new_clustered`,
  `interval_ms`, `drain_local_deltas`, and `merge_remote_deltas` alongside
  `QuotaDelta`, `ClusterQuotaEvent`, `ClusterQuotaRegistry`, and the
  process-wide registry helpers (`global_cluster_quota_registry`,
  `register_cluster_quota`, `drain_due_cluster_quota_events`,
  `apply_cluster_quota_event`), `ClusterQuotaEvent::event_id`,
  `ClusterQuotaRegistry::register_or_get`, `requeue_events`,
  `StagedClusterQuota`, `ClusterQuotaRegistry::stage`,
  `StagedCredentialPoolMetrics`, and `stage_credential_pool_metrics`,
  `get_identity` now returns `Arc<Identity>` (backed by atomic `ArcSwap`
  updates via `set_identity`), `ConnectionInfo` adds `requests_on_connection: u32`, and
  `RequestState` /
  `CacheInfo` add `internal_subrequest`, `CacheSliceConfig`, `slice`, and
  `plain_base_keys` for segmented range caching.
  (`PluginCategory` in `pingap-config` adds `TokenQuota` and `CredentialPool`.)
- **pingap-plugin**: `PluginFactory` adds `create_named`, `register_with_ctx`,
  `build_staged`, and `create_with_ctx` alongside `PluginBuildCtx`,
  `PluginEffects`, and `StagedPlugin` for explicit dependency injection and
  deferred commit of stateful plugin side effects (`PluginFactory::register` and
  `create` remain source-compatible).
- **pingap-cache**: adds `SLICE_META_SLOT`, `format_slice_slot`,
  `is_slice_of_base`, `HttpCache::record_slice_cached`, and
  `HttpCache::purge_slices_for_base` for linked slice invalidation across
  in-memory and cold-disk caches.
- **pingap-location**: `LocationHostIndex::candidate_indices` now returns
  `CandidateIndices<'_>` (`Deref<Target = [usize]>` and `IntoIterator`)
  instead of `Vec<usize>`, returning borrowed pre-merged slices on single-bucket
  hits and inline `SmallVec` storage on multi-bucket merges.
- **pingap-logger**: `Parser` adds `needs_latency`, `open_async_logger` /
  `is_file_log_target` and `new_dynamic_log_compress_service` are added
  alongside `StreamLogContext`, `StreamLogParser`, and `StreamLogger`, and
  `{$name}` / `{$label:<key>}` resolve dynamically from `get_identity()`.
- **pingap-certificate**: `TlsSettingParams` delegates listener client auth
  to `GlobalCertificate::with_listener_auth`, `tls_handshake_info` takes
  `TlsHandshakeState`, `validate_tls_config(&PingapConfig)` unifies
  `servers` / `streams` / `certificates` TLS backend checks and
  dual-certificate `Client Auth Policy` validation (replacing
  `validate_servers_tls_for_backend`), and per-SNI / live-reload client auth
  types (`ClientAuthPolicy`, `ListenerClientAuth` with `verify_handshake`,
  `reload_if_hash_changed`, and `handshake_state_for`, `ListenerClientAuthConf`,
  `PreparedClientAuth`, `TlsAccessError`,
  `TlsCertificate::has_client_auth_override`,
  `CertificateProvider::has_client_auth_overrides`) are added.
- **pingap-otel**: adds `OtelService`, `set_resource_attributes`,
  `current_resource_attributes`, `reload_resource_attributes`,
  `reload_server_tracer`, `remove_server_tracer`, and `shutdown_all_providers`
  for live per-server exporter / identity attribute hot reload and graceful
  flushing.
- **pingap** (root crate library entry point `src/lib.rs`): exposes
  `register_plugin`, `register_plugin_with_ctx`, `register_custom_plugin_schema`,
  `PluginFieldSpec`, `PluginFieldType`, `PluginSchema`, `PluginBuildCtx`,
  `PluginEffects`, `StagedPlugin`, `plugin_factory`, `run`, `run_with_args`, and
  re-exported
  plugin authoring types (`Plugin`, `PluginConf`, `Ctx`, `HttpResponse`,
  `Session`, `Bytes`, `http`, `RequestHeader`, `ResponseHeader`,
  `ResponseBodyPluginResult`, `BError`, `PingoraError`, `PingoraResult`,
  `pingora`, config getters) so downstream Rust binaries can compile custom
  plugins alongside Pingap in a single executable.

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
