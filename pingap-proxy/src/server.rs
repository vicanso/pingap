// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#[cfg(feature = "tracing")]
use super::tracing::{
    finish_otel_upstream_span, initialize_telemetry, inject_telemetry_headers,
    inject_trace_context, set_otel_request_attrs,
};
use super::{
    ActiveAccessLogger, ErrorTemplate, LOG_TARGET, ServerConf,
    set_append_proxy_headers,
};
use crate::ServerLocationsProvider;
use crate::ja4::{Ja4Collector, Ja4Store};
use crate::proxy_protocol::{
    IpAllowCheck, PreTls, ProxyProtocolApp, ProxyProtocolTlvStore,
};
use ahash::AHashMap;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bstr::ByteSlice;
use bytes::Bytes;
use bytes::BytesMut;
use http::StatusCode;
use pingap_acme::{handle_lets_encrypt, is_http_challenge_path};
use pingap_certificate::{
    CertificateProvider, ClientAuthPolicy, GlobalCertificate,
    ListenerClientAuth, TlsSettingParams,
};
use pingap_config::ConfigManager;
#[cfg(feature = "tracing")]
use pingap_core::HttpResponse;
use pingap_core::LocationInstance;
use pingap_core::PluginProvider;
use pingap_core::ProxyProtocolTlvs;
use pingap_core::UpstreamInstance;
use pingap_core::new_internal_error;
use pingap_core::{
    CompressionStat, Ctx, PluginChainFlags, PluginStep, RequestPluginResult,
    ResponseBodyPluginResult, ResponsePluginResult, downstream_will_reuse,
    get_cache_key,
};
use pingap_core::{HTTP_HEADER_NAME_X_REQUEST_ID, get_digest_detail_for};
use pingap_location::{Location, LocationProvider, ServerLocationRoute};
use pingap_logger::{
    AccessLogFilter, Parser, check_access_log_target,
    parse_access_log_directive,
};
#[cfg(feature = "tracing")]
use pingap_otel::{KeyValue, trace::Span};
#[cfg(feature = "tracing")]
use pingap_performance::{
    Prometheus, PrometheusPushHandle, PrometheusPushService, PushMetricsTarget,
    new_prometheus, parse_push_metrics_target,
};
use pingap_performance::{accept_request, end_request};
use pingap_upstream::{PeerAttempt, Upstream, UpstreamProvider};
use pingap_util::IpRules;
use pingora::apps::HttpServerOptions;
use pingora::cache::cache_control::{CacheControl, InterpretCacheControl};
use pingora::cache::filters::resp_cacheable;
use pingora::cache::key::{CacheHashKey, HashBinary};
use pingora::cache::storage::HitHandler;
use pingora::cache::{
    CacheKey, CacheMeta, ForcedFreshness, NoCacheReason, RespCacheable,
    VarianceBuilder,
};
#[cfg(feature = "tracing")]
use pingora::connectors::ConnectorOptions;
use pingora::http::{RequestHeader, ResponseHeader};
#[cfg(unix)]
use pingora::listeners::ListenerConfig;
use pingora::listeners::TcpSocketOptions;
// pingap's own, which finishes the brotli streams pingora's leaves
// unfinished (pingap_core::compression).
use pingap_core::{ResponseCompression, ResponseCompressionBuilder};
use pingora::modules::http::HttpModules;
use pingora::modules::http::grpc_web::{GrpcWeb, GrpcWebBridge};
use pingora::protocols::Digest;
use pingora::protocols::http::error_resp;
use pingora::protocols::http::v2::server::{H2Options, default_h2_options};
use pingora::proxy::{FailToProxy, ProxyServiceBuilder, http_proxy};
use pingora::proxy::{ProxyHttp, Session};
use pingora::server::configuration;
use pingora::services::ServiceWithDependents;
use pingora::services::listening::Service;
use pingora::upstreams::peer::{HttpPeer, Peer};
use scopeguard::defer;
use snafu::Snafu;
use std::any::Any;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::LazyLock;
#[cfg(feature = "tracing")]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;
use tracing::{debug, error, info, warn};

/// Access-log lines dropped because the async logger channel was full.
static ACCESS_LOG_DROPPED: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Common error, category: {category}, {message}"))]
    Common { category: String, message: String },
}
type Result<T, E = Error> = std::result::Result<T, E>;

/// Marks the start of a phase: the milliseconds since `started_at`, stored
/// as `-(elapsed + 1)` so that a start is always negative, even in the
/// request's first millisecond, and a finished latency never is.
#[inline]
pub fn get_start_time(started_at: &Instant) -> i32 {
    -(started_at.elapsed().as_millis() as i32) - 1
}

/// The latency of a phase from the marker `get_start_time` left; `None`
/// when there is no marker, including a latency that was already taken.
#[inline]
pub fn get_latency(started_at: &Instant, value: &Option<i32>) -> Option<i32> {
    let Some(value) = value else {
        return None;
    };
    if *value >= 0 {
        return None;
    }
    // elapsed - start, where start is `-value - 1`
    let latency = started_at.elapsed().as_millis() as i32 + *value + 1;

    Some(latency)
}

/// A 1xx other than 101: an interim response such as 103 Early Hints.
/// pingora runs the response hooks for it and then again for the final
/// response, which is the one the status, the timings and the plugins are
/// about.
#[inline]
fn is_interim_response(status: StatusCode) -> bool {
    status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS
}

/// Core HTTP proxy server implementation that handles request processing, caching, and monitoring.
/// Manages server configuration, connection lifecycle, and integration with various modules.
/// Carried from one HTTP/1 request to the next on the same downstream
/// connection when `requests_on_connection` exceeds the ZST range.
struct KeepaliveReuse(u32);

/// Zero-sized marker carried across HTTP/1 keep-alive reuses for request
/// counts `1..=32` when no per-connection metadata needs restoring. `Box::new`
/// on a ZST never allocates or frees heap memory.
struct KeepaliveReuseZst<const N: u32>;

macro_rules! keepalive_zst_table {
    ($($n:literal),+ $(,)?) => {
        const KEEPALIVE_ZST_TYPE_IDS: &[std::any::TypeId] = &[
            $(std::any::TypeId::of::<KeepaliveReuseZst<$n>>()),+
        ];

        #[inline]
        fn box_keepalive_reuse(
            requests_on_connection: u32,
        ) -> Box<dyn std::any::Any + Send + Sync> {
            match requests_on_connection {
                $($n => Box::new(KeepaliveReuseZst::<$n>),)+
                n => Box::new(KeepaliveReuse(n)),
            }
        }
    };
}

keepalive_zst_table!(
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
    22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
);

/// Per-server cached route table paired with the provider generation it came
/// from.
#[derive(Default)]
struct CachedServerRoute {
    version: u64,
    route: Option<Arc<ServerLocationRoute>>,
}

type MatchedLocation = (Arc<Location>, Option<AHashMap<String, String>>);

/// Carried across reused HTTP/1 connections so the next request restores
/// pre-TLS fingerprints / PROXY v2 TLVs without locking the stores.
struct KeepaliveReuseState {
    ja4: Option<Arc<pingap_core::Ja4Fingerprint>>,
    proxy_protocol_tlvs: Option<Arc<ProxyProtocolTlvs>>,
    tls_client_auth_policy_id: u128,
    requests_on_connection: u32,
}

/// Request counters for one [`Server`], isolated onto their own cache line
/// so per-request atomic increments/decrements do not false-share with
/// read-only server configuration fields.
#[repr(align(128))]
#[derive(Default)]
struct ServerCounters {
    /// Counter tracking total number of accepted connections since server start
    accepted: AtomicU64,
    /// Counter tracking number of currently active request processing operations
    processing: AtomicI32,
}

/// Hot-reloadable per-server runtime fields swapped atomically via [`ArcSwap`].
#[derive(Debug)]
pub struct ServerRuntime {
    /// Optional parser for customizing access log format and output
    pub log_parser: Option<Parser>,
    /// Which requests get a line in the access log; every one of them
    /// when there is none.
    pub log_filter: Option<AccessLogFilter>,
    /// The access log names no destination: its lines are events of the
    /// application log, handed to a task that writes them there.
    pub access_log_to_application: bool,
    /// HTML/JSON template used for rendering error responses, parsed once
    pub error_template: ErrorTemplate,
    /// Answer 421 Misdirected Request when a TLS request's Host would
    /// select a different certificate than the connection's SNI did.
    pub strict_sni: bool,
    /// Whether to enable server-timing header
    pub enable_server_timing: bool,
    /// Downstream read timeout
    pub downstream_read_timeout: Option<Duration>,
    /// Downstream write timeout
    pub downstream_write_timeout: Option<Duration>,
    /// Serve HTTP/1.1 pipelined requests sequentially on a keep-alive connection
    pub h1_pipelining: bool,
    /// Client IPs or CIDR ranges allowed before TLS/HTTP handling
    pub allow_ips: Option<IpRules>,
    /// Client IPs or CIDR ranges denied before TLS/HTTP handling
    pub deny_ips: Option<IpRules>,
    /// Minimum downstream send rate in bytes per second
    pub min_send_rate: Option<usize>,
    /// Maximum total time spent draining a downstream response
    pub total_drain_timeout: Option<Duration>,
    /// Maximum number of HTTP/1.x requests per downstream keep-alive connection
    pub keepalive_request_limit: Option<u32>,
    /// Whether JA4 TLS ClientHello fingerprinting is active on this server
    pub enabled_ja4: bool,
    /// Whether the `grpc-web` downstream bridge module is enabled
    pub enabled_grpc_web: bool,
    /// Pull-mode Prometheus scrape path when metrics are active without push mode
    #[cfg(feature = "tracing")]
    pub prometheus_pull_path: Option<String>,
    /// Push-mode Prometheus gateway target when URL metrics delivery is active
    #[cfg(feature = "tracing")]
    pub prometheus_push_target: Option<PushMetricsTarget>,
    /// Whether OpenTelemetry request tracing is active on this server
    #[cfg(feature = "tracing")]
    pub enabled_otel: bool,
}

#[cfg(feature = "tracing")]
fn parse_server_prometheus_metrics(
    raw: Option<&str>,
) -> Result<(Option<String>, Option<PushMetricsTarget>)> {
    let Some(trimmed) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok((None, None));
    };
    if is_prometheus_push_metrics(Some(trimmed)) {
        let target =
            parse_push_metrics_target(trimmed).map_err(|e| Error::Common {
                category: "prometheus".to_string(),
                message: e.to_string(),
            })?;
        return Ok((None, Some(target)));
    }
    Ok((Some(trimmed.to_string()), None))
}

fn parse_server_ip_rules(
    server_name: &str,
    label: &str,
    list: Option<&Vec<String>>,
) -> Result<Option<IpRules>> {
    let Some(list) = list.filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    IpRules::try_new(list).map(Some).map_err(|e| Error::Common {
        category: label.to_string(),
        message: format!("server({server_name}) {label}: {e}"),
    })
}

impl ServerRuntime {
    /// Returns whether `ip` is allowed by this server's deny/allow IP lists.
    #[inline]
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if let Some(deny) = &self.deny_ips
            && deny.is_match_addr(&ip)
        {
            return false;
        }
        if let Some(allow) = &self.allow_ips {
            return allow.is_match_addr(&ip);
        }
        true
    }

    /// Validates and builds a [`ServerRuntime`] snapshot from `conf`.
    pub fn try_from_conf(conf: &ServerConf) -> Result<Self> {
        let (access_log, access_log_path) =
            parse_access_log_directive(conf.access_log.as_ref());
        let log_parser =
            access_log.map(|access_log| Parser::from(access_log.as_str()));
        // The conditions are parameters of where the log goes to; one
        // that goes to the application log has no place to carry them.
        let log_filter = match &access_log_path {
            Some(target) => {
                let invalid = |message: String| Error::Common {
                    category: "access_log".to_string(),
                    message,
                };
                // The other parameters of the destination are read by
                // the task that writes the log, which a check of the
                // configuration does not start.
                check_access_log_target(target)
                    .map_err(|e| invalid(e.to_string()))?;
                AccessLogFilter::new(target)
                    .map_err(|e| invalid(e.to_string()))?
            },
            None => None,
        };
        #[cfg(feature = "tracing")]
        let enabled_otel = if let Some(otlp_exporter) = conf
            .otlp_exporter
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            pingap_otel::validate_endpoint(otlp_exporter).map_err(
                |message| Error::Common {
                    category: "otel".to_string(),
                    message,
                },
            )?;
            true
        } else {
            false
        };
        #[cfg(feature = "tracing")]
        let (prometheus_pull_path, prometheus_push_target) =
            parse_server_prometheus_metrics(
                conf.prometheus_metrics.as_deref(),
            )?;
        Ok(Self {
            log_parser,
            log_filter,
            access_log_to_application: access_log_path.is_none(),
            error_template: ErrorTemplate::new(&conf.error_template),
            strict_sni: conf.strict_sni,
            enable_server_timing: conf.enable_server_timing,
            downstream_read_timeout: conf.downstream_read_timeout,
            downstream_write_timeout: conf.downstream_write_timeout,
            h1_pipelining: conf.h1_pipelining,
            allow_ips: parse_server_ip_rules(
                &conf.name,
                "allow_ips",
                conf.allow_ips.as_ref(),
            )?,
            deny_ips: parse_server_ip_rules(
                &conf.name,
                "deny_ips",
                conf.deny_ips.as_ref(),
            )?,
            min_send_rate: conf.min_send_rate,
            total_drain_timeout: conf.total_drain_timeout,
            keepalive_request_limit: conf.keepalive_request_limit,
            enabled_ja4: conf.ja4,
            enabled_grpc_web: conf
                .modules
                .iter()
                .flatten()
                .any(|item| item == MODULE_GRPC_WEB),
            #[cfg(feature = "tracing")]
            prometheus_pull_path,
            #[cfg(feature = "tracing")]
            prometheus_push_target,
            #[cfg(feature = "tracing")]
            enabled_otel,
        })
    }
}

/// Returns whether `metrics` configures push-mode Prometheus delivery
/// (a URL containing `"://"` rather than a pull-mode HTTP path).
pub fn is_prometheus_push_metrics(metrics: Option<&str>) -> bool {
    metrics.map(str::trim).is_some_and(|v| v.contains("://"))
}

/// Returns whether changing `old` to `new` on `server.prometheus_metrics`
/// can hot-reload in place without restarting the process.
///
/// Both pull paths and push URLs hot-reload in place across any transition.
pub fn can_hot_reload_server_prometheus_metrics(
    _old: Option<&String>,
    _new: Option<&String>,
) -> bool {
    true
}

struct ServerReloadEntry {
    runtime: Arc<ArcSwap<ServerRuntime>>,
    access_logger: Arc<ArcSwap<ActiveAccessLogger>>,
    global_certificates: bool,
    tls: Arc<crate::ListenerTlsEntry>,
    #[cfg(feature = "tracing")]
    prometheus: Arc<OnceLock<Arc<Prometheus>>>,
    #[cfg(feature = "tracing")]
    prometheus_push: PrometheusPushHandle,
}

static SERVER_REGISTRY: LazyLock<
    parking_lot::RwLock<AHashMap<String, ServerReloadEntry>>,
> = LazyLock::new(|| parking_lot::RwLock::new(AHashMap::new()));

/// Returns whether changing `old_access_log` to `new_access_log` on server
/// `name` can be hot-reloaded in place without restarting the process.
pub fn can_hot_reload_server_access_log(
    _name: &str,
    _old_access_log: Option<&String>,
    _new_access_log: Option<&String>,
) -> bool {
    true
}

fn compile_server_client_auth(
    conf: &ServerConf,
) -> Result<Option<ClientAuthPolicy>> {
    if !conf.global_certificates {
        return Ok(None);
    }
    ClientAuthPolicy::from_listener(
        &conf.name,
        conf.tls_client_ca.as_deref(),
        conf.tls_client_auth_optional,
        conf.tls_client_crl.as_deref(),
    )
    .map(Some)
    .map_err(|e| Error::Common {
        category: "tls".to_string(),
        message: e.to_string(),
    })
}

/// Validates and builds a new [`ServerRuntime`] (plus listener mTLS policy when
/// `global_certificates` is enabled, live Prometheus pull/push config, and live
/// `otlp_exporter` tracer provider on `tracing` builds) from `conf`, swapping
/// them onto live server `name`.
///
/// Returns `Ok(true)` when a registered server's runtime was swapped, and
/// `Ok(false)` when no live server named `name` is currently registered.
pub fn try_reload_server_runtime(
    name: &str,
    conf: &ServerConf,
) -> Result<bool> {
    let new_runtime = ServerRuntime::try_from_conf(conf)?;
    let new_client_auth = compile_server_client_auth(conf)?;
    #[cfg(feature = "tracing")]
    let (prometheus_handle, prometheus_push_handle);
    let (runtime_handle, access_logger_handle, global_certificates, tls_handle) = {
        let registry = SERVER_REGISTRY.read();
        let Some(entry) = registry.get(name) else {
            return Ok(false);
        };
        #[cfg(feature = "tracing")]
        {
            prometheus_handle = entry.prometheus.clone();
            prometheus_push_handle = entry.prometheus_push.clone();
        }
        (
            entry.runtime.clone(),
            entry.access_logger.clone(),
            entry.global_certificates,
            entry.tls.clone(),
        )
    };
    let prepared_logger = crate::prepare_access_logger_reload(
        &access_logger_handle.load(),
        conf.access_log.as_ref(),
    )
    .map_err(|message| Error::Common {
        category: "access_log".to_string(),
        message,
    })?;
    #[cfg(feature = "tracing")]
    if (new_runtime.prometheus_pull_path.is_some()
        || new_runtime.prometheus_push_target.is_some())
        && prometheus_handle.get().is_none()
    {
        let p = new_prometheus(name).map_err(|e| Error::Common {
            category: "prometheus".to_string(),
            message: e.to_string(),
        })?;
        let _ = prometheus_handle.set(Arc::new(p));
    }
    #[cfg(feature = "tracing")]
    pingap_otel::reload_server_tracer(name, conf.otlp_exporter.as_deref())
        .map_err(|message| Error::Common {
            category: "otel".to_string(),
            message,
        })?;
    prepared_logger.apply(&access_logger_handle);
    #[cfg(feature = "tracing")]
    let next_push = new_runtime.prometheus_push_target.clone();
    runtime_handle.store(Arc::new(new_runtime));
    #[cfg(feature = "tracing")]
    prometheus_push_handle.update(next_push);
    if let Some(policy) = new_client_auth
        && global_certificates
    {
        let new_hash = pingap_config::listener_tls_files_hash(
            Some(true),
            conf.tls_client_ca.as_deref(),
            conf.tls_client_crl.as_deref(),
        );
        tls_handle.store_policy(policy, new_hash);
    }
    Ok(true)
}

/// Reloads listener client authentication CAs/CRLs for live registered HTTP
/// servers whose on-disk `tls_client_ca`/`tls_client_crl` file hashes changed.
pub fn try_reload_server_tls_files(
    servers: &std::collections::HashMap<String, pingap_config::ServerConf>,
) -> (Vec<String>, Vec<String>) {
    let mut updated = Vec::new();
    let mut errors = Vec::new();
    let mut names: Vec<&String> = servers.keys().collect();
    names.sort();
    for name in names {
        let Some(conf) = servers.get(name) else {
            continue;
        };
        if !conf.global_certificates.unwrap_or_default() {
            continue;
        }
        let Some(entry_tls) = SERVER_REGISTRY
            .read()
            .get(name.as_str())
            .filter(|e| e.global_certificates)
            .map(|e| Arc::clone(&e.tls))
        else {
            continue;
        };
        let optional = conf
            .tls_client_auth
            .as_deref()
            .is_some_and(|mode| mode.trim() == "optional");
        let owner = format!("server({name})");
        match entry_tls.reload_if_hash_changed(
            &owner,
            conf.tls_client_ca.as_deref(),
            optional,
            conf.tls_client_crl.as_deref(),
            conf.tls_files_hash(),
        ) {
            Ok(true) => updated.push(name.clone()),
            Ok(false) => {},
            Err(err) => errors.push(err),
        }
    }
    (updated, errors)
}

pub struct Server {
    /// Server name identifier used for logging and metrics
    name: String,

    /// Whether this instance serves admin endpoints and functionality
    admin: bool,

    /// Comma-separated list of listening addresses (e.g. "127.0.0.1:8080,127.0.0.1:8081")
    addr: String,

    /// Isolated per-server request counters
    counters: ServerCounters,

    /// Hot-reloadable runtime fields swapped via `try_reload_server_runtime`
    runtime: Arc<ArcSwap<ServerRuntime>>,

    /// Number of worker threads for request processing. None uses default.
    threads: Option<usize>,

    /// OpenSSL cipher list string for TLS connections
    tls_cipher_list: Option<String>,

    /// TLS 1.3 cipher suites configuration
    tls_ciphersuites: Option<String>,

    /// Minimum TLS protocol version to accept (e.g. "TLSv1.2")
    tls_min_version: Option<String>,

    /// Maximum TLS protocol version to accept
    tls_max_version: Option<String>,

    /// The CA that clients' certificates are verified against, `None`
    /// when clients are not asked for one.
    tls_client_ca: Option<String>,

    /// Whether a client without a certificate is let in all the same.
    tls_client_auth_optional: bool,

    /// PEM path or inline CRL checked against client certificates.
    tls_client_crl: Option<String>,

    /// Live listener client authentication policy swapped on hot/file reload.
    listener_client_auth: ListenerClientAuth,

    /// Whether HTTP/2 protocol is enabled
    enabled_h2: bool,
    /// Downstream HTTP/2 SETTINGS overrides, None = pingora's bounded defaults
    h2_max_concurrent_streams: Option<u32>,
    h2_max_header_list_size: Option<u32>,
    h2_initial_window_size: Option<u32>,
    h2_initial_connection_window_size: Option<u32>,
    /// Idle timeout for downstream HTTP/2 connections
    h2_idle_timeout: Option<Duration>,

    /// Whether Let's Encrypt certificate automation is enabled
    lets_encrypt_enabled: bool,

    /// Whether to use global certificate store for TLS
    global_certificates: bool,

    /// The JA4 fingerprints of this server's open TLS connections, filled
    /// before each handshake when `global_certificates` is enabled; `None`
    /// on plain HTTP servers.
    ja4: Option<Arc<Ja4Store>>,

    /// Whether the listeners read the PROXY protocol header of a
    /// trusted proxy for the address of the client.
    proxy_protocol: bool,

    /// Decoded inbound PROXY protocol v2 TLVs keyed by connection digest.
    proxy_protocol_tlvs: Option<Arc<ProxyProtocolTlvStore>>,

    /// TCP socket configuration options (keepalive, TCP fastopen etc)
    tcp_socket_options: Option<TcpSocketOptions>,

    /// Prometheus metrics registry when metrics collection is enabled
    #[cfg(feature = "tracing")]
    prometheus: Arc<OnceLock<Arc<Prometheus>>>,

    /// Shared handle updating push-mode Prometheus targets on hot reload
    #[cfg(feature = "tracing")]
    prometheus_push: PrometheusPushHandle,

    // server locations
    server_locations_provider: Arc<dyn ServerLocationsProvider>,
    cached_route: ArcSwap<CachedServerRoute>,
    // plugin loader
    plugin_provider: Arc<dyn PluginProvider>,

    // locations
    location_provider: Arc<dyn LocationProvider>,

    // upstreams
    upstream_provider: Arc<dyn UpstreamProvider>,

    // certificates
    certificate_provider: Arc<dyn CertificateProvider>,

    // config manager
    config_manager: Arc<ConfigManager>,

    // live swappable access logger
    access_logger: Arc<ArcSwap<ActiveAccessLogger>>,
}

pub struct ServerServices {
    /// The listening service of the server, for
    /// `pingora::server::Server::add_boxed_service`. Boxed because it is
    /// one of two kinds: the HTTP application as pingora makes it, or,
    /// for a listener without TLS that reads the PROXY protocol, that
    /// application behind the reader of the header.
    pub lb: Box<dyn ServiceWithDependents>,
}

/// What the listeners of a server are made of.
struct ListenerParams {
    name: String,
    addr: String,
    threads: Option<usize>,
    tcp_socket_options: Option<TcpSocketOptions>,
    dynamic_cert: Option<GlobalCertificate>,
    tls: TlsSettingParams,
    ja4: Option<Arc<Ja4Store>>,
    ja4_enabled: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    proxy_protocol: bool,
    proxy_protocol_tlvs: Option<Arc<ProxyProtocolTlvStore>>,
    ip_checker: Option<IpAllowCheck>,
}

impl ListenerParams {
    /// Gives `lb` its threads, what it does with a connection before
    /// the TLS handshake, and an endpoint for each address.
    fn add_to<A>(
        self,
        lb: &mut Service<A>,
        conf: &Arc<configuration::ServerConf>,
    ) -> Result<()> {
        let Self {
            name,
            addr,
            threads,
            tcp_socket_options,
            dynamic_cert,
            tls,
            ja4,
            ja4_enabled,
            proxy_protocol,
            proxy_protocol_tlvs,
            ip_checker,
        } = self;
        let is_tls = dynamic_cert.is_some();
        lb.threads = threads;
        // pingora has one hook ahead of the handshake, in code its TLS
        // backends share, and it only ever runs on TLS listeners: the
        // PROXY protocol header of a listener without TLS is read by
        // `ProxyProtocolApp`, and config validation rejects `ja4` without
        // TLS. On TLS listeners we attach `PreTls` unconditionally so
        // pre-TLS IP allow/deny rules (including hot-reloaded rules) always
        // run before ClientHello/ServerHello.
        if ja4.is_some() && !is_tls {
            warn!(
                target: LOG_TARGET,
                name,
                "ja4 needs a TLS listener, not collecting it"
            );
        }
        if is_tls {
            lb.endpoints().set_pre_tls_callback(Arc::new(PreTls {
                proxy_protocol,
                tlvs: proxy_protocol_tlvs,
                ip_checker,
                ja4: ja4.map(Ja4Collector::new),
                ja4_enabled,
            }));
        }
        // support listen multi address
        let addrs = addr.split(',').map(str::trim).filter(|a| !a.is_empty());
        for addr in addrs {
            Self::add_endpoint(
                lb,
                conf,
                addr,
                dynamic_cert.as_ref(),
                &tls,
                tcp_socket_options.as_ref(),
            )?;
        }
        Ok(())
    }

    fn add_endpoint<A>(
        lb: &mut Service<A>,
        conf: &Arc<configuration::ServerConf>,
        addr: &str,
        dynamic_cert: Option<&GlobalCertificate>,
        tls: &TlsSettingParams,
        tcp_socket_options: Option<&TcpSocketOptions>,
    ) -> Result<()> {
        match pingap_core::unix_socket_path(addr) {
            Ok(Some(path)) => {
                Self::add_unix_endpoint(lb, conf, path, dynamic_cert, tls)
            },
            Ok(None) => Self::add_tcp_endpoint(
                lb,
                conf,
                addr,
                dynamic_cert,
                tls,
                tcp_socket_options,
            ),
            Err(message) => Err(Error::Common {
                category: "listen".to_string(),
                message,
            }),
        }
    }

    /// TCP options stay off a unix socket: pingora panics when they are
    /// set on one. TLS uses the same certificate as the TCP addresses.
    #[cfg(unix)]
    fn add_unix_endpoint<A>(
        lb: &mut Service<A>,
        conf: &Arc<configuration::ServerConf>,
        path: &str,
        dynamic_cert: Option<&GlobalCertificate>,
        tls: &TlsSettingParams,
    ) -> Result<()> {
        let mut endpoint = ListenerConfig::uds(path);
        if let Some(dynamic_cert) = dynamic_cert {
            let mut tls_settings =
                dynamic_cert.new_tls_settings(tls).map_err(|e| {
                    Error::Common {
                        category: "tls".to_string(),
                        message: e.to_string(),
                    }
                })?;
            // Handshakes move to the dedicated pools when
            // `basic.downstream_tls_offload_*` asks for them. pingora
            // applies this per listener because every listener owns its
            // TlsSettings, and leaves it off while the pair is unset.
            tls_settings.set_offload_threadpool_from_server_conf(conf);
            endpoint = endpoint.tls(tls_settings);
        }
        lb.add_listener(endpoint);
        Ok(())
    }

    #[cfg(not(unix))]
    fn add_unix_endpoint<A>(
        _lb: &mut Service<A>,
        _conf: &Arc<configuration::ServerConf>,
        _path: &str,
        _dynamic_cert: Option<&GlobalCertificate>,
        _tls: &TlsSettingParams,
    ) -> Result<()> {
        Err(Error::Common {
            category: "listen".to_string(),
            message: "unix sockets are not available on this build".to_string(),
        })
    }

    fn add_tcp_endpoint<A>(
        lb: &mut Service<A>,
        conf: &Arc<configuration::ServerConf>,
        addr: &str,
        dynamic_cert: Option<&GlobalCertificate>,
        tls: &TlsSettingParams,
        tcp_socket_options: Option<&TcpSocketOptions>,
    ) -> Result<()> {
        if let Some(dynamic_cert) = dynamic_cert {
            let mut tls_settings =
                dynamic_cert.new_tls_settings(tls).map_err(|e| {
                    Error::Common {
                        category: "tls".to_string(),
                        message: e.to_string(),
                    }
                })?;
            // Handshakes move to the dedicated pools when
            // `basic.downstream_tls_offload_*` asks for them. pingora
            // applies this per listener because every listener owns its
            // TlsSettings, and leaves it off while the pair is unset.
            tls_settings.set_offload_threadpool_from_server_conf(conf);
            lb.add_tls_with_settings(
                addr,
                tcp_socket_options.cloned(),
                tls_settings,
            );
        } else if let Some(opt) = tcp_socket_options {
            lb.add_tcp_with_settings(addr, opt.clone());
        } else {
            lb.add_tcp(addr);
        }
        Ok(())
    }
}

#[inline]
fn request_method_retryable(session: &Session, ctx: &Ctx) -> bool {
    session.req_header().method.is_idempotent()
        || (ctx
            .upstream
            .location_instance
            .as_deref()
            .is_some_and(LocationInstance::retry_non_idempotent)
            && !session.as_ref().retry_buffer_truncated()
            && session.response_written().is_none())
}

#[inline]
fn within_retry_window(ctx: &Ctx) -> bool {
    ctx.upstream
        .max_retry_window
        .is_none_or(|w| ctx.timing.created_at.elapsed() <= w)
}

/// Whether an upstream HTTP response `status` should trigger a retry on
/// another backend under `retry_status_codes`.
fn should_retry_upstream_status(
    session: &Session,
    ctx: &Ctx,
    status: StatusCode,
) -> bool {
    session.subrequest_ctx.is_none()
        && session.response_written().is_none()
        && !ctx.upstream.fallback
        && request_method_retryable(session, ctx)
        && !session.as_ref().retry_buffer_truncated()
        && ctx
            .upstream
            .location_instance
            .as_ref()
            .is_some_and(|loc| loc.should_retry_status(status.as_u16()))
        && within_retry_window(ctx)
        && ctx.upstream.retries < ctx.upstream.max_retries.unwrap_or(1)
}

/// Whether an upstream HTTP response `status` matching `retry_status_codes`
/// should fail over once to `fallback_upstream` when primary retries are
/// exhausted (`LocationConf::fallback_on_status`).
fn should_fallback_on_status(
    session: &Session,
    ctx: &Ctx,
    status: StatusCode,
) -> bool {
    let Some(location) = ctx.upstream.location_instance.as_deref() else {
        return false;
    };
    location.fallback_on_status()
        && !ctx.upstream.fallback
        && !location.fallback_upstream().is_empty()
        && session.subrequest_ctx.is_none()
        && session.response_written().is_none()
        && request_method_retryable(session, ctx)
        && !session.as_ref().retry_buffer_truncated()
        && location.should_retry_status(status.as_u16())
        && within_retry_window(ctx)
}

fn is_pre_header_fallback_error(
    e: &pingora::Error,
    session: &Session,
    ctx: &Ctx,
    retrying_status: bool,
) -> bool {
    if session.subrequest_ctx.is_some()
        || session.response_written().is_some()
        || session.as_ref().retry_buffer_truncated()
    {
        return false;
    }
    if retrying_status {
        return true;
    }
    e.esource() == &pingora::ErrorSource::Upstream
        && ctx.upstream.status.is_none()
        && (matches!(
            e.etype(),
            pingora::ErrorType::ReadTimedout
                | pingora::ErrorType::WriteTimedout
                | pingora::ErrorType::ConnectionClosed
                | pingora::ErrorType::ReadError
                | pingora::ErrorType::WriteError
                | pingora::ErrorType::H2Error
                | pingora::ErrorType::InvalidH2
        ) || *e.etype()
            == pingora::protocols::http::v2::client::PING_TIMEDOUT)
}

fn should_fallback_in_error_while_proxy(
    e: &pingora::Error,
    session: &Session,
    ctx: &Ctx,
    stale_connection: bool,
    retrying_status: bool,
) -> bool {
    if stale_connection || ctx.upstream.fallback || !within_retry_window(ctx) {
        return false;
    }
    let Some(location) = ctx.upstream.location_instance.as_deref() else {
        return false;
    };
    if !location.fallback_on_status()
        || location.fallback_upstream().is_empty()
        || !request_method_retryable(session, ctx)
    {
        return false;
    }
    is_pre_header_fallback_error(e, session, ctx, retrying_status)
}

fn apply_upstream_host_override(
    upstream: Option<&dyn UpstreamInstance>,
    upstream_request: &mut RequestHeader,
) -> pingora::Result<()> {
    let Some(host_header) = upstream.and_then(UpstreamInstance::host_header)
    else {
        return Ok(());
    };
    upstream_request
        .insert_header(http::header::HOST, host_header.clone())
        .map_err(|e| new_internal_error(500, e))?;
    if upstream_request.uri.authority().is_some()
        && upstream_request.raw_path_is_utf8()
    {
        let authority =
            match upstream.and_then(UpstreamInstance::host_authority) {
                Some(authority) => authority.clone(),
                None => http::uri::Authority::try_from(host_header.as_bytes())
                    .map_err(|e| new_internal_error(500, e))?,
            };
        let mut parts = upstream_request.uri.clone().into_parts();
        parts.authority = Some(authority);
        let uri = http::Uri::from_parts(parts)
            .map_err(|e| new_internal_error(500, e))?;
        upstream_request.set_uri(uri);
    }
    Ok(())
}

/// Evaluates all [`pingap_core::UpstreamAttemptHook`]s against `status` (even
/// on a final attempt or truncated body so cooldown still records), returning
/// whether the proxy may retry with a fresh credential.
fn should_retry_credential(
    session: &Session,
    ctx: &mut Ctx,
    status: StatusCode,
) -> bool {
    let mut wants_retry = false;
    if let Some(hooks) = ctx
        .features
        .as_mut()
        .and_then(|f| f.upstream_attempt_hooks.as_mut())
    {
        let upstream_name = ctx.upstream.name.as_ref();
        for hook in hooks.iter_mut() {
            if hook.on_upstream_status(upstream_name, status)
                == pingap_core::UpstreamAttemptAction::RetryWithFreshCredential
            {
                wants_retry = true;
            }
        }
    }
    wants_retry
        && session.subrequest_ctx.is_none()
        && session.response_written().is_none()
        && !session.as_ref().retry_buffer_truncated()
        && ctx
            .upstream
            .max_retry_window
            .is_none_or(|w| ctx.timing.created_at.elapsed() <= w)
        && ctx.upstream.retries < ctx.upstream.max_retries.unwrap_or(1)
}

/// Returns an upstream HTTP status error (without retry) when a non-`5xx`
/// response should be replaced by a cached stale entry under `use_stale`.
fn stale_error_for_non_5xx(
    session: &Session,
    ctx: &Ctx,
    status: StatusCode,
) -> Option<pingora::BError> {
    if status.is_server_error()
        || !session.cache.enabled()
        || !session.cache.can_serve_stale_error()
        || session.response_written().is_some()
    {
        return None;
    }
    let allows = ctx
        .cache
        .as_ref()
        .and_then(|c| c.use_stale)
        .is_some_and(|u| u.allows_status(status.as_u16()));
    allows.then(|| {
        pingora::Error::create(
            pingora::ErrorType::HTTPStatus(status.as_u16()),
            pingora::ErrorSource::Upstream,
            None,
            None,
        )
    })
}

/// Whether an origin response's `Vary` names `*`, checked without building
/// the lowercased name list.
pub(crate) fn has_vary_star(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|name| name.trim() == "*")
}

/// The header names an origin response lists in `Vary`, trimmed and
/// lowercased.
fn vary_header_names(
    headers: &http::HeaderMap,
) -> impl Iterator<Item = String> + '_ {
    headers
        .get_all(http::header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
}

/// Builds pingora's variance key for `req` from the response's `Vary`
/// header: one entry per named request header (an absent header counts as
/// empty), restricted to `allowed` when the cache plugin configured a list.
/// `None` when nothing varies, which keeps the single-slot behaviour.
fn cache_variance(
    headers: &http::HeaderMap,
    req: &RequestHeader,
    allowed: Option<&[String]>,
) -> Option<HashBinary> {
    let mut names: smallvec::SmallVec<[String; 4]> = vary_header_names(headers)
        .filter(|name| {
            allowed.is_none_or(|allowed| allowed.iter().any(|a| a == name))
        })
        .collect();
    names.sort();
    names.dedup();
    let mut builder = VarianceBuilder::new();
    for name in names.iter() {
        let value = req
            .headers
            .get(name.as_str())
            .map_or(&[][..], |value| value.as_bytes());
        builder.add_value(name, value);
    }
    builder.finalize()
}

/// Error response headers for the statuses pingap raises itself, built
/// once; any other status is generated on demand the way pingora does it.
static ERROR_RESPONSES: LazyLock<AHashMap<u16, ResponseHeader>> =
    LazyLock::new(|| {
        [400, 404, 408, 413, 421, 429, 500, 502, 503, 504]
            .into_iter()
            .map(|code| (code, error_resp::gen_error_response(code)))
            .collect()
    });

/// The bare response header (status, server, date placeholder, cache
/// control) for an error status, cloned from a prebuilt one when there is
/// one.
pub fn error_response_header(code: u16) -> ResponseHeader {
    ERROR_RESPONSES
        .get(&code)
        .cloned()
        .unwrap_or_else(|| error_resp::gen_error_response(code))
}

/// The status to answer a proxy failure with, and whether the client is
/// gone, so that nothing can be sent to it.
///
/// pingora's own default writes nothing for a downstream read error, write
/// error or closed connection; a write that timed out is treated the same
/// here, since another write would only wait it out again. The `499` is
/// nginx's code for a client that went away, kept for the access log and
/// the metrics. A downstream read timeout is the client failing to send
/// its request or body in time, which is `408` (it used to fall through to
/// `500`).
fn classify_proxy_error(e: &pingora::Error) -> (u16, bool) {
    use pingora::ErrorType::*;
    match e.etype() {
        HTTPStatus(code) => (*code, false),
        // spellchecker:off
        _ => {
            match e.esource() {
                // An upstream that did not answer in time is a 504, one
                // that failed any other way a 502: they are different
                // things to be woken up for, and used to be one status.
                pingora::ErrorSource::Upstream => match e.etype() {
                    ConnectTimedout | ReadTimedout | WriteTimedout
                    | TLSHandshakeTimedout => (504, false),
                    t if *t
                        == pingora::protocols::http::v2::client::PING_TIMEDOUT =>
                    {
                        (504, false)
                    },
                    _ => (502, false),
                },
                pingora::ErrorSource::Downstream => match e.etype() {
                    // `H2Error` is what a write to a stream the client
                    // has reset comes back with: over HTTP/2 that is the
                    // client going away, where over HTTP/1.1 it is a
                    // write error. It was a `500` at error level for
                    // every download a browser cancelled.
                    ConnectionClosed | ReadError | WriteError
                    | WriteTimedout | H2Error => (499, true),
                    ReadTimedout | ConnectTimedout => (408, false),
                    // The request itself is malformed - e.g. `Connection`
                    // nominating Host, which the upstream request policy
                    // rejects. pingora's own default answers 400 here; 500
                    // would file a client mistake under server errors.
                    InvalidHTTPHeader => (400, false),
                    _ => (500, false),
                },
                pingora::ErrorSource::Internal
                | pingora::ErrorSource::Unset => (500, false),
            }
        },
        // spellchecker:on
    }
}

/// What the error page tells the client about a failure answered with
/// `code`.
///
/// A 4xx that pingap or a plugin raised carries a message written for the
/// client: which route did not match, which limit was exceeded. Every other
/// error describes the inside of the deployment - an upstream's address, a
/// file path, a pingora error chain - so the page only names the status,
/// and the error itself stays in the log line `fail_to_proxy` writes.
fn client_error_message(e: &pingora::Error, code: u16) -> &str {
    let is_status = |e: &pingora::Error| {
        matches!(e.etype(), pingora::ErrorType::HTTPStatus(_))
    };
    if (400..500).contains(&code) && is_status(e) {
        // The error as it was raised. One of a request that is being
        // proxied comes wrapped (`error_while_proxy`) in an error of the
        // same type whose context names the peer: that one is for the
        // log, and showed the address of the upstream on the page.
        let mut raised = e;
        while let Some(cause) = raised
            .cause
            .as_ref()
            .and_then(|cause| cause.downcast_ref::<pingora::BError>())
            && is_status(cause)
        {
            raised = cause;
        }
        if let Some(context) = &raised.context {
            return context.as_str();
        }
    }
    StatusCode::from_u16(code)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("Unknown Error")
}

#[derive(Clone)]
pub struct AppContext {
    pub logger: Option<Sender<BytesMut>>,
    pub config_manager: Arc<ConfigManager>,
    pub server_locations_provider: Arc<dyn ServerLocationsProvider>,
    pub location_provider: Arc<dyn LocationProvider>,
    pub upstream_provider: Arc<dyn UpstreamProvider>,
    pub plugin_provider: Arc<dyn PluginProvider>,
    pub certificate_provider: Arc<dyn CertificateProvider>,
}

impl Server {
    /// Creates a new HTTP proxy server instance with the given configuration.
    /// Initializes all server components including:
    /// - TCP socket options
    /// - TLS settings
    /// - Prometheus metrics (if enabled)
    /// - Threading configuration
    pub fn new(conf: &ServerConf, ctx: AppContext) -> Result<Self> {
        debug!(target: LOG_TARGET, config = conf.to_string(), "new server");
        let access_logger = Arc::new(ArcSwap::from_pointee(
            ActiveAccessLogger::from_conf(conf.access_log.as_ref(), ctx.logger),
        ));
        let runtime_snapshot = ServerRuntime::try_from_conf(conf)?;
        #[cfg(feature = "tracing")]
        let prometheus = {
            let cell = Arc::new(OnceLock::new());
            if runtime_snapshot.prometheus_pull_path.is_some()
                || runtime_snapshot.prometheus_push_target.is_some()
            {
                let p =
                    new_prometheus(&conf.name).map_err(|e| Error::Common {
                        category: "prometheus".to_string(),
                        message: e.to_string(),
                    })?;
                let _ = cell.set(Arc::new(p));
            }
            cell
        };
        #[cfg(feature = "tracing")]
        let prometheus_push = PrometheusPushHandle::new(
            runtime_snapshot.prometheus_push_target.clone(),
        );
        let runtime = Arc::new(ArcSwap::from_pointee(runtime_snapshot));
        let tcp_socket_options = if conf.tcp_fastopen.is_some()
            || conf.tcp_keepalive.is_some()
            || conf.reuse_port.is_some()
        {
            let mut opts = TcpSocketOptions::default();
            opts.tcp_fastopen = conf.tcp_fastopen;
            opts.tcp_keepalive.clone_from(&conf.tcp_keepalive);
            opts.so_reuseport = conf.reuse_port;
            Some(opts)
        } else {
            None
        };
        let listener_client_auth = match compile_server_client_auth(conf)? {
            Some(policy) => ListenerClientAuth::new(policy),
            None => ListenerClientAuth::disabled(),
        };
        let s = Server {
            name: conf.name.clone(),
            admin: conf.admin,
            counters: ServerCounters::default(),
            addr: conf.addr.clone(),
            runtime,
            tls_cipher_list: conf.tls_cipher_list.clone(),
            tls_ciphersuites: conf.tls_ciphersuites.clone(),
            tls_min_version: conf.tls_min_version.clone(),
            tls_max_version: conf.tls_max_version.clone(),
            tls_client_ca: conf.tls_client_ca.clone(),
            tls_client_auth_optional: conf.tls_client_auth_optional,
            tls_client_crl: conf.tls_client_crl.clone(),
            listener_client_auth,
            threads: conf.threads,
            lets_encrypt_enabled: false,
            global_certificates: conf.global_certificates,
            ja4: conf
                .global_certificates
                .then(|| Arc::new(Ja4Store::default())),
            proxy_protocol: conf.proxy_protocol,
            proxy_protocol_tlvs: conf
                .proxy_protocol
                .then(|| Arc::new(ProxyProtocolTlvStore::default())),
            enabled_h2: conf.enabled_h2,
            h2_max_concurrent_streams: conf.h2_max_concurrent_streams,
            h2_max_header_list_size: conf.h2_max_header_list_size,
            h2_initial_window_size: conf.h2_initial_window_size,
            h2_initial_connection_window_size: conf
                .h2_initial_connection_window_size,
            h2_idle_timeout: conf.h2_idle_timeout,
            tcp_socket_options,
            #[cfg(feature = "tracing")]
            prometheus,
            #[cfg(feature = "tracing")]
            prometheus_push,
            server_locations_provider: ctx.server_locations_provider,
            cached_route: ArcSwap::from_pointee(CachedServerRoute::default()),
            location_provider: ctx.location_provider,
            upstream_provider: ctx.upstream_provider,
            plugin_provider: ctx.plugin_provider,
            certificate_provider: ctx.certificate_provider,
            access_logger,
            config_manager: ctx.config_manager,
        };
        Ok(s)
    }
    /// Downstream HTTP/2 SETTINGS for this listener. `None` when nothing is
    /// configured, so pingora's bounded defaults apply untouched. Otherwise
    /// start from those same defaults - `H2Options::default()` is the bare h2
    /// builder, with no stream cap and a 16 MiB header list, which would undo
    /// the memory-exhaustion mitigation - and override only what is set.
    fn new_h2_options(&self) -> Option<H2Options> {
        if self.h2_max_concurrent_streams.is_none()
            && self.h2_max_header_list_size.is_none()
            && self.h2_initial_window_size.is_none()
            && self.h2_initial_connection_window_size.is_none()
        {
            return None;
        }
        let mut options = default_h2_options();
        if let Some(value) = self.h2_max_concurrent_streams {
            options.max_concurrent_streams(value);
        }
        if let Some(value) = self.h2_max_header_list_size {
            options.max_header_list_size(value);
        }
        if let Some(value) = self.h2_initial_window_size {
            options.initial_window_size(value);
        }
        if let Some(value) = self.h2_initial_connection_window_size {
            options.initial_connection_window_size(value);
        }
        Some(options)
    }
    fn http_server_options(&self, is_tls: bool) -> HttpServerOptions {
        let mut options = HttpServerOptions::default();
        // use h2c if not tls and enable http2
        options.h2c = !is_tls && self.enabled_h2;
        options.h2_idle_timeout = self.h2_idle_timeout;
        // pingora's keepalive_request_limit is passed to
        // set_keepalive_reuses_remaining (reuses *after* the first request).
        options.keepalive_request_limit = self
            .runtime
            .load()
            .keepalive_request_limit
            .map(|n| n.saturating_sub(1));
        options
    }
    /// Lets this server answer ACME http-01 challenges at
    /// `/.well-known/acme-challenge`: for a server on port 80, where a CA
    /// comes for them. Whether a request to that path is a challenge of
    /// this proxy is decided when it arrives, by the certificates of the
    /// configuration that is running then.
    pub fn enable_lets_encrypt(&mut self) {
        self.lets_encrypt_enabled = true;
    }
    /// Builds the dynamic per-server Prometheus push service. Registered for
    /// every server under `tracing` so push URLs can be activated, retargeted,
    /// or stopped on hot reload without restarting.
    #[cfg(feature = "tracing")]
    pub fn prometheus_push_service(&self) -> PrometheusPushService {
        PrometheusPushService::new(
            self.name.clone(),
            self.prometheus.clone(),
            self.prometheus_push.clone(),
        )
    }

    /// Starts the server and sets up TCP/TLS listening endpoints.
    /// - Configures listeners for each address
    /// - Sets up TLS if enabled
    /// - Initializes HTTP/2 support
    /// - Configures thread pool
    pub fn run(
        self,
        conf: Arc<configuration::ServerConf>,
    ) -> Result<ServerServices> {
        let name = self.name.clone();
        let initial_files_hash = pingap_config::listener_tls_files_hash(
            Some(self.global_certificates),
            self.tls_client_ca.as_deref(),
            self.tls_client_crl.as_deref(),
        );
        let entry = ServerReloadEntry {
            runtime: self.runtime.clone(),
            access_logger: self.access_logger.clone(),
            global_certificates: self.global_certificates,
            tls: Arc::new(crate::ListenerTlsEntry::new(
                self.listener_client_auth.clone(),
                initial_files_hash,
            )),
            #[cfg(feature = "tracing")]
            prometheus: self.prometheus.clone(),
            #[cfg(feature = "tracing")]
            prometheus_push: self.prometheus_push.clone(),
        };
        let services = self.build(conf, true)?;
        SERVER_REGISTRY.write().insert(name, entry);
        Ok(services)
    }
    /// Builds what [`Server::run`] builds and drops it, for a check of the
    /// configuration: the TLS settings of each listener are made, which is
    /// where a cipher list or a protocol version that the TLS library does
    /// not take is found. Nothing is bound: a listener opens its socket
    /// when its service is started, and this one never is.
    pub fn check(self, conf: Arc<configuration::ServerConf>) -> Result<()> {
        self.build(conf, false).map(|_| ())
    }
    fn build(
        self,
        conf: Arc<configuration::ServerConf>,
        announce: bool,
    ) -> Result<ServerServices> {
        let addr = self.addr.clone();
        let tcp_socket_options = self.tcp_socket_options.clone();

        let name = self.name.clone();
        let mut dynamic_cert = None;
        // tls
        if self.global_certificates {
            dynamic_cert = Some(
                GlobalCertificate::new(self.certificate_provider.clone())
                    .with_listener_auth(self.listener_client_auth.clone()),
            );
        }

        let is_tls = dynamic_cert.is_some();

        let enabled_h2 = self.enabled_h2;
        let threads = if let Some(threads) = self.threads {
            // use cpus when set threads:0
            let value = if threads == 0 {
                num_cpus::get()
            } else {
                threads
            };
            Some(value)
        } else {
            None
        };

        if announce {
            info!(
                target: LOG_TARGET,
                name,
                addr,
                threads,
                is_tls,
                h2 = enabled_h2,
                tcp_socket_options = format!("{:?}", tcp_socket_options),
                "server is listening"
            );
        }
        let h2_options = self.new_h2_options();
        let http_server_options = self.http_server_options(is_tls);
        let runtime_for_acl = self.runtime.clone();
        let ip_checker: IpAllowCheck =
            Arc::new(move |ip| runtime_for_acl.load().is_ip_allowed(ip));
        let runtime_for_ja4 = self.runtime.clone();
        let listeners = ListenerParams {
            name: name.clone(),
            addr,
            threads,
            tcp_socket_options,
            dynamic_cert,
            tls: TlsSettingParams {
                server_name: name,
                enabled_h2,
                cipher_list: self.tls_cipher_list.clone(),
                cipher_suites: self.tls_ciphersuites.clone(),
                tls_min_version: self.tls_min_version.clone(),
                tls_max_version: self.tls_max_version.clone(),
                client_ca: self.tls_client_ca.clone(),
                client_crl: self.tls_client_crl.clone(),
                client_auth_optional: self.tls_client_auth_optional,
            },
            ja4: self.ja4.clone(),
            ja4_enabled: Some(Arc::new(move || {
                runtime_for_ja4.load().enabled_ja4
            })),
            proxy_protocol: self.proxy_protocol,
            proxy_protocol_tlvs: self.proxy_protocol_tlvs.clone(),
            ip_checker: Some(ip_checker.clone()),
        };
        const SERVICE_NAME: &str = "Pingora HTTP Proxy Service";
        // A listener without TLS that reads the PROXY protocol: pingora
        // has no place for that ahead of its HTTP application, so the
        // application is made here and put behind the reader of the
        // header. What its builder would add is not there this way, which
        // is the report of how long evicted upstream connections had been
        // idle (see below).
        if self.proxy_protocol && !is_tls {
            let proxy_protocol_tlvs = self.proxy_protocol_tlvs.clone();
            let mut http_logic = http_proxy(&conf, self);
            http_logic.server_options = Some(http_server_options);
            http_logic.h2_options = h2_options;
            let app = ProxyProtocolApp::new(http_logic)
                .with_tlvs(proxy_protocol_tlvs)
                .with_ip_checker(Some(ip_checker));
            let mut lb = Service::new(SERVICE_NAME.to_string(), app);
            listeners.add_to(&mut lb, &conf)?;
            return Ok(ServerServices { lb: Box::new(lb) });
        }
        #[cfg(feature = "tracing")]
        let pool_observer = self.prometheus.clone();
        #[cfg(feature = "tracing")]
        let pool_runtime = self.runtime.clone();
        let builder = ProxyServiceBuilder::new(&conf, self).name(SERVICE_NAME);
        // With metrics enabled, pingora reports every keep-alive pool
        // eviction together with how long the evicted upstream connection
        // had been idle; feed that into this server's registry.
        #[cfg(feature = "tracing")]
        let builder = {
            let mut options = ConnectorOptions::from_server_conf(&conf);
            options.keepalive_pool_callback = Some(Arc::new(move |idle| {
                let rt = pool_runtime.load();
                if (rt.prometheus_push_target.is_some()
                    || rt.prometheus_pull_path.is_some())
                    && let Some(prometheus) = pool_observer.get()
                {
                    prometheus.observe_upstream_pool_eviction(idle);
                }
            }));
            builder.client_options(options)
        };
        let mut lb = builder.build();
        if let Some(http_logic) = lb.app_logic_mut() {
            http_logic.server_options = Some(http_server_options);
            // Applies to every h2 handshake this listener performs, TLS/ALPN
            // and h2c alike. None keeps pingora's bounded defaults.
            http_logic.h2_options = h2_options;
        }
        listeners.add_to(&mut lb, &conf)?;
        Ok(ServerServices { lb: Box::new(lb) })
    }
    /// Handles requests to the admin interface.
    /// Processes admin-specific plugins and returns response if handled.
    async fn serve_admin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<bool> {
        if let Some(plugin) = self.plugin_provider.get("pingap:admin") {
            // An error is the admin's answer as well.
            ctx.state.admin = true;
            let result = plugin
                .handle_request(PluginStep::Request, session, ctx)
                .await?;
            if let RequestPluginResult::Respond(resp) = result {
                // ignore status >= 900 (e.g. streaming SSE handlers writing
                // directly to `session`)
                if resp.status.as_u16() < 900 {
                    ctx.state.status = Some(resp.status);
                    resp.send(session).await?;
                }
                return Ok(true);
            }
            ctx.state.admin = false;
        }
        Ok(false)
    }
    #[cfg(test)]
    #[inline]
    fn initialize_context(&self, session: &mut Session, ctx: &mut Ctx) {
        let runtime = self.runtime.load();
        self.initialize_context_with(&runtime, session, ctx);
    }

    #[inline]
    fn initialize_context_with(
        &self,
        runtime: &ServerRuntime,
        session: &mut Session,
        ctx: &mut Ctx,
    ) {
        session.set_read_timeout(runtime.downstream_read_timeout);
        session.set_write_timeout(runtime.downstream_write_timeout);
        session.as_mut().set_min_send_rate(runtime.min_send_rate);
        session
            .as_mut()
            .set_total_drain_timeout(runtime.total_drain_timeout);
        if !runtime.enabled_ja4 {
            ctx.conn.ja4 = None;
        }
        if ctx.conn.requests_on_connection == 0 {
            ctx.conn.requests_on_connection = 1;
        }
        if !session.is_http2() {
            let reuses_remaining =
                runtime.keepalive_request_limit.map(|limit| {
                    limit.saturating_sub(ctx.conn.requests_on_connection)
                });
            session
                .as_downstream_mut()
                .set_keepalive_reuses_remaining(reuses_remaining);
        }

        if let Some(stream) = session.stream() {
            ctx.conn.id = stream.id() as usize;
        }
        // get digest of timing and tls
        if let Some(digest) = session.digest() {
            let is_http2 = session.is_http2();
            let digest_detail = get_digest_detail_for(digest, is_http2);
            if is_http2 {
                ctx.timing.connection_duration = digest_detail.connection_time;
                // HTTP/1: pingora already told us about keepalive reuse through
                // on_connection_reuse(), which runs before this. HTTP/2 streams
                // share one connection with no such signal, so only there is the
                // "older than 100 ms" guess still applied.
                ctx.conn.reused = digest_detail.connection_reused;
            } else {
                ctx.timing.tcp_established_ms = digest_detail.tcp_established;
            }

            // The handshake only costs the first request on a connection.
            // Prefer the TLS layer's own measurement; the wall-clock gap
            // between the layers' timestamps is the fallback.
            if !ctx.conn.reused
                && let Some(handshake) =
                    digest_detail.tls_handshake.or_else(|| {
                        (digest_detail.tls_established
                            >= digest_detail.tcp_established
                            && digest_detail.tls_established > 0)
                            .then(|| {
                                digest_detail.tls_established
                                    - digest_detail.tcp_established
                            })
                    })
            {
                ctx.timing.tls_handshake = Some(handshake as i32);
            }
            if ctx.conn.proxy_protocol_tlvs.is_none()
                && let Some(store) = &self.proxy_protocol_tlvs
                && let Some(socket_digest) = &digest.socket_digest
            {
                ctx.conn.proxy_protocol_tlvs = store.get(socket_digest);
            }
            if digest.ssl_digest.is_some() {
                ctx.conn.tls_cipher = digest_detail.tls_cipher;
                ctx.conn.tls_version = digest_detail.tls_version;
                ctx.conn.tls_server_name = digest_detail.tls_server_name;
                ctx.conn.tls_client_cert = digest_detail.tls_client_cert;
                if digest_detail.tls_client_auth_policy_id != 0
                    || !ctx.conn.reused
                {
                    ctx.conn.tls_client_auth_policy_id =
                        digest_detail.tls_client_auth_policy_id;
                }
                // The fingerprint was filed under this connection's socket
                // digest before its handshake. On reused HTTP/1 TLS connections
                // `on_connection_reuse` has already restored `ctx.conn.ja4`.
                if runtime.enabled_ja4
                    && ctx.conn.ja4.is_none()
                    && let Some(store) = &self.ja4
                    && let Some(socket_digest) = &digest.socket_digest
                {
                    ctx.conn.ja4 = store.get(socket_digest);
                }
            }
        };
        accept_request();

        ctx.state.processing_count =
            self.counters.processing.fetch_add(1, Ordering::Relaxed) + 1;
        ctx.state.accepted_count =
            self.counters.accepted.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some((remote_addr, remote_port)) =
            pingap_core::get_remote_addr_str(session)
        {
            ctx.conn.remote_addr = Some(remote_addr);
            ctx.conn.remote_port = Some(remote_port);
        }
        if let Some(addr) =
            session.server_addr().and_then(|addr| addr.as_inet())
        {
            ctx.conn.server_addr = Some(pingap_core::AddrStr::from(addr.ip()));
            ctx.conn.server_port = Some(addr.port());
        }
    }

    fn match_route_location(
        &self,
        route: &ServerLocationRoute,
        host: &str,
        path: &str,
        header: &pingora::http::RequestHeader,
    ) -> Option<MatchedLocation> {
        // Host-bucket index shrinks candidates; weight order is preserved so
        // the first full match equals a linear scan of `route.ordered`.
        route
            .host_index
            .candidate_indices(host)
            .into_iter()
            .find_map(|idx| {
                // The route holds the location of each name, so a candidate
                // costs no lookup and only the one that matches is cloned.
                // A route made from names alone holds none, and those are
                // looked up as they used to be.
                let looked_up;
                let location = match route.location(idx) {
                    Some(location) => location,
                    None => {
                        let name = route.ordered.get(idx)?;
                        looked_up = self.location_provider.get(name)?;
                        &looked_up
                    },
                };
                let (matched, captures) = location.match_host_path(host, path);
                if matched && location.match_conditions(header) {
                    Some((location.clone(), captures))
                } else {
                    None
                }
            })
    }

    fn refresh_cached_route(
        &self,
        version: u64,
    ) -> Option<Arc<ServerLocationRoute>> {
        let route = self.server_locations_provider.get(&self.name);
        if self.server_locations_provider.version() == version {
            self.cached_route.store(Arc::new(CachedServerRoute {
                version,
                route: route.clone(),
            }));
        }
        route
    }

    #[inline]
    async fn find_and_apply_location(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        let header = session.req_header();
        let host = pingap_core::get_host(header).unwrap_or_default();
        // Matched in normalized form, so an encoded or roundabout spelling
        // of a path lands in the location of the path it stands for. The
        // request itself is not changed.
        let path = &pingap_core::normalize_path(header.uri.path());

        let matched_info = {
            let provider_version = self.server_locations_provider.version();
            if provider_version == 0 {
                // Unversioned provider (e.g., custom test mocks): bypass cache.
                self.server_locations_provider
                    .get(&self.name)
                    .as_deref()
                    .and_then(|route| {
                        self.match_route_location(route, host, path, header)
                    })
            } else {
                let cached = self.cached_route.load();
                if cached.version == provider_version {
                    cached.route.as_deref().and_then(|route| {
                        self.match_route_location(route, host, path, header)
                    })
                } else {
                    self.refresh_cached_route(provider_version)
                        .as_deref()
                        .and_then(|route| {
                            self.match_route_location(route, host, path, header)
                        })
                }
            }
        };

        let Some((location, captures)) = matched_info else {
            if ctx.plugins.is_none() {
                ctx.plugin_flags = PluginChainFlags::EMPTY;
            }
            return Ok(());
        };

        // The name is all the access log and the per-location metrics
        // need; they pair their own counters by it.
        ctx.upstream.location = location.name.clone();
        if let Some(captures) = captures {
            ctx.extend_variables(captures);
        }

        debug!(
            target: LOG_TARGET,
            "variables: {:?}",
            ctx.features.as_ref().map(|item| &item.variables)
        );

        // set prometheus stats
        #[cfg(feature = "tracing")]
        if ctx.state.counted_in_prometheus
            && let Some(prom) = self.prometheus.get()
        {
            prom.on_location_matched(&ctx.upstream.location);
        }

        // The plugins of the location, ahead of everything that may
        // refuse the request: the page of an error is asked of them
        // (`error_page`), and so are the headers the location sets on
        // every response. Set where they are first run, the `413` and the
        // `429` below went out with the page of the server and without
        // the CORS headers of the location.
        if let Some(chain) =
            location.plugin_chain_for(self.plugin_provider.as_ref())
        {
            ctx.plugin_flags = chain.flags;
            if chain.flags.has_plugin_response && ctx.response_plugins.is_none()
            {
                ctx.response_plugins = Some(chain.plugins.clone());
            }
            ctx.plugins = Some(chain.plugins);
        } else {
            ctx.plugin_flags = PluginChainFlags::EMPTY;
        }

        // Rejected before the location counts the request. `logging` calls
        // `on_response` for whatever `location_instance` holds, so the
        // instance is only recorded once `on_request` is about to run: a
        // 413 used to leave it in place without the matching increment,
        // and every such request pushed the location's processing count
        // one below the truth, loosening `max_processing` a little more.
        location
            .validate_content_length(header)
            .map_err(|e| new_internal_error(413, e))?;

        ctx.upstream.location_instance = Some(location.clone());
        ctx.upstream.max_retries = location.max_retries;
        ctx.upstream.max_retry_window = location.max_retry_window;

        // `on_request` counts the request before it can reject it with a
        // 429, and the instance is recorded already, so that rejection is
        // undone in `logging` like any completed request.
        let (accepted, processing) = location.on_request()?;
        ctx.state.location_accepted_count = accepted;
        ctx.state.location_processing_count = processing;

        // initialize gRPC Web
        if location.support_grpc_web() {
            init_grpc_web_module(
                self.runtime.load().enabled_grpc_web,
                session,
            )?;
        }

        // The first step of the plugins. A plugin answering here is
        // honoured by `request_filter`, which is where pingora first lets
        // the request stop; the flag is the response itself.
        let _ = self
            .handle_request_plugin(PluginStep::EarlyRequest, session, ctx)
            .await?;

        Ok(())
    }

    #[inline]
    async fn handle_admin_request(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> Option<pingora::Result<bool>> {
        if self.admin {
            match self.serve_admin(session, ctx).await {
                Ok(true) => return Some(Ok(true)), // handled
                Ok(false) => {}, // not admin request, continue
                Err(e) => return Some(Err(e)), // error
            }
        }
        None // not admin service, continue
    }
    #[inline]
    async fn handle_acme_challenge(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> Option<pingora::Result<bool>> {
        if self.lets_encrypt_enabled
            && is_http_challenge_path(session.req_header().uri.path())
        {
            return match handle_lets_encrypt(
                self.config_manager.clone(),
                session,
                ctx,
            )
            .await
            {
                Ok(true) => Some(Ok(true)), // handle ACME request
                Ok(false) => None,          // not ACME request, continue
                Err(e) => Some(Err(e)),
            };
        }
        None // not enable ACME, continue
    }
    #[inline]
    #[cfg(feature = "tracing")]
    async fn handle_metrics_request(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> Option<pingora::Result<bool>> {
        let header = session.req_header();
        let runtime = self.runtime.load();
        let should_handle = runtime.prometheus_push_target.is_none()
            && runtime.prometheus_pull_path.as_deref()
                == Some(header.uri.path());

        if should_handle {
            let prom = self.prometheus.get()?;
            let result = async {
                // The path belongs to a location like any other, and what
                // guards that location guards the metrics: its request
                // plugins run first, and one that answers - a 401, a 403 -
                // has answered. The endpoint used to be served ahead of
                // them, to anyone who could reach the port, next to a
                // location that asked everyone else for a password.
                if ctx.upstream.location_instance.is_some()
                    && self
                        .handle_request_plugin(
                            PluginStep::Request,
                            session,
                            ctx,
                        )
                        .await?
                {
                    return Ok(true);
                }
                let body =
                    prom.metrics().map_err(|e| new_internal_error(500, e))?;
                HttpResponse::text(body).send(session).await?;
                Ok(true)
            }
            .await;
            return Some(result);
        }
        None
    }
    #[inline]
    async fn handle_standard_request(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<bool> {
        let Some(location) = &ctx.upstream.location_instance else {
            let header = session.req_header();
            let host = pingap_core::get_host(header).unwrap_or_default();
            let message = format!(
                "No matching location, host:{host} path:{}",
                header.uri.path()
            );
            // Nothing is configured for this host/path, which is the
            // client's problem (wrong Host, unknown route), not a server
            // fault: answer 404 rather than 500.
            return Err(pingap_core::new_internal_error(404, message));
        };

        debug!(
            target: LOG_TARGET,
            server = self.name,
            location = location.name(),
            "location is matched"
        );

        // Taken out so the rewrite can read and extend them without
        // borrowing `ctx`, then put back with any captures added.
        let mut variables = ctx
            .features
            .as_mut()
            .and_then(|features| features.variables.take());
        let original_uri = location
            .has_rewrite()
            .then(|| session.req_header().uri.clone());
        let rewritten =
            location.rewrite(session.req_header_mut(), &mut variables);
        if let Some(variables) = variables {
            ctx.extend_variables(variables);
        }
        let rewritten = rewritten?;
        if rewritten {
            ctx.features.get_or_insert_default().original_uri = original_uri;
        }

        self.handle_request_plugin(PluginStep::Request, session, ctx)
            .await
    }
}

const MODULE_GRPC_WEB: &str = "grpc-web";

fn init_grpc_web_module(
    enabled: bool,
    session: &mut Session,
) -> pingora::Result<()> {
    if !enabled {
        return Err(new_internal_error(
            500,
            "grpc web bridge module should be added",
        ));
    }
    let grpc_web = session
        .downstream_modules_ctx
        .get_mut::<GrpcWebBridge>()
        .ok_or_else(|| {
            new_internal_error(500, "grpc web bridge module should be added")
        })?;
    grpc_web.init();
    Ok(())
}

/// Sends the response that the plugin at `responder` answered a request
/// with.
///
/// It goes out from the request step and never reaches the response step,
/// so what the plugins of that step add was missing from it. For CORS that
/// is more than a missing header: a 401 or a 429 without it is withheld
/// from the page by the browser, which reports a failed request. The
/// plugins that ask for it (`handles_plugin_response`) get to set their
/// headers; the responder itself has said what it had to say.
async fn send_plugin_response(
    session: &mut Session,
    ctx: &mut Ctx,
    plugins: &[pingap_core::NamedPlugin],
    responder: usize,
    resp: pingap_core::HttpResponse,
) -> pingora::Result<()> {
    // Built only when a plugin wants it: most responses go out as they are.
    let mut header = None;
    for (index, (_, plugin)) in plugins.iter().enumerate() {
        if index == responder || !plugin.handles_plugin_response() {
            continue;
        }
        let header = match &mut header {
            Some(header) => header,
            None => header.insert(resp.new_response_header()?),
        };
        plugin.handle_response(session, ctx, header).await?;
    }
    match header {
        Some(header) => resp.send_with_header(session, header).await?,
        None => resp.send(session).await?,
    };
    Ok(())
}

/// Whether the response is one from the cache whose body pingora ends
/// without saying so to `response_body_filter`.
///
/// A response found in the cache is read to the client by
/// `proxy_cache_hit`, which passes the end of the body on like any other
/// (a last, empty chunk with `end_of_stream`). Not so the stored response
/// that is sent after the upstream was asked: one it confirmed with a
/// `304`, and a stale one answered for its `5xx`. Those are fed through
/// the path of an upstream response (pingora's `ServeFromCache`), chunk
/// after chunk with `end_of_stream` unset, and ended by a task of their
/// own (`HttpTask::Done`) that no body filter is called for. A plugin
/// that holds the body until its end and writes it then - `sub_filter`
/// has to see all of it - kept waiting, and the client got a `200` with
/// nothing in it: for every stored page, once each time it expired and
/// was confirmed. Where the end is not said the proxy asks the storage,
/// which knows when it has handed out the last piece.
///
/// (pingora 0.9: `proxy_cache.rs`, `ServeFromCache::next_http_task`, and
/// `h1_response_filter` / `h2_response_filter`, which pass `Done` on.)
fn cached_body_ends_unsaid(
    phase: pingora::cache::CachePhase,
    stale_for_status: bool,
) -> bool {
    use pingora::cache::CachePhase;
    match phase {
        CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_) => true,
        CachePhase::Stale => stale_for_status,
        _ => false,
    }
}

/// Notes the plugins of the location for the responses that do not pass
/// the response step - one a plugin writes itself, an error page -, when
/// one of them sets headers on those too: see `decorate_plugin_response`.
fn keep_response_plugins(
    ctx: &mut Ctx,
    plugins: &Arc<[pingap_core::NamedPlugin]>,
) {
    if ctx.plugin_flags.has_plugin_response
        && ctx.response_plugins.is_none()
        && plugins
            .iter()
            .any(|(_, plugin)| plugin.handles_plugin_response())
    {
        ctx.response_plugins = Some(plugins.clone());
    }
}

impl Server {
    /// Executes request plugins in the configured chain
    /// Returns true if a plugin handled the request completely
    #[inline]
    pub async fn handle_request_plugin(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<bool> {
        if !ctx.plugin_flags.supports_step(step) {
            return Ok(false);
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(false), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(false);
        }
        keep_response_plugins(ctx, &plugins);

        let record_timing = self.runtime.load().enable_server_timing
            || tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG);
        let result = async {
            let mut request_done = false;
            for (index, (name, plugin)) in plugins.iter().enumerate() {
                // The plugin's own step check stays. This skips the call.
                if plugin.step() != step {
                    continue;
                }
                let now = record_timing.then(Instant::now);
                let result = plugin.handle_request(step, session, ctx).await?;

                // extract repeated logging and timing logic
                let mut record_time = |msg: &str| {
                    let Some(now) = now else {
                        return;
                    };
                    let elapsed = now.elapsed().as_millis() as u32;
                    debug!(
                        target: LOG_TARGET,
                        name = &**name,
                        elapsed,
                        step = step.to_string(),
                        "{msg}"
                    );
                    ctx.add_plugin_processing_time(name, elapsed);
                };

                match result {
                    RequestPluginResult::Skipped => {
                        continue;
                    },
                    RequestPluginResult::Respond(resp) => {
                        record_time("request plugin create new response");
                        // ignore status >= 900
                        if resp.status.as_u16() < 900 {
                            ctx.state.status = Some(resp.status);
                            send_plugin_response(
                                session, ctx, &plugins, index, resp,
                            )
                            .await?;
                        }
                        request_done = true;
                        break;
                    },
                    RequestPluginResult::Continue => {
                        record_time("request plugin run and continue request");
                    },
                }
            }
            Ok(request_done)
        }
        .await;
        ctx.plugins = Some(plugins);
        result
    }

    /// Run response plugins
    #[inline]
    pub async fn handle_response_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<()> {
        if ctx.plugin_flags == PluginChainFlags::EMPTY {
            return Ok(());
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }

        let record_timing = self.runtime.load().enable_server_timing
            || tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG);
        let result = async {
            for (name, plugin) in plugins.iter() {
                let now = record_timing.then(Instant::now);
                if let ResponsePluginResult::Modified = plugin
                    .handle_response(session, ctx, upstream_response)
                    .await?
                    && let Some(now) = now
                {
                    let elapsed = now.elapsed().as_millis() as u32;
                    debug!(
                        target: LOG_TARGET,
                        name = &**name, elapsed, "response plugin modify headers"
                    );
                    ctx.add_plugin_processing_time(name, elapsed);
                };
            }
            Ok(())
        }
        .await;
        ctx.plugins = Some(plugins);
        result
    }

    #[inline]
    pub fn handle_upstream_response_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<()> {
        if ctx.plugin_flags == PluginChainFlags::EMPTY {
            return Ok(());
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }

        let record_timing = self.runtime.load().enable_server_timing
            || tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG);
        // The plugins are put back whatever one of them says: the error
        // page that follows an error is asked of them. Left with `?`,
        // they were gone with it.
        let mut result = Ok(());
        for (name, plugin) in plugins.iter() {
            let now = record_timing.then(Instant::now);
            match plugin.handle_upstream_response(
                session,
                ctx,
                upstream_response,
            ) {
                Ok(ResponsePluginResult::Modified) => {
                    if let Some(now) = now {
                        let elapsed = now.elapsed().as_millis() as u32;
                        debug!(
                            target: LOG_TARGET,
                            name = &**name,
                            elapsed,
                            "upstream response plugin modify headers"
                        );
                        ctx.add_plugin_processing_time(name, elapsed);
                    }
                },
                Ok(_) => {},
                Err(e) => {
                    result = Err(e);
                    break;
                },
            }
        }
        ctx.plugins = Some(plugins);
        result
    }

    #[inline]
    pub fn handle_upstream_response_body_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        if !ctx.plugin_flags.has_upstream_response_body {
            return Ok(());
        }
        // Same reasoning as handle_response_body_plugin: after the 101 these
        // bytes are the upgraded protocol, not a body to rewrite.
        if session.was_upgraded() {
            return Ok(());
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }

        let record_timing = self.runtime.load().enable_server_timing
            || tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG);
        // Put back also after an error, as in
        // `handle_upstream_response_plugin`.
        let mut result = Ok(());
        for (name, plugin) in plugins.iter() {
            if !plugin.handles_upstream_response_body() {
                continue;
            }
            let now = record_timing.then(Instant::now);
            match plugin.handle_upstream_response_body(
                session,
                ctx,
                body,
                end_of_stream,
            ) {
                Ok(
                    ResponseBodyPluginResult::PartialReplaced
                    | ResponseBodyPluginResult::FullyReplaced,
                ) => {
                    if let Some(now) = now {
                        let elapsed = now.elapsed().as_millis() as u32;
                        ctx.add_plugin_processing_time(name, elapsed);
                        debug!(
                            target: LOG_TARGET,
                            name = &**name, elapsed, "response body plugin modify body"
                        );
                    }
                },
                Ok(_) => {},
                Err(e) => {
                    result = Err(e);
                    break;
                },
            }
        }
        ctx.plugins = Some(plugins);
        result
    }

    #[inline]
    pub fn handle_response_body_plugin(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        if !ctx.plugin_flags.has_response_body {
            return Ok(());
        }
        // Once the upstream answered 101 the connection carries the upgraded
        // protocol, not an HTTP body, so a body-rewriting plugin would corrupt
        // it (#114, sub_filter breaking websockets).
        //
        // The test is `was_upgraded`, which is only true after the backend's
        // 101, never `is_upgrade_req`: pingora treats any HTTP/1.1 request
        // carrying an `Upgrade` header as an upgrade request without checking
        // its value, so keying off the request would let a client turn plugins
        // off with one header.
        if session.was_upgraded() {
            return Ok(());
        }
        let plugins = match ctx.plugins.take() {
            Some(p) => p,
            None => return Ok(()), // No plugins, exit early.
        };
        if plugins.is_empty() {
            return Ok(());
        }
        let record_timing = self.runtime.load().enable_server_timing
            || tracing::enabled!(target: LOG_TARGET, tracing::Level::DEBUG);
        // Put back also after an error, as in
        // `handle_upstream_response_plugin`.
        let mut result = Ok(());
        for (name, plugin) in plugins.iter() {
            if !plugin.handles_response_body() {
                continue;
            }
            let now = record_timing.then(Instant::now);
            match plugin.handle_response_body(session, ctx, body, end_of_stream)
            {
                Ok(
                    ResponseBodyPluginResult::PartialReplaced
                    | ResponseBodyPluginResult::FullyReplaced,
                ) => {
                    if let Some(now) = now {
                        let elapsed = now.elapsed().as_millis() as u32;
                        ctx.add_plugin_processing_time(name, elapsed);
                        debug!(
                            target: LOG_TARGET,
                            name = &**name, elapsed, "response body plugin modify body"
                        );
                    }
                },
                Ok(_) => {},
                Err(e) => {
                    result = Err(e);
                    break;
                },
            }
        }
        ctx.plugins = Some(plugins);
        result
    }
}

#[inline]
fn get_upstream_with_variables(
    upstream: &str,
    ctx: &Ctx,
    upstreams: &dyn UpstreamProvider,
) -> Option<Arc<Upstream>> {
    let key = upstream
        .strip_prefix('$')
        .and_then(|var_name| ctx.get_variable(var_name))
        .unwrap_or(upstream);
    upstreams.get(key)
}

/// A peer of `upstream` for the request, which is then recorded as the
/// one the request goes to; `None` when it has no backend for it, and
/// nothing is recorded.
///
/// The request is counted as one in processing on an upstream once: on
/// the first it is given a peer of, and again only on another instance it
/// goes over to (the fallback, or the upstream a reload put in place of
/// the one of the first attempt), which takes the count off the one
/// before. `logging` takes it back from the one recorded last.
async fn new_peer(
    session: &Session,
    ctx: &mut Ctx,
    upstream: Arc<Upstream>,
    location: Option<&dyn LocationInstance>,
) -> Option<HttpPeer> {
    let switching =
        ctx.upstream
            .upstream_instance
            .as_ref()
            .is_none_or(|current| {
                !std::ptr::addr_eq(Arc::as_ptr(current), Arc::as_ptr(&upstream))
            });
    // Async: a transparent upstream resolves the request's host here.
    // A retry goes to another backend than the ones that have just
    // failed this request, where there is one.
    let peer = upstream
        .new_http_peer_for(
            session,
            PeerAttempt {
                client_ip: &mut ctx.conn.client_ip,
                count_processing: switching,
                failed: &ctx.upstream.failed_addresses,
                inflight: Some(&mut ctx.upstream.backend_inflight),
                sticky_cookie: Some(&mut ctx.upstream.sticky_cookie),
                // What this location waits for the upstream, where
                // it says so.
                location,
            },
        )
        .await?;
    // Recorded only now that there is a peer: `new_http_peer` counts
    // the request once it has one, and `logging` takes that count back
    // for the instance it finds here. Recorded earlier, a request that
    // found no backend was uncounted without ever being counted.
    if switching && let Some(previous) = ctx.upstream.upstream_instance.take() {
        previous.completed();
    }
    ctx.upstream.connected_count = upstream.connected();
    ctx.upstream.name = upstream.name.clone();
    #[cfg(feature = "tracing")]
    {
        finish_otel_upstream_span(ctx, true);
        if let Some(features) = &ctx.features
            && let Some(tracer) = &features.otel_tracer
        {
            let mut span = tracer.new_upstream_span("");
            if span.is_recording() {
                span.update_name(String::from(&*upstream.span_name));
                span.set_attribute(KeyValue::new(
                    "upstream.connected",
                    ctx.upstream.connected_count.unwrap_or_default() as i64,
                ));
            }
            let features = ctx.features.get_or_insert_default();
            features.upstream_span = Some(span);
        }
    }
    ctx.upstream.address = upstream.address_of(peer.address());
    ctx.upstream.upstream_instance = Some(upstream);
    Some(peer)
}

/// The peer a request is sent to, from the moment the connect starts.
fn start_connect(ctx: &mut Ctx, peer: HttpPeer) -> HttpPeer {
    ctx.timing.upstream_connect = Some(get_start_time(&ctx.timing.created_at));
    peer
}

/// Notes the backend of the attempt that has just failed, for the next
/// one to go to another.
fn remember_failed_backend(ctx: &mut Ctx) {
    let address = ctx.upstream.address.as_ref();
    if !address.is_empty()
        && !ctx
            .upstream
            .failed_addresses
            .iter()
            .any(|item| item == address)
    {
        ctx.upstream.failed_addresses.push(address.to_string());
    }
}

/// Enforces `max_retry_window` and `max_retries` on `error_while_proxy`
/// retries, sharing the `ctx.upstream.retries` budget with `fail_to_connect`
/// while preserving `connection_only` stale-pool replacement inside the window.
fn enforce_proxy_retry_budget(
    ctx: &mut Ctx,
    e: &mut pingora::Error,
    connection_only: bool,
    retrying_status: bool,
) {
    if !e.retry() {
        return;
    }
    let within_window = ctx
        .upstream
        .max_retry_window
        .is_none_or(|window| ctx.timing.created_at.elapsed() <= window);
    if !within_window {
        e.set_retry(false);
        return;
    }
    if connection_only {
        return;
    }
    let max_retries = if retrying_status {
        Some(ctx.upstream.max_retries.unwrap_or(1))
    } else {
        ctx.upstream.max_retries
    };
    if let Some(max_retries) = max_retries {
        if ctx.upstream.retries < max_retries {
            ctx.upstream.retries += 1;
        } else {
            e.set_retry(false);
        }
    }
}

/// Whether the target of the request is one of the forms a request has
/// (RFC 9112 §3.2): a path (`/a?b=1`), a url (`http://host/a`) or `*`.
///
/// pingora keeps a target of any other kind (`GET robots.txt HTTP/1.1`,
/// no slash in front) as it came for the request to the upstream, and
/// gives the uri of the request the path `/`. Everything here goes by
/// that uri: such a request matched the locations of `/`, ran their
/// plugins and was kept by a cache under the key of `/` - while the
/// upstream was asked for `robots.txt`. `secret/report` got past the
/// plugins of a location for `/secret` that way, and a `404` for `nf`
/// became the cached front page. It is no request, and is answered
/// with `400` before any of that.
fn has_routable_target(header: &RequestHeader) -> bool {
    use pingora::protocols::http::authority::{
        RawTargetAuthority, raw_target_authority,
    };
    let target = header.raw_path();
    if target.is_empty()
        || matches!(target.first(), Some(b'/' | b'?'))
        || target == b"*"
    {
        return true;
    }
    matches!(
        raw_target_authority(target),
        RawTargetAuthority::Absolute { .. }
    )
}

/// Closes an HTTP/1.1 upstream connection right after this response when the
/// upstream sends a per-client PROXY protocol header and the downstream TCP
/// connection is closing after this request: such an upstream connection is
/// pinned to a client `(ip, port)` that will never send another request, so
/// pooling it only evicts reusable keepalive connections and holds dead sockets
/// open on the backend.
fn close_unreusable_proxy_protocol_upstream(
    session: &Session,
    upstream_request: &mut RequestHeader,
    ctx: &Ctx,
) {
    let sends_pp = ctx
        .upstream
        .upstream_instance
        .as_ref()
        .is_some_and(|u| u.sends_proxy_protocol());
    if !sends_pp || downstream_will_reuse(session) {
        return;
    }
    if upstream_request.version != http::Version::HTTP_11
        || session.is_upgrade_req()
        || session.client_addr().and_then(|a| a.as_inet()).is_none()
        || upstream_request
            .headers
            .contains_key(http::header::CONNECTION)
        || upstream_request.headers.contains_key(http::header::UPGRADE)
    {
        return;
    }
    let _ = upstream_request.insert_header(http::header::CONNECTION, "close");
}

impl Server {
    fn write_access_log(&self, buf: BytesMut, to_application: bool) {
        let logger = self.access_logger.load();
        let Some(sender) = &logger.sender else {
            let msg = buf.as_bstr();
            info!(target: LOG_TARGET, "{msg}");
            return;
        };
        let Err(err) = sender.try_send(buf) else {
            return;
        };
        // At shutdown the async logger task stops taking lines (`Closed`):
        // write draining requests to the application log so final access lines
        // are preserved. Under live overload (`Full`), drop rather than block
        // Tokio worker threads on synchronous stdout/stderr writes.
        if (logger.to_application || to_application)
            && let tokio::sync::mpsc::error::TrySendError::Closed(msg) = err
        {
            info!(target: LOG_TARGET, "{}", msg.as_bstr());
            return;
        }
        // Channel full: drop the line rather than block the request path, but
        // surface the loss so operators can size the buffer.
        let dropped = ACCESS_LOG_DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
        #[cfg(feature = "tracing")]
        {
            let rt = self.runtime.load();
            if (rt.prometheus_push_target.is_some()
                || rt.prometheus_pull_path.is_some())
                && let Some(prom) = self.prometheus.get()
            {
                prom.on_access_log_dropped();
            }
        }
        // Rate-limit the warning: log every power-of-two drop so a saturated
        // channel does not flood the error log.
        if dropped.is_power_of_two() {
            error!(
                target: LOG_TARGET,
                dropped,
                "access log channel full, dropping lines"
            );
        }
    }
}

fn build_request_recent_event(
    kind: pingap_core::RecentEventKind,
    server_name: &str,
    session: &Session,
    ctx: &Ctx,
    status: Option<u16>,
    category: Option<String>,
    message: String,
) -> pingap_core::RecentEvent {
    let header = session.req_header();
    let client_ip = ctx
        .conn
        .client_ip
        .as_deref()
        .map(str::to_string)
        .or_else(|| ctx.conn.remote_addr.as_deref().map(str::to_string));
    pingap_core::RecentEvent {
        kind,
        server: Some(server_name.to_string()),
        location: (!ctx.upstream.location.is_empty())
            .then(|| ctx.upstream.location.to_string()),
        status,
        method: Some(header.method.as_str().to_string()),
        host: pingap_core::get_host(header).map(str::to_string),
        uri: Some(header.uri.to_string()),
        client_ip,
        category,
        message,
        ..Default::default()
    }
}

fn record_5xx_recent_event(
    server_name: &str,
    session: &Session,
    e: Option<&pingora::Error>,
    ctx: &Ctx,
) {
    let Some(status) = ctx.state.status.filter(|s| s.as_u16() >= 500) else {
        return;
    };
    let message = e
        .map(|err| err.to_string())
        .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
    pingap_core::record_recent_event(build_request_recent_event(
        pingap_core::RecentEventKind::Status5xx,
        server_name,
        session,
        ctx,
        Some(status.as_u16()),
        None,
        message,
    ));
}

fn record_slow_recent_event(
    server_name: &str,
    session: &Session,
    status: StatusCode,
    header_latency: Option<Duration>,
    ctx: &Ctx,
) {
    if ctx.state.admin || session.subrequest_ctx.is_some() {
        return;
    }
    let Some(latency) = header_latency else {
        return;
    };
    let Some(threshold) = ctx
        .upstream
        .upstream_instance
        .as_ref()
        .and_then(|upstream| upstream.slow_threshold())
    else {
        return;
    };
    if latency <= threshold {
        return;
    }
    let category =
        (!ctx.upstream.name.is_empty()).then(|| ctx.upstream.name.to_string());
    let message = format!(
        "upstream backend {} header latency {}ms exceeded threshold {}ms",
        ctx.upstream.address,
        latency.as_millis(),
        threshold.as_millis(),
    );
    pingap_core::record_recent_event(build_request_recent_event(
        pingap_core::RecentEventKind::Slow,
        server_name,
        session,
        ctx,
        Some(status.as_u16()),
        category,
        message,
    ));
}

struct LiveRequestMeta<'a> {
    uri: &'a http::Uri,
    path: &'a str,
    host: &'a str,
    client_ip: std::borrow::Cow<'a, str>,
    latency_ms: u64,
    resp_bytes: u64,
}

fn upstream_latency_ms(ctx: &Ctx) -> Option<u64> {
    match (
        ctx.get_upstream_processing_time(),
        ctx.get_upstream_response_time(),
    ) {
        (Some(proc_ms), resp_ms) => {
            Some(u64::from(proc_ms) + resp_ms.map_or(0, u64::from))
        },
        (None, Some(resp_ms)) => Some(u64::from(resp_ms)),
        (None, None) => None,
    }
}

fn build_live_request_entry(
    server_name: &str,
    session: &Session,
    ctx: &Ctx,
    meta: LiveRequestMeta<'_>,
) -> pingap_core::LiveRequestEntry {
    let scheme = if ctx.conn.tls_version.is_some() {
        "https"
    } else {
        "http"
    };
    let uri = meta.uri.path_and_query().map_or_else(
        || meta.uri.path().to_string(),
        |pq| pq.as_str().to_string(),
    );
    let proto = if session.is_http2() {
        "HTTP/2.0"
    } else {
        "HTTP/1.1"
    };
    pingap_core::LiveRequestEntry {
        id: 0,
        timestamp: pingap_core::now_ms(),
        server: server_name.to_string(),
        scheme: scheme.to_string(),
        host: meta.host.to_string(),
        method: session.req_header().method.as_str().to_string(),
        uri,
        path: meta.path.to_string(),
        location: ctx.upstream.location.to_string(),
        upstream: ctx.upstream.name.to_string(),
        upstream_addr: ctx.upstream.address.to_string(),
        status: ctx.state.status.map_or(0, |status| status.as_u16()),
        latency_ms: meta.latency_ms,
        upstream_latency_ms: upstream_latency_ms(ctx),
        req_bytes: ctx.state.payload_size as u64,
        resp_bytes: meta.resp_bytes,
        client_ip: meta.client_ip.into_owned(),
        request_id: ctx.state.request_id.clone(),
        proto: proto.to_string(),
        tls_version: ctx.conn.tls_version.as_deref().map(str::to_string),
    }
}

fn record_request_telemetry(
    server_name: &str,
    session: &Session,
    e: Option<&pingora::Error>,
    ctx: &Ctx,
    latency_ms: u64,
) {
    let traffic_enabled = pingap_performance::is_traffic_enabled();
    let live_tail_sample = pingap_core::should_sample_live_request();
    if !traffic_enabled && !live_tail_sample {
        record_5xx_recent_event(server_name, session, e, ctx);
        return;
    }
    let req_header = session.req_header();
    let uri = ctx
        .features
        .as_ref()
        .and_then(|features| features.original_uri.as_ref())
        .unwrap_or(&req_header.uri);
    let norm_path = pingap_core::normalize_path(uri.path());
    let path = if norm_path.is_empty() {
        "/"
    } else {
        norm_path.as_ref()
    };
    let host = pingap_core::get_host(req_header).unwrap_or_default();
    let client_ip = match &ctx.conn.client_ip {
        Some(ip) => std::borrow::Cow::Borrowed(ip.as_str()),
        None => pingap_core::resolve_client_ip_str(
            session,
            ctx.conn.remote_addr.as_deref(),
        ),
    };
    let sent_bytes = session.body_bytes_sent() as u64;
    if traffic_enabled {
        let user_agent = req_header
            .headers
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let referer = req_header
            .headers
            .get(http::header::REFERER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        pingap_performance::record_traffic_request_with_meta(
            ctx,
            pingap_performance::TrafficRequestMeta {
                host,
                path,
                client_ip: client_ip.as_ref(),
                user_agent,
                referer,
                country: ctx.conn.country.as_deref(),
                sent_bytes,
            },
            e,
        );
    }
    record_5xx_recent_event(server_name, session, e, ctx);
    if live_tail_sample {
        let entry = build_live_request_entry(
            server_name,
            session,
            ctx,
            LiveRequestMeta {
                uri,
                path,
                host,
                client_ip,
                latency_ms,
                resp_bytes: sent_bytes,
            },
        );
        pingap_core::record_live_request(entry);
    }
}

impl Server {
    fn check_client_auth_coalescing(
        &self,
        session: &Session,
        ctx: &Ctx,
    ) -> pingora::Result<()> {
        if ctx.conn.tls_version.is_none() {
            return Ok(());
        }
        if session
            .digest()
            .and_then(|d| d.ssl_digest.as_ref())
            .and_then(|s| s.extension.get::<pingap_core::TlsHandshakeInfo>())
            .is_some_and(|h| h.acme_alpn)
        {
            return Err(new_internal_error(
                421,
                "acme-tls/1 handshake cannot serve application traffic",
            ));
        }
        let listener_policy = self.listener_client_auth.load();
        if ctx.conn.tls_client_auth_policy_id == 0
            && listener_policy.policy_id() == 0
            && !self.certificate_provider.has_client_auth_overrides()
        {
            return Ok(());
        }
        let host =
            pingap_core::get_host(session.req_header()).unwrap_or_default();
        let expected = pingap_certificate::resolve_host_client_auth(
            self.certificate_provider.as_ref(),
            &listener_policy,
            (!host.is_empty()).then_some(host),
        );
        if expected.policy_id() != ctx.conn.tls_client_auth_policy_id
            || (expected.is_require() && ctx.conn.tls_client_cert.is_none())
        {
            return Err(new_internal_error(
                421,
                "request host requires a different TLS client certificate policy",
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl ProxyHttp for Server {
    type CTX = Ctx;
    fn new_ctx(&self) -> Self::CTX {
        debug!(target: LOG_TARGET, "new ctx");
        Ctx::new()
    }
    fn init_downstream_modules(&self, modules: &mut HttpModules) {
        debug!(target: LOG_TARGET, "--> init downstream modules");
        defer!(debug!(target: LOG_TARGET, "<-- init downstream modules"););
        // Add disabled downstream compression module by default
        modules.add_module(ResponseCompressionBuilder::enable(0));
        // Always register GrpcWebBridge (1-byte Disabled enum when unused)
        // so `modules = ["grpc-web"]` can hot-reload without restarting.
        modules.add_module(Box::new(GrpcWeb));
    }
    /// Handles early request processing before main request handling.
    /// Key responsibilities:
    /// - Sets up connection tracking and metrics
    /// - Records timing information
    /// - Initializes OpenTelemetry tracing
    /// - Matches request to location configuration
    /// - Validates request parameters
    /// - Initializes compression and gRPC modules if needed
    async fn early_request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> early request filter");
        defer!(debug!(target: LOG_TARGET, "<-- early request filter"););

        if let Some(spec) = crate::slice::slice_spec(session).cloned() {
            crate::slice::init_subrequest_context(&spec, session, ctx);
            return Ok(());
        }

        let runtime = self.runtime.load();
        self.initialize_context_with(&runtime, session, ctx);
        // Counted before anything can refuse the request, so the totals
        // cover requests that match no location, the admin endpoints,
        // ACME challenges, the metrics endpoint itself and a request whose
        // target is no path. `logging` takes every request off the gauge
        // of those in flight again: one that was refused before it had
        // been put there took the gauge down by one for good, and any
        // client could send as many of those as it liked.
        #[cfg(feature = "tracing")]
        if (runtime.prometheus_push_target.is_some()
            || runtime.prometheus_pull_path.is_some())
            && let Some(prom) = self.prometheus.get()
        {
            prom.on_request_start();
            ctx.state.counted_in_prometheus = true;
        }
        // Plain HTTP listeners without PROXY protocol do not run `PreTls` or
        // `ProxyProtocolApp`; enforce (and hot-reload) client IP rules before
        // parsing/routing, closing disallowed connections without a body.
        if ctx.conn.tls_version.is_none()
            && let Some(peer_ip) = session
                .client_addr()
                .and_then(|addr| addr.as_inet())
                .map(|addr| addr.ip().to_canonical())
            && !runtime.is_ip_allowed(peer_ip)
        {
            session.set_keepalive(None);
            return Err(pingora::Error::new_down(
                pingora::ErrorType::ConnectionClosed,
            ));
        }
        // Before anything goes by the path: see `has_routable_target`.
        if !has_routable_target(session.req_header()) {
            return Err(new_internal_error(
                400,
                "the target of the request is not a path or a url",
            ));
        }
        pingap_core::merge_cookie_headers(session.req_header_mut());
        // Opt this HTTP/1.1 connection into sequential pipelining
        // (RFC 9112 §9.3.2). pingora keeps the flag across keep-alive
        // reuses and ignores it on HTTP/2, so pass the live boolean on
        // every request to handle hot reloads in either direction.
        session
            .as_downstream_mut()
            .set_pipelining_enabled(runtime.h1_pipelining);
        #[cfg(feature = "tracing")]
        if runtime.enabled_otel {
            initialize_telemetry(&self.name, session, ctx);
        }
        // RFC 9110 §15.5.20: before a location is chosen by `Host`, refuse
        // a request on a TLS connection whose `Host` would have chosen a
        // different certificate than the handshake's SNI did.
        self.check_client_auth_coalescing(session, ctx)?;
        if runtime.strict_sni && ctx.conn.tls_version.is_some() {
            let host =
                pingap_core::get_host(session.req_header()).unwrap_or_default();
            if !pingap_certificate::sni_matches_host_with(
                ctx.conn.tls_server_name.as_deref(),
                host,
                || self.certificate_provider.list(),
            ) {
                return Err(new_internal_error(
                    421,
                    "request host does not match TLS SNI",
                ));
            }
        }
        self.find_and_apply_location(session, ctx).await?;

        Ok(())
    }

    fn allow_spawning_subrequest(
        &self,
        session: &Session,
        _ctx: &Self::CTX,
    ) -> bool {
        session.subrequest_ctx.is_none()
    }

    /// Main request processing filter.
    /// Handles:
    /// - Admin interface requests
    /// - Let's Encrypt certificate challenges
    /// - Location-specific processing
    /// - URL rewriting
    /// - Plugin execution
    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<bool>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> request filter");
        defer!(debug!(target: LOG_TARGET, "<-- request filter"););
        if ctx.state.internal_subrequest {
            return Ok(false);
        }
        // pingora cannot stop after early_request_filter, so a plugin that
        // answered at the EarlyRequest step arrives here with its response
        // already on the wire. Nothing else writes one before this point,
        // and proxying on top of it would have pingora drop the second
        // header with a warning and append the upstream body to the
        // plugin's page.
        if session.response_written().is_some() {
            return Ok(true);
        }
        // try to handle special requests in order
        // admin route
        if let Some(result) = self.handle_admin_request(session, ctx).await {
            return result;
        }
        // acme http challengt
        if let Some(result) = self.handle_acme_challenge(session, ctx).await {
            return result;
        }
        // prometheus metrics pull request
        #[cfg(feature = "tracing")]
        if let Some(result) = self.handle_metrics_request(session, ctx).await {
            return result;
        }

        self.handle_standard_request(session, ctx).await
    }

    /// Filters requests before sending to upstream.
    /// Allows modifying request before proxying.
    async fn proxy_upstream_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<bool>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> proxy upstream filter");
        defer!(debug!(target: LOG_TARGET, "<-- proxy upstream filter"););
        if ctx.state.internal_subrequest {
            ctx.state.proxying = true;
            return Ok(true);
        }
        let done = self
            .handle_request_plugin(PluginStep::ProxyUpstream, session, ctx)
            .await?;

        if done {
            return Ok(false);
        }
        if ctx.cache.as_ref().is_some_and(|c| c.slice.is_some())
            && crate::slice::serve_cache_slices(self, session, ctx).await?
                == crate::slice::SliceAction::Handled
        {
            return Ok(false);
        }
        // The last of the filters: see `RequestState::proxying`.
        ctx.state.proxying = true;
        Ok(true)
    }

    /// Selects and configures the upstream peer to proxy to.
    /// Handles upstream connection pooling and health checking.
    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<Box<HttpPeer>> {
        debug!(target: LOG_TARGET, "--> upstream peer");
        defer!(debug!(target: LOG_TARGET, "<-- upstream peer"););

        let no_available_upstream = |ctx: &Ctx| {
            new_internal_error(
                503,
                format!("No available upstream for {}", ctx.upstream.location),
            )
        };
        let location = ctx.upstream.location_instance.clone();
        let fallback = if ctx.upstream.status_retried
            && !ctx.upstream.fallback
            && !location
                .as_deref()
                .is_some_and(LocationInstance::fallback_on_status)
        {
            None
        } else {
            location
                .as_deref()
                .map(|location| location.fallback_upstream())
                .filter(|name| !name.is_empty())
        };
        // Told by an upstream being recorded already, not by `retries`:
        // that only counts failed connects, and a retry after a reused
        // connection went stale came here looking like a first attempt.
        let first_attempt = ctx.upstream.upstream_instance.is_none();
        if !first_attempt {
            // The body kept for the retry is sent through
            // `request_body_filter` again; counted twice it could pass
            // `client_max_body_size` on its own.
            ctx.state.payload_size = 0;
            // And whoever follows the body starts over with it.
            if let Some(handlers) = ctx
                .features
                .as_mut()
                .and_then(|features| features.request_body_handlers.as_mut())
            {
                for handler in handlers.iter_mut() {
                    handler.restart();
                }
            }
        }
        // The upstream that was asked for a backend last, for the log of a
        // request none had one for.
        let mut asked = None;
        // The backend of the upstream that has failed this request already,
        // passed over for the fallback: better than none, where the
        // fallback has none either.
        let mut passed_over = None;
        if !ctx.upstream.fallback {
            let upstream = location.as_ref().and_then(|location| {
                let name = if ctx.upstream.name.is_empty() {
                    location.upstream()
                } else {
                    // override upstream by other plugin
                    &ctx.upstream.name
                };
                get_upstream_with_variables(
                    name,
                    ctx,
                    self.upstream_provider.as_ref(),
                )
            });
            if let Some(upstream) = upstream {
                asked = Some(upstream.name.clone());
                if let Some(peer) =
                    new_peer(session, ctx, upstream, location.as_deref()).await
                {
                    // A retry goes to a backend that has not failed this
                    // request where there is one: one that has is all the
                    // upstream has left, and the fallback is tried first.
                    if fallback.is_none()
                        || !ctx.upstream.failed_addresses.iter().any(|failed| {
                            failed == ctx.upstream.address.as_ref()
                        })
                    {
                        return Ok(Box::new(start_connect(ctx, peer)));
                    }
                    passed_over = Some(peer);
                }
            }
        }
        if let Some(upstream) = fallback.and_then(|name| {
            get_upstream_with_variables(
                name,
                ctx,
                self.upstream_provider.as_ref(),
            )
        }) {
            let to = upstream.name.clone();
            // The upstream of this attempt, or the one of the attempt
            // that failed to connect, when it is that which sent the
            // request here.
            let from =
                asked.take().unwrap_or_else(|| ctx.upstream.name.clone());
            asked = Some(to.clone());
            if let Some(peer) =
                new_peer(session, ctx, upstream, location.as_deref()).await
            {
                ctx.upstream.fallback = true;
                // Once, when the request goes over: a retry on the
                // fallback finds its own name here. Nor where a plugin
                // chose the fallback as the upstream.
                if ctx.upstream.fallback_from.is_none()
                    && !from.is_empty()
                    && from != to
                {
                    debug!(
                        target: LOG_TARGET,
                        location = &*ctx.upstream.location,
                        from = &*from,
                        to = &*to,
                        "to the fallback upstream"
                    );
                    ctx.upstream.fallback_from = Some(from);
                }
                return Ok(Box::new(start_connect(ctx, peer)));
            }
        }
        if let Some(peer) = passed_over {
            return Ok(Box::new(start_connect(ctx, peer)));
        }
        if let Some(name) = asked {
            ctx.upstream.name = name;
        }
        Err(no_available_upstream(ctx))
    }

    /// Runs after `logging` when the downstream HTTP/1 connection stays open
    /// for another request. Whatever this returns reaches that request's
    /// `on_connection_reuse`, and returning `None` skips the hook entirely,
    /// so a marker goes back even though nothing needs carrying over: the
    /// next request has to learn that its connection is a reused one.
    fn persist_connection_context(
        &self,
        _session: &Session,
        ctx: &Self::CTX,
    ) -> Option<Box<dyn Any + Send + Sync>> {
        let requests_on_connection = ctx.conn.requests_on_connection.max(1);
        if ctx.conn.ja4.is_some()
            || ctx.conn.proxy_protocol_tlvs.is_some()
            || ctx.conn.tls_client_auth_policy_id != 0
        {
            return Some(Box::new(KeepaliveReuseState {
                ja4: ctx.conn.ja4.clone(),
                proxy_protocol_tlvs: ctx.conn.proxy_protocol_tlvs.clone(),
                tls_client_auth_policy_id: ctx.conn.tls_client_auth_policy_id,
                requests_on_connection,
            }));
        }
        Some(box_keepalive_reuse(requests_on_connection))
    }

    /// The exact HTTP/1 keepalive signal. It replaces the "connection older
    /// than 100 ms" guess for this protocol, which flagged the first request
    /// on a fresh connection whenever the handshake or the client took longer
    /// than that; `initialize_context` leaves the flag alone for HTTP/1.
    fn on_connection_reuse(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
        prev_ctx: Box<dyn Any + Send + Sync>,
    ) {
        ctx.conn.reused = true;
        let type_id = (*prev_ctx).type_id();
        if let Some(pos) =
            KEEPALIVE_ZST_TYPE_IDS.iter().position(|&id| id == type_id)
        {
            ctx.conn.requests_on_connection = (pos as u32) + 2;
            return;
        }
        match prev_ctx.downcast::<KeepaliveReuseState>() {
            Ok(state) => {
                ctx.conn.ja4 = state.ja4;
                ctx.conn.proxy_protocol_tlvs = state.proxy_protocol_tlvs;
                ctx.conn.tls_client_auth_policy_id =
                    state.tls_client_auth_policy_id;
                ctx.conn.requests_on_connection =
                    state.requests_on_connection.saturating_add(1);
            },
            Err(prev_ctx) => {
                if let Ok(reuse) = prev_ctx.downcast::<KeepaliveReuse>() {
                    ctx.conn.requests_on_connection = reuse.0.saturating_add(1);
                }
            },
        }
    }

    /// Called when connection is established to upstream.
    /// Records timing metrics and TLS details.
    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        _peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        digest: Option<&Digest>,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> connected to upstream");
        defer!(debug!(target: LOG_TARGET, "<-- connected to upstream"););
        ctx.timing.upstream_connect =
            get_latency(&ctx.timing.created_at, &ctx.timing.upstream_connect);
        if let Some(digest) = digest {
            ctx.update_upstream_timing_from_digest(digest, reused);
        }
        ctx.upstream.reused = reused;

        // upstream start processing
        ctx.timing.upstream_processing =
            Some(get_start_time(&ctx.timing.created_at));
        // and the time to the first of the body, from the same point
        ctx.timing.upstream_first_body = ctx.timing.upstream_processing;

        Ok(())
    }
    /// An error after the connection to the upstream was established.
    ///
    /// The retry decision is pingora's default one. What this adds is the
    /// report to the backend's statistics: `fail_to_connect` covers a
    /// backend that cannot be reached, and nothing covered one that accepts
    /// the connection and then never answers. To the circuit breaker such a
    /// request had no outcome at all, so the breaker neither tripped on a
    /// hanging backend nor got an answer to the probes it sent to one.
    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        e: Box<pingora::Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<pingora::Error> {
        let mut e = e.more_context(format!("Peer: {peer}"));
        // The cookie of a `sticky` upstream was for the backend of this
        // attempt. A retry has its own, and a stale response of the
        // cache that is answered in place of the error is not to keep
        // the client on the backend that has just failed.
        ctx.upstream.sticky_cookie = None;
        let retrying_status =
            std::mem::replace(&mut ctx.state.retrying_status, false);
        let retrying_credential =
            std::mem::replace(&mut ctx.state.retrying_credential, false);
        // A pooled connection the backend had already closed. That says
        // nothing about its health, whether the request is retried (a GET)
        // or not (a POST), so it is read before the retry is decided.
        let stale_connection =
            client_reused && matches!(e.retry, pingora::RetryType::ReusedOnly);
        if (!retrying_credential && !request_method_retryable(session, ctx))
            || session.as_ref().retry_buffer_truncated()
        {
            e.set_retry(false);
        } else {
            e.retry.decide_reuse(client_reused);
        }
        // Not once a response header arrived either, `on_response` has
        // counted that request.
        if !retrying_status
            && !stale_connection
            && e.esource() == &pingora::ErrorSource::Upstream
            && ctx.upstream.status.is_none()
            && let Some(upstream_instance) = &ctx.upstream.upstream_instance
        {
            upstream_instance.on_transport_failure(&ctx.upstream.address);
        }
        // The retry goes elsewhere, unless what failed was only the
        // connection: one that had been kept too long, or an HTTP/2 one
        // that the backend is retiring (`GOAWAY`, a stream it refuses)
        // or that has to be HTTP/1.1 after all. The backend is as good
        // as it was, and by a hash it is where the request belongs.
        let connection_only = !retrying_status
            && (stale_connection
                || matches!(
                    e.etype(),
                    pingora::ErrorType::H2Error
                        | pingora::ErrorType::H2Downgrade
                        | pingora::ErrorType::InvalidH2
                ));
        enforce_proxy_retry_budget(
            ctx,
            &mut e,
            connection_only,
            retrying_status,
        );
        if !e.retry()
            && should_fallback_in_error_while_proxy(
                &e,
                session,
                ctx,
                stale_connection,
                retrying_status,
            )
        {
            ctx.upstream.fallback = true;
            ctx.upstream.retries = ctx.upstream.retries.saturating_add(1);
            e.set_retry(true);
        }
        if e.retry() {
            ctx.upstream.status = None;
            ctx.upstream.header_wait_started_at = None;
            if !connection_only && !retrying_credential {
                remember_failed_backend(ctx);
            }
        }
        e
    }
    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<pingora::Error>,
    ) -> Box<pingora::Error> {
        // The peer is the one `upstream_peer` just returned, whose address
        // it recorded on the context; no need to format it again.
        if let Some(upstream_instance) = &ctx.upstream.upstream_instance {
            upstream_instance.on_transport_failure(&ctx.upstream.address);
        }
        // As in `error_while_proxy`: no cookie for a backend that could
        // not be reached.
        ctx.upstream.sticky_cookie = None;
        let within_window = ctx
            .upstream
            .max_retry_window
            .is_none_or(|window| ctx.timing.created_at.elapsed() <= window);
        let may_retry = within_window
            && ctx
                .upstream
                .max_retries
                .is_some_and(|max_retries| ctx.upstream.retries < max_retries);
        // With no retry of the upstream left, or none set, the fallback of
        // the location, once: nothing of the request has been sent yet,
        // whatever its method.
        let may_fall_back = within_retry_window(ctx)
            && !ctx.upstream.fallback
            && (!ctx.upstream.status_retried
                || ctx
                    .upstream
                    .location_instance
                    .as_deref()
                    .is_some_and(LocationInstance::fallback_on_status))
            && ctx.upstream.location_instance.as_ref().is_some_and(
                |location| !location.fallback_upstream().is_empty(),
            );
        if !may_retry && !may_fall_back {
            return e;
        }
        if !may_retry {
            ctx.upstream.fallback = true;
        }
        ctx.upstream.retries += 1;
        remember_failed_backend(ctx);
        e.set_retry(true);
        e
    }
    /// Filters upstream request before sending.
    /// Adds proxy headers and performs any request modifications.
    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> upstream request filter");
        defer!(debug!(target: LOG_TARGET, "<-- upstream request filter"););
        // Ahead of the location's headers, which may say otherwise.
        #[cfg(feature = "tracing")]
        inject_trace_context(&self.name, ctx, upstream_response);
        apply_upstream_host_override(
            ctx.upstream.upstream_instance.as_deref(),
            upstream_response,
        )?;
        set_append_proxy_headers(session, ctx, upstream_response);
        close_unreusable_proxy_protocol_upstream(
            session,
            upstream_response,
            ctx,
        );
        // A cache that makes its key of a part of the query asks the
        // upstream with that part, so that what is stored under a key
        // can not depend on a parameter the key leaves out.
        if let Some(cache) = &ctx.cache
            && !cache.ask_with_key_query(upstream_response)
        {
            return Err(new_internal_error(
                400,
                "the query of the request can not be sent to the upstream",
            ));
        }
        if let Some(spec) = crate::slice::slice_spec(session) {
            crate::slice::apply_upstream_request_headers(
                spec,
                upstream_response,
            );
        }
        ctx.set_attempt_request_body_override(None);
        let mut attempt_body: Option<Bytes> = None;
        if let Some(features) = ctx.features.as_mut()
            && let Some(hooks) = features.upstream_attempt_hooks.as_mut()
        {
            let upstream_name = ctx.upstream.name.as_ref();
            let base_override = features.request_body_override.as_deref();
            for hook in hooks.iter_mut() {
                hook.prepare_upstream_request(
                    upstream_name,
                    upstream_response,
                )?;
                let current_body = attempt_body.as_deref().or(base_override);
                if let Some(next_body) =
                    hook.prepare_upstream_body(upstream_name, current_body)
                {
                    attempt_body = Some(next_body);
                }
            }
        }
        if attempt_body.is_some() {
            ctx.set_attempt_request_body_override(attempt_body);
        }
        if let Some(len) =
            ctx.effective_request_body_override().map(bytes::Bytes::len)
        {
            let _ = upstream_response.insert_header(
                http::header::CONTENT_LENGTH,
                itoa::Buffer::new().format(len),
            );
            upstream_response.remove_header(&http::header::TRANSFER_ENCODING);
        }
        ctx.upstream.header_wait_started_at = ctx
            .upstream
            .upstream_instance
            .as_ref()
            .is_some_and(|u| u.has_slow_threshold())
            .then(Instant::now);
        Ok(())
    }
    /// Filters request body chunks before sending upstream.
    /// Tracks payload size and enforces size limits.
    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> request body filter");
        defer!(debug!(target: LOG_TARGET, "<-- request body filter"););
        if let Some(buf) = body {
            ctx.state.payload_size += buf.len();
            // After a 101 this is no request body any more but the
            // client's half of the tunnel, which pingora still passes
            // through here. It is counted, as before, and not held to
            // `client_max_body_size`: a websocket was cut off once its
            // client had sent that many bytes in total.
            if session.was_upgraded() {
                return Ok(());
            }
            if let Some(location) = &ctx.upstream.location_instance {
                let size = location.client_body_size_limit();
                if size > 0 && ctx.state.payload_size > size {
                    return Err(new_internal_error(
                        413,
                        format!("Request Entity Too Large, max:{size}"),
                    ));
                }
            }
        }
        // The plugins that follow the body: a digest to check, a copy to
        // keep. Not what comes after a 101, which is no body.
        if session.was_upgraded() {
            return Ok(());
        }
        if ctx.upstream.header_wait_started_at.is_some()
            && ctx.upstream.status.is_none()
        {
            ctx.upstream.header_wait_started_at = Some(Instant::now());
        }
        if let Some(handlers) = ctx
            .features
            .as_mut()
            .and_then(|features| features.request_body_handlers.as_mut())
        {
            // No chunk is the end as well, as pingora has it.
            let end_of_stream = end_of_stream || body.is_none();
            for handler in handlers.iter_mut() {
                handler.handle(body.as_ref(), end_of_stream)?;
            }
        }
        if let Some(override_body) =
            ctx.effective_request_body_override().cloned()
        {
            if end_of_stream || body.is_none() {
                *body = Some(override_body);
            } else {
                *body = Some(Bytes::new());
            }
        }
        Ok(())
    }
    /// Generates cache keys for request caching.
    /// Combines:
    /// - Cache namespace
    /// - Request method
    /// - URL path and query
    /// - Optional custom prefix
    fn cache_key_callback(
        &self,
        session: &Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<CacheKey> {
        debug!(target: LOG_TARGET, "--> cache key callback");
        defer!(debug!(target: LOG_TARGET, "<-- cache key callback"););
        // Every request plugin has run by now: the query the key is made
        // of is the one of the request as they left it, and the upstream
        // is asked with the same.
        if let Some(cache) = ctx.cache.as_mut() {
            cache.settle_key_query(session.req_header());
        }
        let method = if crate::slice::is_slice_subrequest(session) {
            "GET"
        } else {
            session.req_header().method.as_ref()
        };
        let key = get_cache_key(ctx, method, session.req_header());
        debug!(
            target: LOG_TARGET,
            primary = key.primary_key_str(),
            // The namespace: it rides in user_tag now that CacheKey has no
            // namespace field of its own.
            user_tag = key.user_tag(),
            "cache key callback"
        );
        Ok(key)
    }

    /// Permit Pingora to serve an expired entry while its lock holder
    /// revalidates it in a background subrequest. The cache metadata still
    /// bounds this path to the origin's `stale-while-revalidate` window.
    fn should_serve_stale(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
        error: Option<&pingora::Error>,
    ) -> bool {
        let use_stale = ctx.cache.as_ref().and_then(|c| c.use_stale);
        let is_h2_writer =
            session.is_http2() && session.cache.is_cache_lock_writer();
        let stale = crate::cache::error_matches_use_stale(
            use_stale,
            error,
            is_h2_writer,
        );
        if stale && let Some(err) = error {
            // The stale response goes out in place of what a backend
            // failed to give: the cookie of a `sticky` upstream is
            // not to keep the client on that backend. A connection
            // that failed has dropped it already; a `5xx` (or other
            // status allowed by `use_stale`) comes here straight from
            // the response header, past every filter.
            ctx.upstream.sticky_cookie = None;
            // That status error is the one whose end goes unsaid when
            // served via `ServeFromCache`: see `cached_body_ends_unsaid`.
            ctx.state.stale_for_status =
                matches!(err.etype(), pingora::ErrorType::HTTPStatus(_));
        }
        stale
    }

    /// Determines if and how responses should be cached.
    /// Checks:
    /// - Cache-Control headers
    /// - TTL settings
    /// - Cache privacy settings
    /// - Custom cache control directives
    fn response_cache_filter(
        &self,
        session: &Session,
        resp: &ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<RespCacheable> {
        debug!(target: LOG_TARGET, "--> response cache filter");
        defer!(debug!(target: LOG_TARGET, "<-- response cache filter"););

        if let Some(spec) = crate::slice::slice_spec(session) {
            return crate::slice::evaluate_slice_response_cacheability(
                spec, session, resp, ctx,
            );
        }

        if ctx.cache.as_ref().is_some_and(|c| c.min_uses_blocked) {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Deferred));
        }

        // RFC 9111 §4.1: `Vary: *` never matches a later request, so the
        // response cannot be reused; pingora does not check this itself.
        if has_vary_star(&resp.headers) {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "vary *",
            )));
        }
        // A cookie is set for the client that asked. Stored, the same
        // cookie - a session id, say - would go to everyone served from
        // the cache. To cache such a response, remove the header first
        // with a `response_headers` plugin in `upstream` mode.
        if resp.headers.contains_key(http::header::SET_COOKIE) {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "set-cookie",
            )));
        }

        let (
            check_cache_control,
            max_ttl,
            stale_while_revalidate,
            stale_if_error,
        ) = ctx.cache.as_ref().map_or((false, None, None, None), |c| {
            (
                c.check_cache_control,
                c.max_ttl,
                c.stale_while_revalidate,
                c.stale_if_error,
            )
        });
        let defaults =
            crate::cache::meta_defaults(stale_while_revalidate, stale_if_error);
        // The lifetimes the plugin gives a response that names none.
        let own_ttl = ctx.cache.as_ref().and_then(|c| {
            (c.default_ttl.is_some() || c.status_ttl.is_some())
                .then(|| (c.default_ttl, c.status_ttl.clone()))
        });

        let mut cc = CacheControl::from_resp_headers(resp);

        // RFC 9111 §3.5: the response to a request with credentials is the
        // requester's own unless the origin marks it as shareable (`public`,
        // `s-maxage` or `must-revalidate`). Checked here, on what the
        // origin sent: the `max_ttl` cap below adds an `s-maxage` of its
        // own, which must not count as that permission.
        //
        // By the request as it is now, which is as the upstream gets it:
        // a plugin that authenticates it and takes the header off
        // (`hide_credentials`) leaves a request the upstream can not tell
        // from anybody's, and its response is stored like any other. The
        // documentation of the `cache` plugin says so.
        if session
            .req_header()
            .headers
            .contains_key(http::header::AUTHORIZATION)
            && !cc
                .as_ref()
                .is_some_and(|c| c.allow_caching_authorized_req())
        {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "authorization",
            )));
        }

        if let Some(c) = &mut cc {
            // delegate all complex validation and modification logic to the helper function
            if let Err(reason) = crate::cache::process_cache_control(c, max_ttl)
            {
                return Ok(RespCacheable::Uncacheable(reason));
            }
        } else if check_cache_control {
            // if Cache-Control header is required but it doesn't exist or parsing fails
            return Ok(RespCacheable::Uncacheable(
                NoCacheReason::OriginNotCache,
            ));
        }

        // A response whose origin names no lifetime gets the plugin's:
        // `status_ttl` for its status, `default_ttl` for the statuses
        // that are kept by default. Only then: what the origin says
        // about its own response comes first, as it does for the one
        // second there is without these.
        if let Some((default_ttl, status_ttl)) = own_ttl
            && !crate::cache::names_a_lifetime(cc.as_ref(), resp)
        {
            return Ok(crate::cache::limit_freshness(
                crate::cache::cacheable_for(
                    cc.as_ref(),
                    resp,
                    crate::cache::own_lifetime(
                        resp.status,
                        default_ttl,
                        status_ttl.as_deref().map(Vec::as_slice),
                        crate::cache::default_fresh_duration,
                    ),
                    &defaults,
                ),
                max_ttl,
            ));
        }

        Ok(crate::cache::limit_freshness(
            resp_cacheable(cc.as_ref(), resp.clone(), false, &defaults),
            max_ttl,
        ))
    }

    /// A client that asked for a checked copy, where the `cache` plugin
    /// lets clients ask (`respect_client_no_cache`), has what is cached
    /// taken as expired: it is revalidated with the origin, and stays the
    /// stored copy when the origin answers `304`.
    async fn cache_hit_filter(
        &self,
        _session: &mut Session,
        _meta: &CacheMeta,
        _hit_handler: &mut HitHandler,
        _is_fresh: bool,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<Option<ForcedFreshness>> {
        // Also for what has expired and would be served while it is
        // being refreshed (`stale-while-revalidate`): that is a copy
        // which was not checked either.
        let revalidate = ctx.cache.as_ref().is_some_and(|c| c.revalidate);
        Ok(revalidate.then_some(ForcedFreshness::ForceExpired))
    }

    /// Turns the origin's `Vary` header into pingora's variance key, so each
    /// combination of the named request headers gets its own cache slot.
    /// pingora calls this both when filling the cache and on every lookup.
    fn cache_vary_filter(
        &self,
        meta: &CacheMeta,
        ctx: &mut Self::CTX,
        req: &RequestHeader,
    ) -> Option<HashBinary> {
        let allowed = ctx
            .cache
            .as_ref()
            .and_then(|cache| cache.vary_headers.as_deref())
            .map(Vec::as_slice);
        cache_variance(meta.headers(), req, allowed)
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> response filter");
        defer!(debug!(target: LOG_TARGET, "<-- response filter"););
        if is_interim_response(upstream_response.status) {
            return Ok(());
        }
        if let Some(spec) = crate::slice::slice_spec(session) {
            spec.record_header_snapshot(upstream_response, session);
            return Ok(());
        }
        if session.cache.enabled() {
            crate::cache::handle_cache_headers(session, upstream_response, ctx);
        }

        // The ids of this request. Set here, on what goes to the client,
        // and not in `upstream_response_filter`: what is set there is
        // stored with a cached response, and every hit then carried the
        // ids of the request that filled the cache.
        #[cfg(feature = "tracing")]
        inject_telemetry_headers(ctx, upstream_response);
        if let Some(id) = &ctx.state.request_id {
            let _ = upstream_response
                .insert_header(&HTTP_HEADER_NAME_X_REQUEST_ID, id);
        }

        // call response plugin
        self.handle_response_plugin(session, ctx, upstream_response)
            .await?;

        // The cookie of a `sticky` upstream, for a client that has none
        // for the backend it was given. Here and not on the upstream's
        // response as it comes in: that one is what a cache keeps, and
        // the cookie of one client is not for the next.
        if let Some(cookie) = ctx.upstream.sticky_cookie.take() {
            let secure = if ctx.conn.tls_version.is_some() {
                "; Secure"
            } else {
                ""
            };
            let _ = upstream_response.append_header(
                http::header::SET_COOKIE,
                format!("{cookie}; Path=/; HttpOnly; SameSite=Lax{secure}"),
            );
        }

        // add server-timing response header
        if self.runtime.load().enable_server_timing {
            let _ = upstream_response
                .insert_header("server-timing", ctx.generate_server_timing());
        }
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()> {
        debug!(target: LOG_TARGET, "--> upstream response filter");
        defer!(debug!(target: LOG_TARGET, "<-- upstream response filter"););
        if is_interim_response(upstream_response.status) {
            return Ok(());
        }
        let header_latency = ctx
            .upstream
            .header_wait_started_at
            .take()
            .map(|started_at| started_at.elapsed());
        if let Some(upstream_instance) = &ctx.upstream.upstream_instance {
            upstream_instance.on_response_with_latency(
                &ctx.upstream.address,
                upstream_response.status,
                header_latency,
            );
        }
        record_slow_recent_event(
            &self.name,
            session,
            upstream_response.status,
            header_latency,
            ctx,
        );
        ctx.upstream.status = Some(upstream_response.status);

        let retry_cred =
            should_retry_credential(session, ctx, upstream_response.status);
        if retry_cred
            || should_retry_upstream_status(
                session,
                ctx,
                upstream_response.status,
            )
            || should_fallback_on_status(session, ctx, upstream_response.status)
        {
            ctx.state.retrying_credential = retry_cred;
            ctx.upstream.status_retried = true;
            ctx.state.retrying_status = true;
            #[cfg(feature = "tracing")]
            finish_otel_upstream_span(ctx, true);
            ctx.timing.upstream_processing = None;
            ctx.timing.upstream_first_body = None;
            let mut err = pingora::Error::explain(
                pingora::ErrorType::HTTPStatus(
                    upstream_response.status.as_u16(),
                ),
                "retryable upstream status",
            );
            err.as_up();
            err.set_retry(true);
            return Err(err);
        }

        if let Some(err) =
            stale_error_for_non_5xx(session, ctx, upstream_response.status)
        {
            #[cfg(feature = "tracing")]
            finish_otel_upstream_span(ctx, true);
            return Err(err);
        }

        // A plugin may stop the response here, for the proxy to answer
        // in its place (`error_page` with `intercept`). The upstream has
        // answered all the same: its status, its timing and the count of
        // the backend are recorded before that error is passed on. Left
        // with `?` they were not, and to the circuit breaker a backend
        // answering nothing but `503` had no result at all.
        let plugin_result = self.handle_upstream_response_plugin(
            session,
            ctx,
            upstream_response,
        );

        if ctx.state.status.is_none() {
            ctx.state.status = Some(upstream_response.status);
            // start to get upstream response data
            ctx.timing.upstream_response =
                Some(get_start_time(&ctx.timing.created_at));
        }

        ctx.timing.upstream_processing = get_latency(
            &ctx.timing.created_at,
            &ctx.timing.upstream_processing,
        );

        // A response that is answered by the location's page is not one
        // the cache will keep, and the requests that wait for it at the
        // cache lock are told so, as for any response that is not
        // cacheable: each asks the upstream itself. Left to the error
        // path, the lock was handed on as after a failure, to one waiter
        // at a time, and the requests for a url that answers `404` went
        // to the upstream in single file.
        if let Err(e) = &plugin_result
            && pingap_core::is_upstream_status_error(e)
            && session.cache.enabled()
        {
            session.cache.disable(NoCacheReason::OriginNotCache);
        }

        plugin_result
    }

    /// Filters upstream response body chunks.
    /// Records timing metrics and finalizes spans.
    fn upstream_response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<Option<std::time::Duration>> {
        debug!(target: LOG_TARGET, "--> upstream response body filter");
        defer!(debug!(target: LOG_TARGET, "<-- upstream response body filter"););

        // The first of the body as the upstream sent it, before a plugin
        // holds it back (one that buffers the whole of it leaves nothing
        // here until the end). Taken once: a time that is still the
        // negative start of the measure. After a 101 these bytes are the
        // upgraded protocol, whose first frame may come hours later, and
        // no body.
        if !session.was_upgraded()
            && body.as_ref().is_some_and(|body| !body.is_empty())
            && ctx
                .timing
                .upstream_first_body
                .is_some_and(|start| start < 0)
        {
            ctx.timing.upstream_first_body = get_latency(
                &ctx.timing.created_at,
                &ctx.timing.upstream_first_body,
            );
        }

        self.handle_upstream_response_body_plugin(
            session,
            ctx,
            body,
            end_of_stream,
        )?;

        if end_of_stream {
            ctx.timing.upstream_response = get_latency(
                &ctx.timing.created_at,
                &ctx.timing.upstream_response,
            );

            #[cfg(feature = "tracing")]
            finish_otel_upstream_span(ctx, false);
            // self.finalize_upstream_session(ctx);
        }
        Ok(None)
    }

    fn range_header_filter(
        &self,
        session: &mut Session,
        resp: &mut ResponseHeader,
        _ctx: &mut Self::CTX,
    ) -> pingora::proxy::RangeType {
        if let Some(spec) = crate::slice::slice_spec(session).cloned() {
            return crate::slice::slice_range_header_filter(
                &spec, session, resp,
            );
        }
        pingora::proxy::range_header_filter(
            session.req_header(),
            resp,
            Some(200),
        )
    }

    /// Final filter for response body before sending to client.
    /// Handles response body modifications and compression.
    fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<Option<std::time::Duration>>
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> response body filter");
        defer!(debug!(target: LOG_TARGET, "<-- response body filter"););
        if ctx.state.internal_subrequest {
            return Ok(None);
        }
        // The plugins are told where the body ends also where pingora
        // does not say: a plugin that holds the body until then
        // (`sub_filter`) would not let go of it.
        let end_of_stream = end_of_stream
            || (cached_body_ends_unsaid(
                session.cache.phase(),
                ctx.state.stale_for_status,
            ) && !session
                .req_header()
                .headers
                .contains_key(http::header::RANGE)
                && pingap_cache::is_hit_read_to_the_end(
                    session.cache.hit_handler().as_any(),
                ));
        // Once: a plugin that writes what it has held at the end would
        // write it again, should the end be said here and by pingora.
        let end_of_stream = end_of_stream && !ctx.state.body_end_said;
        ctx.state.body_end_said |= end_of_stream;
        self.handle_response_body_plugin(session, ctx, body, end_of_stream)?;
        // What a `bandwidth_limit` plugin of the location allows this
        // response: pingora holds the chunk back for as long as is said
        // here. By what goes out, after the plugins that change the body.
        // Not what follows a 101: that is the other protocol's own
        // traffic, a websocket's frames, and no body to pace. Nor a
        // subrequest: that is the proxy itself, fetching a cached
        // response anew in the background while the client has its
        // answer from the cache (`stale-while-revalidate`). Paced, the
        // fetch took as long as a download and held the cache lock of the
        // entry all the while.
        if session.was_upgraded() || session.subrequest_ctx.is_some() {
            return Ok(None);
        }
        // The wait before a chunk is for what was sent before it: the
        // first goes out at once. And nothing waits before a byte of
        // the body is out, which is when the header is. pingora filters
        // all it has read from the upstream in one go and writes it
        // afterwards, and the header of a response with a length stays
        // in the write buffer until a part of the body follows it: a
        // wait for a chunk held the header back with it, and a client
        // limited to 100 kB a second saw no status for more than two
        // seconds. What goes out first is counted, and what follows
        // waits for it.
        let delay = match (&mut ctx.features, body.as_ref()) {
            (Some(features), Some(body)) => features
                .body_pace
                .as_mut()
                .and_then(|pace| pace.delay_before(body.len())),
            _ => None,
        };
        Ok(delay.filter(|_| session.body_bytes_sent() > 0))
    }

    /// Handles proxy failures and generates appropriate error responses.
    /// Error handling for:
    /// - Upstream failures (502)
    /// - Downstream read timeouts (408)
    /// - Malformed request headers (400)
    /// - A client that went away (499, nothing is written)
    /// Generates error pages using configured template
    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &pingora::Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy
    where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> fail to proxy");
        defer!(debug!(target: LOG_TARGET, "<-- fail to proxy"););
        let server_session = session.as_mut();

        let (code, client_gone) = classify_proxy_error(e);
        let error_type = e.etype().as_str();
        // Counted here, where the error says whose it is: by the end of
        // the request a failed upstream is one more `502`.
        #[cfg(feature = "tracing")]
        if ctx.state.counted_in_prometheus
            && let Some(prom) = self.prometheus.get()
            && e.esource() == &pingora::ErrorSource::Upstream
            && !matches!(e.etype(), pingora::ErrorType::HTTPStatus(_))
        {
            prom.on_upstream_error(&ctx.upstream.name);
        }
        // A final response header is already out (pingora counts a 101 as
        // final too): the status the client saw stays on record, and no
        // page goes after it, the rule of pingora's own
        // `write_error_response`. Writing anyway would have the header
        // dropped with a warning and the page appended to the body.
        let response_started =
            server_session.response_written().is_some_and(|resp| {
                !resp.status.is_informational() || resp.status == 101
            });
        if !response_started {
            ctx.state.status = Some(
                StatusCode::from_u16(code)
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            );
        }

        let req_header = server_session.req_header();
        let user_agent = req_header
            .headers
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok());
        let method = req_header.method.as_str();
        let host = pingap_core::get_host(req_header).unwrap_or_default();
        let path = req_header.uri.path();
        // The one line per failure; pingora's own is suppressed, see
        // `suppress_error_log`.
        if client_gone {
            // Nothing to fix on this side, and nobody left to answer.
            info!(
                target: LOG_TARGET,
                error = %e,
                remote_addr = ctx.conn.remote_addr.as_deref(),
                client_ip = ctx.conn.client_ip.as_deref(),
                user_agent,
                error_type,
                method,
                host,
                path,
                status = code,
                "client gone, no response sent"
            );
        } else if pingap_core::is_upstream_status_error(e) {
            // The upstream answered, and the location answers that status
            // with a page of its own (`error_page` with `intercept`).
            // Nothing failed on this side, and the request is in the
            // access log with its status like any other.
            debug!(
                target: LOG_TARGET,
                method,
                host,
                path,
                status = code,
                "upstream status answered with the page of the location"
            );
        } else if code < 500 {
            // The request's fault, or nothing's: no location for the host,
            // a body over the limit, a location at its `max_processing`.
            // An error in the log for each of these was a line per request
            // of whoever was scanning or being throttled, with nothing in
            // it to fix on this side.
            info!(
                target: LOG_TARGET,
                error = %e,
                remote_addr = ctx.conn.remote_addr.as_deref(),
                client_ip = ctx.conn.client_ip.as_deref(),
                user_agent,
                error_type,
                method,
                host,
                path,
                status = code,
                response_started,
                "request refused"
            );
        } else {
            error!(
                target: LOG_TARGET,
                error = %e,
                remote_addr = ctx.conn.remote_addr.as_deref(),
                client_ip = ctx.conn.client_ip.as_deref(),
                user_agent,
                error_type,
                method,
                host,
                path,
                status = code,
                response_started,
                "fail to proxy"
            );
        }
        if client_gone || response_started {
            return FailToProxy {
                error_code: code,
                can_reuse_downstream: false,
            };
        }

        let mut resp = error_response_header(code);
        let message = client_error_message(e, code);
        // The page of the location, where a plugin of it has one for
        // this status (`error_page`), and the page of the server
        // otherwise. Asked of every plugin of the location, also those
        // behind the one that refused the request: the list is there
        // from the moment the location is found.
        let own_page = StatusCode::from_u16(code).ok().and_then(|status| {
            ctx.plugins.as_ref()?.iter().find_map(|(_, plugin)| {
                plugin.error_page(session, status, message)
            })
        });
        let (content_type, buf) = own_page.unwrap_or_else(|| {
            let runtime = self.runtime.load();
            let content = runtime.error_template.render(
                pingap_util::get_pkg_version(),
                message,
                error_type,
            );
            let content_type = if runtime.error_template.is_json() {
                "application/json; charset=utf-8"
            } else {
                "text/html; charset=utf-8"
            };
            (
                http::HeaderValue::from_static(content_type),
                Bytes::from(content),
            )
        });
        let _ = resp
            .insert_header(http::header::CONTENT_TYPE, content_type.clone());
        let _ = resp.insert_header("X-Pingap-EType", error_type);
        // The page of a request that had a location is a response of that
        // location: the plugins that set headers on what other plugins
        // answer set them here as well. A `502` without the CORS headers
        // is withheld from the page by the browser, which then reports a
        // failed request and not the status, and a security header is no
        // less wanted on an error. A plugin that fails at it is no reason
        // to leave the client without the page.
        if let Err(e) =
            pingap_core::decorate_plugin_response(session, ctx, &mut resp).await
        {
            error!(
                target: LOG_TARGET,
                error = %e,
                "set the headers of the location on the error page fail"
            );
        }
        // After the plugins: how long the page is and what it is are not
        // theirs to say. A rule that takes `Content-Length` off every
        // response would leave this one with no end but the connection's.
        let _ = resp
            .insert_header(http::header::CONTENT_LENGTH, buf.len().to_string());
        let _ = resp.insert_header(http::header::CONTENT_TYPE, content_type);
        let server_session = session.as_mut();

        // The connection is as good as it was when the request was refused
        // by one of the filters - no location for it, a plugin or a limit
        // saying no - and is all read: the answer is a complete response
        // like any other, and the next request can follow it. Every error
        // page used to close the connection, so a client that was refused
        // came back with a new connection for each request, a TLS
        // handshake included.
        //
        // Not past the filters. pingora closes the connection after a
        // request that failed on its way to an upstream whatever is
        // answered here, and the page has to say so: told `keep-alive`, a
        // client sends its next request into a connection that is gone.
        // Nor with some of the request body still to come: it is not read
        // for the sake of a request that failed.
        let can_reuse_downstream = !ctx.state.proxying
            && e.esource() != &pingora::ErrorSource::Downstream
            && server_session.is_body_done();
        if !can_reuse_downstream {
            server_session.set_keepalive(None);
        }

        let header_written = server_session
            .write_response_header(Box::new(resp))
            .await
            .map_err(|e| {
                error!(
                    target: LOG_TARGET,
                    error = %e,
                    "send error response to downstream fail"
                );
            })
            .is_ok();

        // The page is the body of a GET. A HEAD is told its length and
        // gets none of it: HTTP/1.1 drops what is written after the header
        // of such a response, HTTP/2 does not, and the client reset the
        // stream with a protocol error instead of reading the status.
        let is_head = server_session.req_header().method == http::Method::HEAD;
        let body = if is_head { Bytes::new() } else { buf };
        let written = server_session.write_response_body(body, true).await;
        FailToProxy {
            error_code: code,
            can_reuse_downstream: can_reuse_downstream
                && header_written
                && written.is_ok(),
        }
    }
    /// pingora logs every proxy failure itself through the `log` crate,
    /// which pingap bridges into its own output, so each one showed up
    /// twice: once from `fail_to_proxy` with the client, the request and
    /// the error type, and once more from pingora with only the request
    /// summary. The first line covers the second, so pingora's is dropped.
    fn suppress_error_log(
        &self,
        _session: &Session,
        _ctx: &Self::CTX,
        _error: &pingora::Error,
    ) -> bool {
        true
    }
    /// Performs request logging and cleanup after request completion.
    /// Handles:
    /// - Request counting cleanup
    /// - Compression statistics
    /// - Prometheus metrics
    /// - OpenTelemetry span completion
    /// - Access logging
    async fn logging(
        &self,
        session: &mut Session,
        e: Option<&pingora::Error>,
        ctx: &mut Self::CTX,
    ) where
        Self::CTX: Send + Sync,
    {
        debug!(target: LOG_TARGET, "--> logging");
        defer!(debug!(target: LOG_TARGET, "<-- logging"););
        if let Some(spec) = crate::slice::slice_spec(session).cloned() {
            crate::slice::finish_subrequest_logging(&spec, session, e, ctx)
                .await;
            return;
        }
        let request_elapsed = ctx.timing.created_at.elapsed();
        ctx.timing.completed_elapsed = Some(request_elapsed);
        end_request();
        self.counters.processing.fetch_sub(1, Ordering::Relaxed);
        if let Some(location) = &ctx.upstream.location_instance {
            location.on_response();
        }
        // get from cache does not connect to upstream
        if let Some(upstream_instance) = &ctx.upstream.upstream_instance {
            ctx.upstream.processing_count = Some(upstream_instance.completed());
        }
        // The status the client was sent, when it was sent one. What was
        // noted on the way is the upstream's, and that is another status
        // whenever the response comes from the cache: an upstream that
        // answers a revalidation with 304 had the log and the metrics say
        // 304 for a client that got the stored 200.
        if let Some(header) = session.response_written()
            && !is_interim_response(header.status)
        {
            ctx.state.status = Some(header.status);
        }
        #[cfg(feature = "tracing")]
        finish_otel_upstream_span(ctx, e.is_some());

        if let Some(c) =
            session.downstream_modules_ctx.get::<ResponseCompression>()
            && c.is_enabled()
            && let Some((algorithm, in_bytes, out_bytes, took)) = c.get_info()
        {
            let features = ctx.features.get_or_insert_default();
            features.compression_stat = Some(CompressionStat {
                algorithm: algorithm.to_string(),
                in_bytes,
                out_bytes,
                duration: took,
            });
        }
        // Every request, matched or not: `on_request_start` ran for all of
        // them in `early_request_filter`, and this is what pairs with it.
        #[cfg(feature = "tracing")]
        if ctx.state.counted_in_prometheus
            && let Some(prom) = self.prometheus.get()
        {
            prom.after(session, ctx);
        }
        // Not the requests of the admin, nor the one the cache makes in
        // the background to refresh what it serves stale: no client sent
        // that one.
        if !ctx.state.admin && session.subrequest_ctx.is_none() {
            if let Some(cache_info) = ctx.cache.as_mut()
                && cache_info.slice.is_none()
                && let Some(observer) = cache_info.observer.take()
            {
                observer.on_cache_phase(session.cache.phase());
            }
            record_request_telemetry(
                &self.name,
                session,
                e,
                ctx,
                request_elapsed.as_millis() as u64,
            );
        }

        #[cfg(feature = "tracing")]
        set_otel_request_attrs(session, ctx);

        let runtime = self.runtime.load();
        if let Some(p) = &runtime.log_parser {
            // Before the line is made: a request that is not logged
            // costs no formatting.
            if let Some(filter) = &runtime.log_filter {
                // What the client asked for, not what a rewrite of the
                // location made of it.
                let uri = ctx
                    .features
                    .as_ref()
                    .and_then(|features| features.original_uri.as_ref())
                    .unwrap_or(&session.req_header().uri);
                let target = uri
                    .path_and_query()
                    .map_or(uri.path(), |value| value.as_str());
                let status =
                    ctx.state.status.map_or(0, |status| status.as_u16());
                if !filter.allows(target, status, request_elapsed) {
                    return;
                }
            }
            let buf = p.format(session, ctx);
            self.write_access_log(buf, runtime.access_log_to_application);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_log_sink_key;
    use crate::server_conf::parse_from_conf;
    use ahash::AHashMap;
    use pingap_certificate::{DynamicCertificates, TlsCertificate};
    use pingap_config::{PingapConfig, new_file_config_manager};
    use pingap_core::{CacheInfo, Ctx, Plugin, UpstreamInfo};
    use pingap_location::Location;
    use pingap_location::LocationStats;
    use pingora::http::ResponseHeader;
    use pingora::protocols::tls::SslDigest;
    use pingora::protocols::tls::SslDigestExtension;
    use pingora::protocols::{Digest, TimingDigest};
    use pingora::proxy::{ProxyHttp, Session};
    use pingora::server::configuration;
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_test::io::Builder;

    #[test]
    fn test_get_digest_detail() {
        use pingap_core::get_digest_detail;
        let digest = Digest {
            timing_digest: vec![Some(TimingDigest {
                established_ts: SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_secs(10))
                    .unwrap(),
                ..Default::default()
            })],
            ssl_digest: Some(Arc::new(SslDigest {
                cipher: "123".into(),
                version: "1.3".into(),
                organization: None,
                serial_number: None,
                cert_digest: vec![],
                extension: SslDigestExtension::default(),
            })),
            ..Default::default()
        };
        let result = get_digest_detail(&digest);
        assert_eq!(10000, result.tcp_established);
        assert_eq!("1.3", result.tls_version.unwrap_or_default());
    }

    const TEST_TOML: &str = r###"
[upstreams.charts]
# upstream address list
addrs = ["127.0.0.1:5000"]


[upstreams.diving]
addrs = ["127.0.0.1:5001"]


[locations.lo]
# upstream of location (default none)
upstream = "charts"

# location match path (default none)
path = "/"

# location match host, multiple domain names are separated by commas (default none)
host = ""

# set headers to request (default none)
includes = ["proxySetHeader"]

# add headers to request (default none)
proxy_add_headers = ["name:value"]


# the weigh of location (default none)
weight = 1024


# plugin list for location
plugins = ["pingap:requestId", "stats"]

[servers.test]
# server linsten address, multiple addresses are separated by commas (default none)
addr = "0.0.0.0:6188"

# access log format (default none)
access_log = "tiny"

# the locations for server
locations = ["lo"]

# the threads count for server (default 1)
threads = 1

[plugins.stats]
value = "/stats"
category = "stats"

[storages.authToken]
category = "secret"
secret = "123123"
value = "PLpKJqvfkjTcYTDpauJf+2JnEayP+bm+0Oe60Jk="

[storages.proxySetHeader]
category = "config"
value = 'proxy_set_headers = ["name:value"]'
        "###;

    /// Creates a test server from `toml_data` (normally `TEST_TOML`).
    /// Pass a plugin provider to exercise the plugin chain; the default one
    /// resolves nothing, which is enough for tests that ignore plugins.
    fn new_server_from(
        toml_data: &str,
        plugin_provider: Option<Arc<dyn PluginProvider>>,
    ) -> Server {
        let pingap_conf = PingapConfig::new(toml_data.as_ref(), false).unwrap();

        let location = Arc::new(
            Location::new("lo", pingap_conf.locations.get("lo").unwrap())
                .unwrap(),
        );
        let upstreams: AHashMap<String, Arc<Upstream>> = pingap_conf
            .upstreams
            .iter()
            .map(|(name, conf)| {
                (
                    name.clone(),
                    Arc::new(Upstream::new(name, conf, None).unwrap()),
                )
            })
            .collect();

        // Every name resolves, to a plugin that does nothing: a name that
        // does not resolve fails the request.
        struct NoopPlugin;
        impl Plugin for NoopPlugin {}
        struct TmpPluginLoader {}
        impl PluginProvider for TmpPluginLoader {
            fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                Some(Arc::new(NoopPlugin))
            }
        }
        let plugin_provider =
            plugin_provider.unwrap_or_else(|| Arc::new(TmpPluginLoader {}));
        struct TmpLocationLoader {
            location: Arc<Location>,
        }
        impl LocationProvider for TmpLocationLoader {
            fn get(&self, _name: &str) -> Option<Arc<Location>> {
                Some(self.location.clone())
            }
            fn stats(&self) -> HashMap<String, LocationStats> {
                HashMap::new()
            }
        }
        // An upstream of the config by its name, and `charts` for any
        // other name.
        struct TmpUpstreamLoader {
            upstreams: AHashMap<String, Arc<Upstream>>,
        }
        impl UpstreamProvider for TmpUpstreamLoader {
            fn get(&self, name: &str) -> Option<Arc<Upstream>> {
                self.upstreams
                    .get(name)
                    .or_else(|| self.upstreams.get("charts"))
                    .cloned()
            }
            fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                vec![("charts".to_string(), self.upstreams["charts"].clone())]
            }
        }
        struct TmpServerLocationsLoader {
            route: Arc<crate::ServerLocationRoute>,
        }
        impl ServerLocationsProvider for TmpServerLocationsLoader {
            fn get(
                &self,
                _name: &str,
            ) -> Option<Arc<crate::ServerLocationRoute>> {
                Some(self.route.clone())
            }
        }

        struct TmpCertificateLoader {}
        impl CertificateProvider for TmpCertificateLoader {
            fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
                None
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                Arc::new(AHashMap::new())
            }
            fn store(&self, _data: DynamicCertificates) {}
        }

        let confs = parse_from_conf(pingap_conf);
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();

        Server::new(
            &confs[0],
            AppContext {
                logger: None,
                config_manager: Arc::new(
                    new_file_config_manager(&file.path().to_string_lossy())
                        .unwrap(),
                ),
                server_locations_provider: Arc::new({
                    let location_for_index = location.clone();
                    let route = crate::ServerLocationRoute::build(
                        vec!["lo".to_string()],
                        move |_| Some(location_for_index.clone()),
                    );
                    TmpServerLocationsLoader {
                        route: Arc::new(route),
                    }
                }),
                location_provider: Arc::new(TmpLocationLoader { location }),
                upstream_provider: Arc::new(TmpUpstreamLoader { upstreams }),
                plugin_provider,
                certificate_provider: Arc::new(TmpCertificateLoader {}),
            },
        )
        .unwrap()
    }

    fn new_server_with(
        plugin_provider: Option<Arc<dyn PluginProvider>>,
    ) -> Server {
        new_server_from(TEST_TOML, plugin_provider)
    }

    fn new_server() -> Server {
        new_server_with(None)
    }

    /// The two halves of an in-memory connection carrying `request`, for
    /// the paths that write a response. The `tokio_test` mock used
    /// elsewhere panics on any write it was not told to expect, which is
    /// what the "nothing is written" tests rely on.
    async fn new_duplex_session(
        request: &str,
    ) -> (Session, tokio::io::DuplexStream) {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client.write_all(request.as_bytes()).await.unwrap();
        let mut session = Session::new_h1(Box::new(server));
        session.read_request().await.unwrap();
        (session, client)
    }

    /// Everything the server wrote; `session` has to be dropped first so
    /// the client sees the end of the stream.
    async fn read_response(mut client: tokio::io::DuplexStream) -> String {
        let mut buf = vec![];
        client.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn test_keepalive_reuse_signal() {
        let server = new_server();
        let input_header =
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::new();

        // A fresh request knows nothing about reuse until pingora says so.
        assert_eq!(false, ctx.conn.reused);
        assert_eq!(1, ctx.conn.requests_on_connection);
        // Always hand a marker back, or the next request's hook never runs.
        let carried = server
            .persist_connection_context(&session, &ctx)
            .expect("a marker must be carried to the next request");
        server.on_connection_reuse(&mut session, &mut ctx, carried);
        assert_eq!(true, ctx.conn.reused);
        assert_eq!(2, ctx.conn.requests_on_connection);
    }

    #[test]
    fn test_new_h2_options() {
        // Nothing configured: hand pingora `None` so its bounded defaults
        // apply exactly as shipped, rather than a copy we might drift from.
        let mut server = new_server();
        assert_eq!(true, server.new_h2_options().is_none());

        // Any single knob is enough to build an explicit options set.
        server.h2_max_concurrent_streams = Some(256);
        assert_eq!(true, server.new_h2_options().is_some());
        server.h2_max_concurrent_streams = None;
        server.h2_initial_connection_window_size = Some(4 * 1024 * 1024);
        assert_eq!(true, server.new_h2_options().is_some());

        // The idle timeout lives on HttpServerOptions, not on H2Options.
        server.h2_initial_connection_window_size = None;
        server.h2_idle_timeout = Some(Duration::from_secs(120));
        assert_eq!(true, server.new_h2_options().is_none());
    }

    #[test]
    fn test_new_server() {
        let server = new_server();
        let services = server
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();

        assert_eq!("Pingora HTTP Proxy Service", services.lb.name());
    }

    /// The compression module of the server is the type the compression
    /// plugin looks up: to a lookup of another type it is not there, and
    /// compression is off without a word.
    #[test]
    fn test_downstream_compression_module_is_the_plugins() {
        let server = new_server();
        let mut modules = HttpModules::new();
        server.init_downstream_modules(&mut modules);
        let ctx = modules.build_ctx();
        assert_eq!(true, ctx.get::<ResponseCompression>().is_some());
    }

    #[test]
    fn test_downstream_modules_always_register_grpc_web() {
        let server = new_server();
        assert_eq!(false, server.runtime.load().enabled_grpc_web);
        let mut modules = HttpModules::new();
        server.init_downstream_modules(&mut modules);
        let ctx = modules.build_ctx();
        assert_eq!(true, ctx.get::<GrpcWebBridge>().is_some());
        assert_eq!(true, ctx.get::<ResponseCompression>().is_some());
    }

    #[tokio::test]
    async fn test_early_request_filter() {
        let server = new_server();

        let headers = [""].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!("lo", ctx.upstream.location.as_ref());
    }

    /// Stands in for a plugin that gates a request, e.g. `basic_auth`. It only
    /// counts, so a test can tell "the chain ran" from "the chain was skipped"
    /// without the session having to write a response.
    #[derive(Default)]
    struct CountingPlugin {
        request_calls: Arc<AtomicUsize>,
        body_calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Plugin for CountingPlugin {
        fn handles_response_body(&self) -> bool {
            true
        }

        fn handles_upstream_response_body(&self) -> bool {
            true
        }

        async fn handle_request(
            &self,
            _step: PluginStep,
            _session: &mut Session,
            _ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            self.request_calls.fetch_add(1, Ordering::SeqCst);
            Ok(RequestPluginResult::Continue)
        }

        fn handle_response_body(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _body: &mut Option<bytes::Bytes>,
            _end_of_stream: bool,
        ) -> pingora::Result<ResponseBodyPluginResult> {
            self.body_calls.fetch_add(1, Ordering::SeqCst);
            Ok(ResponseBodyPluginResult::Unchanged)
        }

        fn handle_upstream_response_body(
            &self,
            _session: &mut Session,
            _ctx: &mut Ctx,
            _body: &mut Option<bytes::Bytes>,
            _end_of_stream: bool,
        ) -> pingora::Result<ResponseBodyPluginResult> {
            self.body_calls.fetch_add(1, Ordering::SeqCst);
            Ok(ResponseBodyPluginResult::Unchanged)
        }
    }

    struct CountingPluginProvider {
        plugin: Arc<dyn Plugin>,
    }
    impl PluginProvider for CountingPluginProvider {
        fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
            Some(self.plugin.clone())
        }
    }

    /// Server plus the counters of the single plugin every location resolves to.
    fn new_server_counting() -> (Server, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let plugin = CountingPlugin::default();
        let request_calls = plugin.request_calls.clone();
        let body_calls = plugin.body_calls.clone();
        let server = new_server_with(Some(Arc::new(CountingPluginProvider {
            plugin: Arc::new(plugin),
        })));
        (server, request_calls, body_calls)
    }

    /// Regression for the pre-auth bypass reported in #215.
    ///
    /// `get_context_plugins` used to return `None` when `session.is_upgrade_req()`,
    /// leaving `ctx.plugins` empty for the whole request and turning every plugin
    /// step into a no-op — authentication included. pingora treats any HTTP/1.1
    /// request carrying an `Upgrade` header as an upgrade request without looking
    /// at the value, so `Upgrade: x` on any path was enough to walk past
    /// `basic_auth`, `key_auth`, `jwt`, `ip_restriction` and the rest and still be
    /// proxied upstream.
    #[tokio::test]
    async fn test_upgrade_request_cannot_skip_plugins() {
        for headers in [
            // No upgrade at all, as the control.
            "",
            // What pingora accepts as an upgrade: an `Upgrade` header whose
            // value it never inspects.
            "Upgrade: x\r\n",
            // A well-formed websocket handshake.
            "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n",
        ] {
            let (server, request_calls, _) = new_server_counting();

            let input_header =
                format!("GET /vicanso/pingap HTTP/1.1\r\n{headers}\r\n");
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();

            let mut ctx = Ctx::default();
            server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .unwrap();

            assert!(
                ctx.plugins.is_some(),
                "plugin chain was dropped for headers {headers:?}"
            );
            // CountingPlugin runs at request. EarlyRequest does not call it.
            assert_eq!(
                0,
                request_calls.load(Ordering::SeqCst),
                "a request-step plugin ran at early_request for headers {headers:?}"
            );

            // And they keep running at the Request step, not just EarlyRequest.
            let before = request_calls.load(Ordering::SeqCst);
            server
                .handle_request_plugin(
                    PluginStep::Request,
                    &mut session,
                    &mut ctx,
                )
                .await
                .unwrap();
            assert!(
                request_calls.load(Ordering::SeqCst) > before,
                "Request step was skipped for headers {headers:?}"
            );
        }
    }

    /// The websocket breakage that motivated the original skip (#114) is a
    /// response-body concern, so the guard belongs on the body hooks — and it
    /// has to key off the completed handshake, not the request header, or a
    /// client could switch the hooks off on demand.
    #[tokio::test]
    async fn test_response_body_plugins_wait_for_the_handshake() {
        let (server, _, body_calls) = new_server_counting();

        let input_header =
            "GET /vicanso/pingap HTTP/1.1\r\nUpgrade: websocket\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        // The client asked to upgrade, but no 101 came back, so this is still a
        // plain HTTP response and the body hooks must stay live. Only pingora
        // flips `was_upgraded`, and only on the 101, which is exactly why the
        // guard reads it instead of the request header.
        assert!(session.is_upgrade_req());
        assert!(!session.was_upgraded());

        let location = server.location_provider.get("lo").unwrap();
        let mut ctx = Ctx {
            plugins: location.plugins_for(server.plugin_provider.as_ref()),
            ..Default::default()
        };
        let mut body = Some(bytes::Bytes::from_static(b"hello"));
        server
            .handle_response_body_plugin(
                &mut session,
                &mut ctx,
                &mut body,
                true,
            )
            .unwrap();
        server
            .handle_upstream_response_body_plugin(
                &mut session,
                &mut ctx,
                &mut body,
                true,
            )
            .unwrap();
        // The location names two plugins, and both body hooks run on each.
        assert_eq!(
            4,
            body_calls.load(Ordering::SeqCst),
            "body hooks must not bail out before the handshake completes"
        );
    }

    /// A body method with the flag left false is not called. The flag is
    /// what the proxy trusts; overriding the method is not enough.
    #[tokio::test]
    async fn test_body_hook_without_the_flag_is_not_called() {
        struct Counts(AtomicUsize);
        impl Plugin for Counts {
            fn handle_response_body(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                _body: &mut Option<bytes::Bytes>,
                _end_of_stream: bool,
            ) -> pingora::Result<ResponseBodyPluginResult> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(ResponseBodyPluginResult::Unchanged)
            }

            fn handle_upstream_response_body(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                _body: &mut Option<bytes::Bytes>,
                _end_of_stream: bool,
            ) -> pingora::Result<ResponseBodyPluginResult> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(ResponseBodyPluginResult::Unchanged)
            }
        }
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let counts = Arc::new(Counts(AtomicUsize::new(0)));
        let mut ctx = Ctx::default();
        let plugins: Vec<pingap_core::NamedPlugin> =
            vec![("counts".into(), counts.clone())];
        ctx.plugins = Some(Arc::from(plugins));
        let mut body = Some(bytes::Bytes::from_static(b"hello"));
        server
            .handle_response_body_plugin(
                &mut session,
                &mut ctx,
                &mut body,
                true,
            )
            .unwrap();
        server
            .handle_upstream_response_body_plugin(
                &mut session,
                &mut ctx,
                &mut body,
                true,
            )
            .unwrap();
        assert_eq!(0, counts.0.load(Ordering::SeqCst));
    }

    /// A plugin is called at its own step and at none of the others.
    #[tokio::test]
    async fn test_request_plugin_runs_only_at_its_step() {
        struct At {
            step: PluginStep,
            calls: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl Plugin for At {
            fn step(&self) -> PluginStep {
                self.step
            }
            async fn handle_request(
                &self,
                _step: PluginStep,
                _session: &mut Session,
                _ctx: &mut Ctx,
            ) -> pingora::Result<RequestPluginResult> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(RequestPluginResult::Continue)
            }
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let server = new_server_with(Some(Arc::new(CountingPluginProvider {
            plugin: Arc::new(At {
                step: PluginStep::ProxyUpstream,
                calls: calls.clone(),
            }),
        })));
        let input_header = "GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        server
            .handle_request_plugin(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(0, calls.load(Ordering::SeqCst));
        server
            .handle_request_plugin(
                PluginStep::ProxyUpstream,
                &mut session,
                &mut ctx,
            )
            .await
            .unwrap();
        // The location names two plugins. Both are this one.
        assert_eq!(2, calls.load(Ordering::SeqCst));
    }

    /// Regression: a plugin that is not loaded - a misspelled name, a config
    /// that failed to build - was left out, and the location served without
    /// it. When that plugin is the authentication, that is an open door.
    #[tokio::test]
    async fn test_missing_plugin_fails_the_request() {
        struct EmptyProvider;
        impl PluginProvider for EmptyProvider {
            fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                None
            }
        }
        let server = new_server_with(Some(Arc::new(EmptyProvider)));
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let err = server
            .early_request_filter(&mut session, &mut Ctx::default())
            .await
            .unwrap_err();
        assert_eq!(&pingora::ErrorType::HTTPStatus(500), err.etype());
        assert_eq!(
            true,
            err.to_string()
                .contains("plugin pingap:requestId is not available"),
            "{err}"
        );
    }

    /// Regression: the location was picked by the path as sent, so an
    /// encoded or roundabout spelling of `/admin` missed the location for
    /// `/admin` - and its plugins - on its way to an upstream that reads it
    /// as `/admin`.
    #[tokio::test]
    async fn test_location_is_matched_by_the_normalized_path() {
        let toml = TEST_TOML.replace("path = \"/\"", "path = \"/admin\"");
        let server = new_server_from(&toml, None);
        let matched = async |path: &str| {
            let mock_io = Builder::new()
                .read(format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .unwrap();
            // The request is forwarded as it came.
            assert_eq!(path, session.req_header().uri.path());
            ctx.upstream.location.as_ref() == "lo"
        };
        for path in [
            "/admin",
            "/admin/users",
            "/%61dmin/users",
            "/%61%64%6d%69%6e",
            "//admin/users",
            "/./admin",
            "/public/../admin/users",
            "/public/%2e%2e/admin",
            "/public/..%2fadmin",
        ] {
            assert_eq!(true, matched(path).await, "{path}");
        }
        for path in [
            "/",
            "/public",
            "/public/admin",
            "/admin/../public",
            "/%2561dmin",
        ] {
            assert_eq!(false, matched(path).await, "{path}");
        }
    }

    #[tokio::test]
    async fn test_no_matching_location_is_404() {
        let server = new_server();
        let input_header =
            "GET /nowhere HTTP/1.1\r\nHost: nomatch.example\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        // No location matched during the early filter: the request must
        // fail as a routing miss, not as a server error.
        let mut ctx = Ctx::default();
        let err = server
            .request_filter(&mut session, &mut ctx)
            .await
            .expect_err("a request without a location cannot be served");
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(404)),
            "{err}"
        );
        assert_eq!(
            true,
            err.to_string()
                .contains("No matching location, host:nomatch.example"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_request_filter() {
        let server = new_server();

        let headers = [""].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let location = server.location_provider.get("lo").unwrap();
        let mut ctx = Ctx {
            upstream: UpstreamInfo {
                location: "lo".to_string().into(),
                location_instance: Some(location.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let done = server.request_filter(&mut session, &mut ctx).await.unwrap();
        assert_eq!(false, done);
    }

    /// What `request_filter` leaves in the context for the plugins that
    /// write a response themselves: the plugin list, when one of them asks
    /// to see the responses of the others (`decorate_plugin_response` works
    /// from it), and the uri the client used, when the location rewrote it.
    #[tokio::test]
    async fn test_request_filter_leaves_what_plugins_need() {
        struct Asks(bool);
        impl Plugin for Asks {
            fn handles_plugin_response(&self) -> bool {
                self.0
            }
        }
        struct Provider(bool);
        impl PluginProvider for Provider {
            fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                Some(Arc::new(Asks(self.0)))
            }
        }
        let run = async |toml: &str, asks: bool, path: &str| {
            let server = new_server_from(toml, Some(Arc::new(Provider(asks))));
            let input = format!("GET {path} HTTP/1.1\r\n\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .unwrap();
            server.request_filter(&mut session, &mut ctx).await.unwrap();
            let original = ctx
                .features
                .as_ref()
                .and_then(|features| features.original_uri.as_ref())
                .map(|uri| uri.to_string());
            (
                ctx.response_plugins.is_some(),
                original,
                session.req_header().uri.to_string(),
            )
        };

        // No rewrite: nothing kept. The list is there when asked for.
        assert_eq!(
            (true, None, "/vicanso/pingap?a=1".to_string()),
            run(TEST_TOML, true, "/vicanso/pingap?a=1").await
        );
        assert_eq!(
            (false, None, "/vicanso/pingap?a=1".to_string()),
            run(TEST_TOML, false, "/vicanso/pingap?a=1").await
        );

        let rewriting = TEST_TOML.replace(
            "weight = 1024",
            "weight = 1024\nrewrite = \"^/vicanso/(.*)$ /$1\"",
        );
        assert_eq!(
            (
                false,
                Some("/vicanso/pingap?a=1".to_string()),
                "/pingap?a=1".to_string()
            ),
            run(&rewriting, false, "/vicanso/pingap?a=1").await
        );
        // A rule that does not apply to this request leaves it alone.
        assert_eq!(
            (false, None, "/other?a=1".to_string()),
            run(&rewriting, false, "/other?a=1").await
        );
    }

    /// Regression: the metrics endpoint was answered ahead of the plugins,
    /// so a location that asks for a password stood next to metrics that
    /// anyone could read. The request plugins of the location its path
    /// belongs to run first, and one that answers has answered.
    #[cfg(feature = "tracing")]
    #[tokio::test]
    async fn test_metrics_endpoint_is_behind_the_location_plugins() {
        struct Guard(bool);
        #[async_trait::async_trait]
        impl Plugin for Guard {
            async fn handle_request(
                &self,
                step: PluginStep,
                _session: &mut Session,
                _ctx: &mut Ctx,
            ) -> pingora::Result<RequestPluginResult> {
                if step == PluginStep::Request && self.0 {
                    return Ok(RequestPluginResult::Respond(
                        pingap_core::HttpResponse {
                            status: StatusCode::UNAUTHORIZED,
                            ..Default::default()
                        },
                    ));
                }
                Ok(RequestPluginResult::Skipped)
            }
        }
        struct Provider(bool);
        impl PluginProvider for Provider {
            fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                Some(Arc::new(Guard(self.0)))
            }
        }
        let toml = TEST_TOML.replace(
            "threads = 1",
            "threads = 1\nprometheus_metrics = \"/metrics\"",
        );
        let get = async |refuses: bool| {
            let server =
                new_server_from(&toml, Some(Arc::new(Provider(refuses))));
            let (mut session, client) =
                new_duplex_session("GET /metrics HTTP/1.1\r\n\r\n").await;
            let mut ctx = Ctx::default();
            server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .unwrap();
            let done =
                server.request_filter(&mut session, &mut ctx).await.unwrap();
            assert_eq!(true, done);
            drop(session);
            read_response(client).await
        };

        let response = get(true).await;
        assert_eq!(true, response.starts_with("HTTP/1.1 401 "), "{response}");
        assert_eq!(false, response.contains("pingap_"), "{response}");

        let response = get(false).await;
        assert_eq!(true, response.starts_with("HTTP/1.1 200 "), "{response}");
        assert_eq!(true, response.contains("pingap_"), "{response}");
    }

    #[tokio::test]
    async fn test_cache_key_callback() {
        let server = new_server();

        let headers = ["Host: GitHub.com:8443"].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let key = server
            .cache_key_callback(
                &session,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        namespace: Some("pingap".to_string()),
                        keys: Some(vec!["ss".to_string()]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        // The namespace is folded into the primary (unframed) and repeated
        // in user_tag for the storage layer. The host is part of the key
        // over HTTP/1.1 too, in lower case and without its port.
        assert_eq!(
            key.primary_key_str(),
            Some("pingapss:GET:github.com/vicanso/pingap?size=1")
        );
        assert_eq!(key.user_tag(), "pingap");
        assert_eq!(key.variance(), None);
    }

    #[tokio::test]
    async fn test_response_cache_filter() {
        let server = new_server();

        let headers = [""].join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        upstream_response
            .append_header("Content-Type", "application/json")
            .unwrap();
        let result = server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        keys: Some(vec!["ss".to_string()]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(0, result.unwrap_meta().stale_while_revalidate_sec());

        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        upstream_response
            .append_header(
                "Cache-Control",
                "max-age=60, stale-while-revalidate=120",
            )
            .unwrap();
        let result = server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        keys: Some(vec!["ss".to_string()]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        let meta = result.unwrap_meta();
        assert_eq!(120, meta.stale_while_revalidate_sec());
        let now = std::time::SystemTime::now();
        assert!(meta.serve_stale_while_revalidate(
            now.checked_add(Duration::from_secs(61)).unwrap()
        ));
        assert!(!meta.serve_stale_while_revalidate(
            now.checked_add(Duration::from_secs(181)).unwrap()
        ));

        // HTTP/1.1 sessions may serve stale during revalidation. The
        // HTTP/2 lock-writer exclusion is only exercised end-to-end: pingora
        // exposes no public h2 Session constructor for unit tests.
        let mut ctx = Ctx::default();
        assert!(server.should_serve_stale(&mut session, &mut ctx, None));
        let upstream_error =
            pingora::Error::new_up(pingora::ErrorType::ConnectError);
        assert!(server.should_serve_stale(
            &mut session,
            &mut ctx,
            Some(&upstream_error)
        ));
        let downstream_error =
            pingora::Error::new_down(pingora::ErrorType::ConnectionClosed);
        assert!(!server.should_serve_stale(
            &mut session,
            &mut ctx,
            Some(&downstream_error)
        ));

        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        upstream_response
            .append_header("Cache-Control", "no-cache")
            .unwrap();
        let result = server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        keys: Some(vec!["ss".to_string()]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(false, result.is_cacheable());

        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        upstream_response
            .append_header("Cache-Control", "no-store")
            .unwrap();
        let result = server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        keys: Some(vec!["ss".to_string()]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(false, result.is_cacheable());

        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        upstream_response
            .append_header("Cache-Control", "private, max-age=100")
            .unwrap();
        let result = server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        keys: Some(vec!["ss".to_string()]),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(false, result.is_cacheable());
    }

    #[tokio::test]
    async fn test_response_cache_filter_vary_star() {
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut upstream_response =
            ResponseHeader::build_no_case(200, None).unwrap();
        upstream_response
            .append_header("Cache-Control", "max-age=60")
            .unwrap();
        upstream_response.append_header("Vary", "*").unwrap();
        let result = server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::default()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(false, result.is_cacheable());
    }

    /// Whether `response_cache_filter` stores a response with these
    /// headers and status, for a request with these headers.
    async fn is_cacheable(
        request_headers: &[&str],
        status: u16,
        response_headers: &[(&'static str, &'static str)],
        max_ttl: Option<Duration>,
    ) -> bool {
        let server = new_server();
        let mut request = "GET /vicanso/pingap HTTP/1.1\r\n".to_string();
        for header in request_headers {
            request.push_str(header);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        let mock_io = Builder::new().read(request.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut upstream_response =
            ResponseHeader::build_no_case(status, None).unwrap();
        for (name, value) in response_headers {
            upstream_response.append_header(*name, *value).unwrap();
        }
        server
            .response_cache_filter(
                &session,
                &upstream_response,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        max_ttl,
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap()
            .is_cacheable()
    }

    /// A response that belongs to one client is not stored for the next:
    /// one that sets a cookie, and one to a request with credentials
    /// unless the origin marks it shareable.
    #[tokio::test]
    async fn test_response_cache_filter_keeps_private_responses_out() {
        let fresh = ("Cache-Control", "max-age=60");
        assert_eq!(true, is_cacheable(&[], 200, &[fresh], None).await);

        // Set-Cookie, whatever else the response says
        for headers in [
            vec![("Set-Cookie", "sid=1")],
            vec![fresh, ("Set-Cookie", "sid=1")],
            vec![
                ("Cache-Control", "public, max-age=60"),
                ("Set-Cookie", "a=1"),
            ],
        ] {
            assert_eq!(
                false,
                is_cacheable(&[], 200, &headers, None).await,
                "{headers:?}"
            );
        }

        // Authorization on the request
        let auth = ["Authorization: Bearer token"];
        assert_eq!(false, is_cacheable(&auth, 200, &[], None).await);
        assert_eq!(false, is_cacheable(&auth, 200, &[fresh], None).await);
        for shareable in [
            "public, max-age=60",
            "s-maxage=60",
            "max-age=60, must-revalidate",
        ] {
            assert_eq!(
                true,
                is_cacheable(&auth, 200, &[("Cache-Control", shareable)], None)
                    .await,
                "{shareable}"
            );
        }
        // The `max_ttl` cap writes an `s-maxage` of its own; that is not
        // the origin's permission.
        assert_eq!(
            false,
            is_cacheable(
                &auth,
                200,
                &[("Cache-Control", "max-age=3600")],
                Some(Duration::from_secs(60))
            )
            .await
        );
    }

    /// Without a lifetime from the origin, only the heuristically
    /// cacheable statuses get the one second default.
    #[tokio::test]
    async fn test_response_cache_filter_default_freshness_by_status() {
        for status in [200, 204, 301, 404, 410] {
            assert_eq!(
                true,
                is_cacheable(&[], status, &[], None).await,
                "{status}"
            );
        }
        for status in [302, 307, 401, 403, 500, 502, 503, 504] {
            assert_eq!(
                false,
                is_cacheable(&[], status, &[], None).await,
                "{status}"
            );
            // the origin can still ask for it
            assert_eq!(
                true,
                is_cacheable(
                    &[],
                    status,
                    &[("Cache-Control", "max-age=10")],
                    None
                )
                .await,
                "{status} with max-age"
            );
        }
    }

    /// The timings of a phase that starts in the request's first
    /// millisecond: it used to be marked `-1`, which read back as a
    /// latency of -1 and was then dropped.
    #[test]
    fn test_start_time_and_latency() {
        let now = Instant::now();
        let start = get_start_time(&now);
        assert_eq!(-1, start);
        assert_eq!(Some(0), get_latency(&now, &Some(start)));

        let earlier = now.checked_sub(Duration::from_millis(20)).unwrap();
        let start = get_start_time(&earlier);
        assert_eq!(true, start <= -21, "{start}");
        let latency = get_latency(&earlier, &Some(start)).unwrap();
        assert_eq!(true, (0..5).contains(&latency), "{latency}");
        // 20ms after a start at 0ms
        let latency = get_latency(&earlier, &Some(-1)).unwrap();
        assert_eq!(true, (20..25).contains(&latency), "{latency}");

        // nothing started, or already taken
        assert_eq!(None, get_latency(&now, &None));
        assert_eq!(None, get_latency(&now, &Some(3)));
    }

    /// 103 Early Hints goes through the response hooks before the final
    /// response does. The status, the timings and the plugins are about
    /// the final one.
    #[tokio::test]
    async fn test_interim_response_is_not_the_response() {
        let server = new_server_from(
            &TEST_TOML.replace(
                "threads = 1",
                "threads = 1\nenable_server_timing = true",
            ),
            None,
        );
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.state.request_id = Some("id".to_string());
        ctx.timing.upstream_processing =
            Some(get_start_time(&ctx.timing.created_at));

        let mut hints = ResponseHeader::build_no_case(103, None).unwrap();
        hints
            .append_header("Link", "</style.css>; rel=preload")
            .unwrap();
        server
            .upstream_response_filter(&mut session, &mut hints, &mut ctx)
            .await
            .unwrap();
        server
            .response_filter(&mut session, &mut hints, &mut ctx)
            .await
            .unwrap();
        assert_eq!(None, ctx.state.status);
        assert_eq!(None, ctx.upstream.status);
        // still running, and nothing of pingap's on the interim header
        assert_eq!(true, ctx.timing.upstream_processing.unwrap() < 0);
        assert_eq!(1, hints.headers.len());

        let mut resp = ResponseHeader::build_no_case(200, None).unwrap();
        server
            .upstream_response_filter(&mut session, &mut resp, &mut ctx)
            .await
            .unwrap();
        server
            .response_filter(&mut session, &mut resp, &mut ctx)
            .await
            .unwrap();
        assert_eq!(Some(StatusCode::OK), ctx.state.status);
        assert_eq!(Some(StatusCode::OK), ctx.upstream.status);
        assert_eq!(true, ctx.timing.upstream_processing.unwrap() >= 0);
        assert_eq!(true, resp.headers.contains_key("server-timing"));
        assert_eq!(true, resp.headers.contains_key("x-request-id"));

        // 101 is the final response of an upgrade
        let mut ctx = Ctx::default();
        let mut switching = ResponseHeader::build_no_case(101, None).unwrap();
        server
            .upstream_response_filter(&mut session, &mut switching, &mut ctx)
            .await
            .unwrap();
        assert_eq!(Some(StatusCode::SWITCHING_PROTOCOLS), ctx.state.status);
    }

    /// Regression: after a 101 the bytes a client sends are its half of the
    /// tunnel. They were counted as a request body, and a websocket was
    /// cut off once it had sent `client_max_body_size` in total.
    #[tokio::test]
    async fn test_upgraded_connection_is_not_a_request_body() {
        let toml = TEST_TOML.replace(
            "weight = 1024",
            "weight = 1024\nclient_max_body_size = \"1kb\"",
        );
        let server = new_server_from(&toml, None);
        let location = server.location_provider.get("lo").unwrap();
        let chunk = || Some(Bytes::from(vec![b'a'; 800]));

        // A request body is limited, as before.
        let (mut session, _client) = new_duplex_session(
            "POST /upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await;
        let mut ctx = Ctx::default();
        ctx.upstream.location_instance = Some(location.clone());
        server
            .request_body_filter(&mut session, &mut chunk(), false, &mut ctx)
            .await
            .unwrap();
        let err = server
            .request_body_filter(&mut session, &mut chunk(), false, &mut ctx)
            .await
            .unwrap_err();
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(413)),
            "{err}"
        );

        // What follows a 101 is not.
        let (mut session, _client) = new_duplex_session(
            "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .await;
        let mut switching = ResponseHeader::build(101, None).unwrap();
        switching.insert_header("Upgrade", "websocket").unwrap();
        switching.insert_header("Connection", "Upgrade").unwrap();
        session
            .write_response_header(Box::new(switching), false)
            .await
            .unwrap();
        assert_eq!(true, session.was_upgraded());
        let mut ctx = Ctx::default();
        ctx.upstream.location_instance = Some(location);
        for _ in 0..5 {
            server
                .request_body_filter(
                    &mut session,
                    &mut chunk(),
                    false,
                    &mut ctx,
                )
                .await
                .unwrap();
        }
        // Still counted, for the access log and the metrics.
        assert_eq!(5 * 800, ctx.state.payload_size);
    }

    /// The plugins of a location are there for every error of it, those
    /// that refuse a request before a plugin has run included: a `413`
    /// or a `429` of the location is answered with the page of the
    /// location (`error_page`) and the headers it sets on every
    /// response. They used to be set after these checks, so both went out
    /// as the page of the server, without the CORS headers.
    #[tokio::test]
    async fn test_location_limits_are_answered_with_its_plugins() {
        struct Pages;
        #[async_trait]
        impl Plugin for Pages {
            fn handles_plugin_response(&self) -> bool {
                true
            }
            async fn handle_response(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                upstream_response: &mut ResponseHeader,
            ) -> pingora::Result<pingap_core::ResponsePluginResult>
            {
                upstream_response.insert_header("x-location", "lo")?;
                Ok(pingap_core::ResponsePluginResult::Modified)
            }
            fn error_page(
                &self,
                _session: &Session,
                status: StatusCode,
                _message: &str,
            ) -> Option<(http::HeaderValue, Bytes)> {
                Some((
                    http::HeaderValue::from_static("text/plain"),
                    Bytes::from(format!("own page {}", status.as_u16())),
                ))
            }
        }
        struct Provider;
        impl PluginProvider for Provider {
            fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                Some(Arc::new(Pages))
            }
        }
        let toml = TEST_TOML.replace(
            "weight = 1024",
            "weight = 1024\nclient_max_body_size = \"1kb\"\nmax_processing = 1",
        );
        let server = new_server_from(&toml, Some(Arc::new(Provider)));
        let refused = async |request: &str| {
            let (mut session, client) = new_duplex_session(request).await;
            let mut ctx = Ctx::default();
            let error = server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .unwrap_err();
            assert_eq!(true, ctx.plugins.is_some(), "{request}");
            assert_eq!(true, ctx.response_plugins.is_some(), "{request}");
            let result =
                server.fail_to_proxy(&mut session, &error, &mut ctx).await;
            server.logging(&mut session, None, &mut ctx).await;
            drop(session);
            (
                result.error_code,
                read_response(client).await.to_lowercase(),
            )
        };
        // Too large a body.
        let (code, response) = refused(
            "POST /vicanso/pingap HTTP/1.1\r\nContent-Length: 2048\r\n\r\n",
        )
        .await;
        assert_eq!(413, code);
        assert_eq!(true, response.contains("own page 413"), "{response}");
        assert_eq!(true, response.contains("x-location: lo"), "{response}");

        // One request in the location, which is all it takes: the next
        // is refused.
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
            .build();
        let mut first = Session::new_h1(Box::new(mock_io));
        first.read_request().await.unwrap();
        let mut first_ctx = Ctx::default();
        server
            .early_request_filter(&mut first, &mut first_ctx)
            .await
            .unwrap();
        let (code, response) =
            refused("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
        assert_eq!(429, code);
        assert_eq!(true, response.contains("own page 429"), "{response}");
        assert_eq!(true, response.contains("x-location: lo"), "{response}");
    }

    /// A plugin that stops a response of the upstream for the proxy to
    /// answer its status (`error_page` with `intercept`): what the
    /// upstream answered is on record all the same, the plugins are still
    /// there to be asked for the page, and the page is the location's.
    #[tokio::test]
    async fn test_upstream_status_answered_by_the_location() {
        use pingap_core::UpstreamInstance;

        #[derive(Default)]
        struct Recorder {
            responses: std::sync::Mutex<Vec<u16>>,
            failures: AtomicUsize,
        }
        impl UpstreamInstance for Recorder {
            fn on_transport_failure(&self, _address: &str) {
                self.failures.fetch_add(1, Ordering::Relaxed);
            }
            fn on_response(&self, _address: &str, status: StatusCode) {
                self.responses.lock().unwrap().push(status.as_u16());
            }
            fn completed(&self) -> i32 {
                0
            }
        }
        struct Intercepts;
        #[async_trait]
        impl Plugin for Intercepts {
            fn handle_upstream_response(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                upstream_response: &mut ResponseHeader,
            ) -> pingora::Result<pingap_core::ResponsePluginResult>
            {
                if upstream_response.status.is_success() {
                    return Ok(pingap_core::ResponsePluginResult::Unchanged);
                }
                Err(pingap_core::new_upstream_status_error(
                    upstream_response.status,
                ))
            }
            fn error_page(
                &self,
                _session: &Session,
                status: StatusCode,
                message: &str,
            ) -> Option<(http::HeaderValue, Bytes)> {
                Some((
                    http::HeaderValue::from_static("text/plain"),
                    Bytes::from(format!(
                        "own page {} [{message}]",
                        status.as_u16()
                    )),
                ))
            }
        }
        let server = new_server();
        let peer = HttpPeer::new("127.0.0.1:5000", false, String::new());
        let answered = async |status: u16| {
            let (mut session, client) = new_duplex_session(
                "GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n",
            )
            .await;
            let recorder = Arc::new(Recorder::default());
            let mut ctx = Ctx::default();
            ctx.state.proxying = true;
            ctx.upstream.upstream_instance = Some(recorder.clone());
            ctx.upstream.address = "127.0.0.1:5000".into();
            let plugins: Vec<pingap_core::NamedPlugin> =
                vec![("pages".into(), Arc::new(Intercepts))];
            ctx.plugins = Some(Arc::from(plugins));
            let mut resp = ResponseHeader::build(status, None).unwrap();
            let result = server
                .upstream_response_filter(&mut session, &mut resp, &mut ctx)
                .await;
            // Whatever the plugin said of it, the upstream has answered.
            let status = StatusCode::from_u16(status).unwrap();
            assert_eq!(Some(status), ctx.upstream.status);
            assert_eq!(Some(status), ctx.state.status);
            assert_eq!(
                vec![status.as_u16()],
                *recorder.responses.lock().unwrap()
            );
            assert_eq!(true, ctx.plugins.is_some());
            let Err(error) = result else {
                return None;
            };
            // The way of every error of a request that is being proxied.
            let error = server.error_while_proxy(
                &peer,
                &mut session,
                error,
                &mut ctx,
                false,
            );
            assert_eq!(true, pingap_core::is_upstream_status_error(&error));
            // It is an answer: not tried again, no failure of the
            // backend, and no reason for a stale response of the cache.
            assert_eq!(false, error.retry());
            assert_eq!(0, recorder.failures.load(Ordering::Relaxed));
            assert_eq!(true, ctx.upstream.failed_addresses.is_empty());
            assert_eq!(
                false,
                server.should_serve_stale(&mut session, &mut ctx, Some(&error))
            );
            let result =
                server.fail_to_proxy(&mut session, &error, &mut ctx).await;
            drop(session);
            assert_eq!(false, result.can_reuse_downstream);
            Some((result.error_code, read_response(client).await))
        };
        assert_eq!(None, answered(200).await);
        let (code, response) = answered(503).await.unwrap();
        assert_eq!(503, code);
        assert_eq!(true, response.starts_with("HTTP/1.1 503"), "{response}");
        assert_eq!(
            true,
            response.ends_with("own page 503 [Service Unavailable]"),
            "{response}"
        );
        assert_eq!(
            true,
            response.to_lowercase().contains("connection: close"),
            "{response}"
        );
        // A `4xx` has the message that was written for the client, and
        // that is the reason of the status here: not what the error was
        // wrapped in on its way, which names the peer.
        let (code, response) = answered(404).await.unwrap();
        assert_eq!(404, code);
        assert_eq!(
            true,
            response.ends_with("own page 404 [Not Found]"),
            "{response}"
        );
        assert_eq!(false, response.contains("127.0.0.1:5000"), "{response}");
    }

    /// The message of a `4xx` is the one the error was raised with. An
    /// error of a request that is being proxied is wrapped in one that
    /// names the peer, and that context - the address of the upstream,
    /// its SNI - was what the page showed.
    #[tokio::test]
    async fn test_client_error_message_is_not_the_peer() {
        let server = new_server();
        let peer = HttpPeer::new("10.1.2.3:8443", true, "in.test".to_string());
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let raised = new_internal_error(400, "the query can not be sent");
        assert_eq!(
            "the query can not be sent",
            client_error_message(&raised, 400)
        );
        let wrapped = server.error_while_proxy(
            &peer,
            &mut session,
            raised,
            &mut Ctx::default(),
            false,
        );
        assert_eq!(true, wrapped.to_string().contains("10.1.2.3:8443"));
        assert_eq!(
            "the query can not be sent",
            client_error_message(&wrapped, 400)
        );
        // An error of the upstream that is no status has no message for
        // the client, as before.
        let failed = server.error_while_proxy(
            &peer,
            &mut session,
            pingora::Error::new_up(pingora::ErrorType::ConnectRefused),
            &mut Ctx::default(),
            false,
        );
        assert_eq!("Bad Gateway", client_error_message(&failed, 502));
    }

    /// A plugin that fails on a body leaves the plugins of the location
    /// where they are, for the error page that follows.
    #[tokio::test]
    async fn test_plugins_survive_a_failing_body_plugin() {
        struct Fails;
        impl Plugin for Fails {
            fn handles_upstream_response_body(&self) -> bool {
                true
            }
            fn handles_response_body(&self) -> bool {
                true
            }
            fn handle_upstream_response_body(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                _body: &mut Option<Bytes>,
                _end_of_stream: bool,
            ) -> pingora::Result<pingap_core::ResponseBodyPluginResult>
            {
                Err(new_internal_error(500, "upstream body"))
            }
            fn handle_response_body(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                _body: &mut Option<Bytes>,
                _end_of_stream: bool,
            ) -> pingora::Result<pingap_core::ResponseBodyPluginResult>
            {
                Err(new_internal_error(500, "body"))
            }
        }
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let plugins: Vec<pingap_core::NamedPlugin> =
            vec![("fails".into(), Arc::new(Fails))];
        ctx.plugins = Some(Arc::from(plugins));
        let mut body = Some(Bytes::from_static(b"abc"));
        assert_eq!(
            true,
            server
                .upstream_response_body_filter(
                    &mut session,
                    &mut body,
                    false,
                    &mut ctx
                )
                .is_err()
        );
        assert_eq!(true, ctx.plugins.is_some());
        assert_eq!(
            true,
            server
                .response_body_filter(&mut session, &mut body, false, &mut ctx)
                .is_err()
        );
        assert_eq!(true, ctx.plugins.is_some());
    }

    /// The time to the first chunk of the upstream's body is taken from
    /// the connection, once, at the first chunk that has something in it,
    /// and whatever a plugin does with that chunk after.
    #[tokio::test]
    async fn test_upstream_first_body_time() {
        /// Holds every chunk back, as a plugin that converts the whole of
        /// a body does.
        struct HoldsBack;
        impl Plugin for HoldsBack {
            fn handles_upstream_response_body(&self) -> bool {
                true
            }
            fn handle_upstream_response_body(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                body: &mut Option<Bytes>,
                _end_of_stream: bool,
            ) -> pingora::Result<pingap_core::ResponseBodyPluginResult>
            {
                *body = Some(Bytes::new());
                Ok(pingap_core::ResponseBodyPluginResult::FullyReplaced)
            }
        }
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /stream HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let plugins: Vec<pingap_core::NamedPlugin> =
            vec![("holds_back".into(), Arc::new(HoldsBack))];
        ctx.plugins = Some(Arc::from(plugins));
        let mut chunk = |ctx: &mut Ctx, data: &'static [u8]| {
            let mut body = Some(Bytes::from_static(data));
            server
                .upstream_response_body_filter(
                    &mut session,
                    &mut body,
                    false,
                    ctx,
                )
                .unwrap();
        };

        // No upstream connection, nothing to measure from.
        chunk(&mut ctx, b"data: 1\n\n");
        assert_eq!(None, ctx.get_upstream_first_body_time());

        // Connected: an empty chunk is not the first of the body.
        ctx.timing.upstream_first_body =
            Some(get_start_time(&ctx.timing.created_at));
        chunk(&mut ctx, b"");
        assert_eq!(None, ctx.get_upstream_first_body_time());
        tokio::time::sleep(Duration::from_millis(35)).await;
        chunk(&mut ctx, b"data: 1\n\n");
        let first = ctx.get_upstream_first_body_time().unwrap();
        assert_eq!(true, first >= 20, "{first}");
        // taken once
        tokio::time::sleep(Duration::from_millis(30)).await;
        chunk(&mut ctx, b"data: 2\n\n");
        assert_eq!(Some(first), ctx.get_upstream_first_body_time());

        // After a 101 what comes is the upgraded protocol, and no body.
        let (mut session, _client) = new_duplex_session(
            "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .await;
        let mut switching = ResponseHeader::build(101, None).unwrap();
        switching.insert_header("Upgrade", "websocket").unwrap();
        switching.insert_header("Connection", "Upgrade").unwrap();
        session
            .write_response_header(Box::new(switching), false)
            .await
            .unwrap();
        assert_eq!(true, session.was_upgraded());
        let mut ctx = Ctx::default();
        ctx.timing.upstream_first_body =
            Some(get_start_time(&ctx.timing.created_at));
        let mut frame = Some(Bytes::from_static(b"\x81\x02hi"));
        server
            .upstream_response_body_filter(
                &mut session,
                &mut frame,
                false,
                &mut ctx,
            )
            .unwrap();
        assert_eq!(None, ctx.get_upstream_first_body_time());
    }

    /// What a `bandwidth_limit` plugin left in the context is kept by the
    /// proxy for the bodies it passes on.
    #[tokio::test]
    async fn test_body_pace_of_the_proxy() {
        let server = new_server();
        let (mut session, _client) = new_duplex_session(
            "GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n",
        )
        .await;
        let chunk = |session: &mut Session, ctx: &mut Ctx, len: usize| {
            let mut body = Some(Bytes::from(vec![0u8; len]));
            server
                .response_body_filter(session, &mut body, false, ctx)
                .unwrap()
                .map(|delay| delay.as_millis())
        };
        let paced = || {
            let mut ctx = Ctx::default();
            ctx.features.get_or_insert_default().body_pace =
                Some(pingap_core::BodyPace::new(1000, 0));
            ctx
        };

        // No limit: nothing is held back.
        assert_eq!(None, chunk(&mut session, &mut Ctx::default(), 4000));

        // A thousand bytes a second. Nothing waits while no part of the
        // body is out: what pingora has read by then is filtered before
        // any of it is written, the header stays in the write buffer
        // until a part of the body follows, and a wait here held the
        // status back too.
        let mut ctx = paced();
        assert_eq!(None, chunk(&mut session, &mut ctx, 1000));
        let header = ResponseHeader::build(200, None).unwrap();
        session
            .as_mut()
            .write_response_header(Box::new(header))
            .await
            .unwrap();
        assert_eq!(None, chunk(&mut session, &mut ctx, 1000));
        session
            .as_mut()
            .write_response_body(Bytes::from_static(b"body"), false)
            .await
            .unwrap();
        // It is counted all the same, and what follows waits for it.
        // (The exact time is `test_body_pace`'s to check, on a clock of
        // its own: here a stall of the test runner is not to matter.)
        let delay = chunk(&mut session, &mut ctx, 500).unwrap();
        assert_eq!(true, (1000..=2000).contains(&delay), "{delay}");

        // Afterwards the first chunk still goes at once: the wait is
        // for what went before.
        let mut ctx = paced();
        assert_eq!(None, chunk(&mut session, &mut ctx, 3000));
        let delay = chunk(&mut session, &mut ctx, 3000).unwrap();
        assert_eq!(true, (2000..=3000).contains(&delay), "{delay}");
        // The end of a body that carries nothing asks for nothing.
        let mut body = None;
        assert_eq!(
            None,
            server
                .response_body_filter(&mut session, &mut body, true, &mut ctx)
                .unwrap()
        );
        // Nor is the proxy's own fetch of a cached response held back:
        // nobody is waiting for those bytes, and the entry is locked for
        // as long as it takes. The same chunk is late for a client.
        assert_eq!(true, chunk(&mut session, &mut ctx, 2000).is_some());
        session.subrequest_ctx =
            Some(Box::new(pingora::proxy::subrequest::Ctx::builder().build()));
        assert_eq!(None, chunk(&mut session, &mut ctx, 2000));
    }

    /// Where the body of a response from the cache ends without
    /// `response_body_filter` being told: for a stored response that is
    /// sent after the upstream was asked. Not for one that is read
    /// straight from the cache, which ends like any other - told twice,
    /// a plugin would write its last piece twice.
    #[tokio::test]
    async fn test_cached_body_ends_unsaid() {
        use pingora::cache::CachePhase;
        for (phase, stale_for_status, expected) in [
            // confirmed by a `304`
            (CachePhase::Revalidated, false, true),
            (
                CachePhase::RevalidatedNoCache(NoCacheReason::OriginNotCache),
                false,
                true,
            ),
            // stale for a `5xx` of the upstream
            (CachePhase::Stale, true, true),
            // stale for an upstream that could not be reached: read as
            // a hit is
            (CachePhase::Stale, false, false),
            (CachePhase::Hit, false, false),
            (CachePhase::StaleUpdating, false, false),
            (CachePhase::Miss, false, false),
            (CachePhase::Expired, false, false),
            (CachePhase::Bypass, false, false),
            (
                CachePhase::Disabled(NoCacheReason::NeverEnabled),
                false,
                false,
            ),
        ] {
            assert_eq!(
                expected,
                cached_body_ends_unsaid(phase, stale_for_status),
                "{phase:?} {stale_for_status}"
            );
        }

        // A failed connection the stale response is answered for is not
        // that case: `proxy_cache_hit` reads it, and says where it ends.
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        let refused =
            pingora::Error::new_up(pingora::ErrorType::ConnectRefused);
        assert_eq!(
            true,
            server.should_serve_stale(&mut session, &mut ctx, Some(&refused))
        );
        assert_eq!(false, ctx.state.stale_for_status);
    }

    /// The plugins are told once that the body ends.
    #[tokio::test]
    async fn test_body_end_is_said_once() {
        #[derive(Default)]
        struct Ends(AtomicUsize);
        impl Plugin for Ends {
            fn handles_response_body(&self) -> bool {
                true
            }
            fn handle_response_body(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                _body: &mut Option<Bytes>,
                end_of_stream: bool,
            ) -> pingora::Result<pingap_core::ResponseBodyPluginResult>
            {
                if end_of_stream {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
                Ok(pingap_core::ResponseBodyPluginResult::Unchanged)
            }
        }
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let ends = Arc::new(Ends::default());
        let mut ctx = Ctx::default();
        let plugins: Vec<pingap_core::NamedPlugin> =
            vec![("ends".into(), ends.clone())];
        ctx.plugins = Some(Arc::from(plugins));
        for (end, expected) in [(false, 0), (true, 1), (true, 1), (false, 1)] {
            let mut body = Some(Bytes::from_static(b"abc"));
            server
                .response_body_filter(&mut session, &mut body, end, &mut ctx)
                .unwrap();
            assert_eq!(expected, ends.0.load(Ordering::Relaxed), "{end}");
        }
    }

    /// The cookie of a `sticky` upstream goes on the response to the
    /// client.
    #[tokio::test]
    async fn test_sticky_cookie_of_the_response() {
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        // The cookie: next to those of the upstream, once, and marked
        // for https only where the client came by it.
        for (tls, expected) in [
            (
                None,
                "route=00000000000000ab; Path=/; HttpOnly; SameSite=Lax",
            ),
            (
                Some("TLSv1.3".to_string()),
                "route=00000000000000ab; Path=/; HttpOnly; SameSite=Lax; Secure",
            ),
        ] {
            let mut ctx = Ctx::default();
            ctx.conn.tls_version = tls.map(std::borrow::Cow::Owned);
            ctx.upstream.sticky_cookie =
                Some("route=00000000000000ab".to_string());
            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.append_header("Set-Cookie", "session=abc").unwrap();
            server
                .response_filter(&mut session, &mut resp, &mut ctx)
                .await
                .unwrap();
            let cookies: Vec<&str> = resp
                .headers
                .get_all("Set-Cookie")
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect();
            assert_eq!(vec!["session=abc", expected], cookies);
            assert_eq!(None, ctx.upstream.sticky_cookie);
        }
        // The cookie is that of an attempt. One that failed sets none:
        // a stale response of the cache that is answered in its place
        // would keep the client on the backend that has just failed.
        let peer = HttpPeer::new("127.0.0.1:9", false, String::new());
        for connected in [false, true] {
            let mut ctx = Ctx::default();
            ctx.upstream.sticky_cookie =
                Some("route=00000000000000ab".to_string());
            let error =
                pingora::Error::new_up(pingora::ErrorType::ConnectRefused);
            if connected {
                server.error_while_proxy(
                    &peer,
                    &mut session,
                    error,
                    &mut ctx,
                    false,
                );
            } else {
                server.fail_to_connect(&mut session, &peer, &mut ctx, error);
            }
            assert_eq!(None, ctx.upstream.sticky_cookie, "{connected}");
        }
        // Nor does a `5xx` of the backend that a stale response is
        // answered for: pingora asks about that one straight from the
        // response header, and neither of the two above is called.
        let mut ctx = Ctx::default();
        ctx.upstream.sticky_cookie = Some("route=00000000000000ab".to_string());
        let status = pingora::Error::create(
            pingora::ErrorType::HTTPStatus(503),
            pingora::ErrorSource::Upstream,
            None,
            None,
        );
        assert_eq!(
            true,
            server.should_serve_stale(&mut session, &mut ctx, Some(&status))
        );
        assert_eq!(None, ctx.upstream.sticky_cookie);
        // And that is the stale answer whose end pingora does not say.
        assert_eq!(true, ctx.state.stale_for_status);
        // What is no error of the upstream is no reason for a stale
        // response, and leaves the cookie alone.
        ctx.upstream.sticky_cookie = Some("route=00000000000000ab".to_string());
        let refused = new_internal_error(503, "no backend");
        assert_eq!(
            false,
            server.should_serve_stale(&mut session, &mut ctx, Some(&refused))
        );
        assert_eq!(true, ctx.upstream.sticky_cookie.is_some());
        // An upstream that keeps nobody anywhere sets none.
        let mut resp = ResponseHeader::build(200, None).unwrap();
        server
            .response_filter(&mut session, &mut resp, &mut Ctx::default())
            .await
            .unwrap();
        assert_eq!(false, resp.headers.contains_key("Set-Cookie"));
    }

    /// Which failures send the retry of a request to another backend:
    /// those of the backend, not those of one connection to it.
    #[tokio::test]
    async fn test_failed_backend_is_remembered_for_the_retry() {
        use pingora::upstreams::peer::HttpPeer;
        use pingora::{Error, ErrorType, RetryType};
        let server = new_server();
        let peer = HttpPeer::new("127.0.0.1:9", false, String::new());
        let failed_after =
            async |etype: ErrorType, retry: RetryType, reused: bool| {
                let mock_io = Builder::new()
                    .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n")
                    .build();
                let mut session = Session::new_h1(Box::new(mock_io));
                session.read_request().await.unwrap();
                let mut ctx = Ctx::default();
                ctx.upstream.address = "127.0.0.1:9".into();
                let mut e = Error::new_up(etype);
                e.retry = retry;
                let e = server.error_while_proxy(
                    &peer,
                    &mut session,
                    e,
                    &mut ctx,
                    reused,
                );
                (e.retry(), ctx.upstream.failed_addresses)
            };
        let remembered = vec!["127.0.0.1:9".to_string()];
        let none: Vec<String> = vec![];

        // A connection that is retried because the backend failed it.
        assert_eq!(
            (true, remembered.clone()),
            failed_after(ErrorType::ReadError, RetryType::Decided(true), false)
                .await
        );
        // A connection that had been kept and was closed in the meantime:
        // the backend is as good as it was.
        assert_eq!(
            (true, none.clone()),
            failed_after(ErrorType::ReadError, RetryType::ReusedOnly, true)
                .await
        );
        // Regression: so is one whose HTTP/2 connection is being retired
        // (GOAWAY, a refused stream), or that is to be asked by HTTP/1.1.
        // The retry was sent elsewhere, off the backend a hash keeps the
        // client on.
        for etype in [
            ErrorType::H2Error,
            ErrorType::H2Downgrade,
            ErrorType::InvalidH2,
        ] {
            assert_eq!(
                (true, none.clone()),
                failed_after(etype.clone(), RetryType::Decided(true), true)
                    .await,
                "{etype:?}"
            );
        }
        // What is not tried again leaves nothing to remember.
        assert_eq!(
            (false, none.clone()),
            failed_after(
                ErrorType::ReadError,
                RetryType::Decided(false),
                false
            )
            .await
        );
    }

    /// Every request that `logging` takes off the gauge of those in
    /// flight was put on it. Regression: one whose target is no path was
    /// refused before it was counted, so each of them took the gauge down
    /// by one for good, and any client could send as many as it liked.
    #[cfg(feature = "tracing")]
    #[tokio::test]
    async fn test_refused_target_leaves_the_gauge_where_it_was() {
        let toml_data = TEST_TOML.replace(
            "[servers.test]",
            "[servers.test]\nprometheus_metrics = \"/metrics\"",
        );
        let server = new_server_from(&toml_data, None);
        let in_flight = || {
            let metrics = server.prometheus.get().unwrap().metrics().unwrap();
            String::from_utf8_lossy(&metrics)
                .lines()
                .find(|line| {
                    line.starts_with("pingap_http_requests_current")
                        && line.contains("location=\"\"")
                })
                .and_then(|line| line.rsplit(' ').next().map(str::to_string))
        };
        for target in ["robots.txt", "/"] {
            let input = format!("GET {target} HTTP/1.1\r\nHost: a\r\n\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let result =
                server.early_request_filter(&mut session, &mut ctx).await;
            assert_eq!(target == "/", result.is_ok(), "{target}");
            assert_eq!(Some("1".to_string()), in_flight(), "{target}");
            server.logging(&mut session, None, &mut ctx).await;
            assert_eq!(Some("0".to_string()), in_flight(), "{target}");
        }
    }

    /// Regression: a target without a slash in front was routed and
    /// cached as `/` and sent to the upstream as it came.
    #[tokio::test]
    async fn test_target_that_is_no_path_is_refused() {
        let server = new_server();
        let filter = async |target: &str| {
            let input = format!("GET {target} HTTP/1.1\r\nHost: a\r\n\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let routable = has_routable_target(session.req_header());
            let mut ctx = Ctx::default();
            let result =
                server.early_request_filter(&mut session, &mut ctx).await;
            (routable, result.map_err(|e| format!("{:?}", e.etype())))
        };
        for target in ["secret/report", "nf", "robots.txt?a=1", "a:b"] {
            let (routable, result) = filter(target).await;
            assert_eq!(false, routable, "{target}");
            assert_eq!(Err("HTTPStatus(400)".to_string()), result, "{target}");
        }
        for target in [
            "/",
            "/vicanso/pingap?size=1",
            "?size=1",
            "*",
            "http://a/vicanso/pingap?size=1",
        ] {
            let (routable, result) = filter(target).await;
            assert_eq!(true, routable, "{target}");
            assert_eq!(Ok(()), result, "{target}");
        }
    }

    /// A cache whose key is made of a part of the query asks the upstream
    /// with that part. The request itself stays as the client sent it,
    /// which is what the access log shows.
    #[tokio::test]
    async fn test_upstream_is_asked_with_the_query_of_the_cache_key() {
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /list?utm_source=mail&p%61ge=2&a=1 HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut upstream_request = session.req_header().clone();
        let mut ctx = Ctx::default();
        ctx.cache.get_or_insert_default().key_query = Some("a=1".to_string());
        server
            .upstream_request_filter(
                &mut session,
                &mut upstream_request,
                &mut ctx,
            )
            .await
            .unwrap();
        assert_eq!("/list?a=1", upstream_request.uri.to_string());
        assert_eq!(
            "/list?utm_source=mail&p%61ge=2&a=1",
            session.req_header().uri.to_string()
        );

        // No cache, or one without a rule for the query: as it came.
        for cache in [None, Some(Box::default())] {
            let mut upstream_request = session.req_header().clone();
            let mut ctx = Ctx {
                cache,
                ..Default::default()
            };
            server
                .upstream_request_filter(
                    &mut session,
                    &mut upstream_request,
                    &mut ctx,
                )
                .await
                .unwrap();
            assert_eq!(
                "/list?utm_source=mail&p%61ge=2&a=1",
                upstream_request.uri.to_string()
            );
        }
    }

    /// The timeouts of a location are on the peer its request is served
    /// through, and with the connector of an upstream that connects in a
    /// way of its own (`send_proxy_protocol`).
    ///
    /// Regression: they were set on the peer after the upstream had made
    /// it. pingora asks such a connector for a connection and reads no
    /// time to connect from the peer, so the connector went by the
    /// upstream's - or by none, and a backend that did not answer was
    /// waited for as long as the kernel waits.
    #[tokio::test]
    async fn test_location_timeouts_reach_the_connection() {
        for (option, sends) in
            [("", false), ("send_proxy_protocol = \"v2\"", true)]
        {
            let toml_data = format!(
                r#"
[upstreams.charts]
addrs = ["127.0.0.1:5000"]
connection_timeout = "30s"
{option}

[locations.lo]
upstream = "charts"
path = "/"
connection_timeout = "2s"
read_timeout = "7s"

[servers.test]
addr = "127.0.0.1:6188"
"#
            );
            let server = new_server_from(&toml_data, None);
            let mock_io = Builder::new()
                .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: a.test\r\n\r\n")
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .unwrap();
            let peer =
                server.upstream_peer(&mut session, &mut ctx).await.unwrap();
            assert_eq!(
                Some(Duration::from_secs(2)),
                peer.options.connection_timeout
            );
            assert_eq!(Some(Duration::from_secs(7)), peer.options.read_timeout);
            assert_eq!(sends, peer.options.custom_l4.is_some(), "{option}");
            if let Some(connector) = &peer.options.custom_l4 {
                let connector = format!("{connector:?}");
                assert_eq!(
                    true,
                    connector.contains("connection_timeout: Some(2s)"),
                    "{connector}"
                );
            }
            server.logging(&mut session, None, &mut ctx).await;
        }
    }

    /// Regression: pingora asks for the peer again when a reused
    /// connection turns out to be dead, without a failed connect in
    /// between. Told apart by the count of those, the second call looked
    /// like a first: the upstream's processing count went up twice and
    /// came down once, and the body sent again was added to what was
    /// counted of it the first time.
    #[tokio::test]
    async fn test_retry_is_counted_once() {
        let server = new_server();
        let upstream = server.upstream_provider.get("charts").unwrap();
        let mock_io = Builder::new()
            .read(b"POST /vicanso/pingap HTTP/1.1\r\nContent-Length: 4\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!(1, upstream.stats().processing);
        server
            .request_body_filter(
                &mut session,
                &mut Some(Bytes::from_static(b"body")),
                true,
                &mut ctx,
            )
            .await
            .unwrap();
        assert_eq!(4, ctx.state.payload_size);

        // The retry: the same request, the same context, no failed connect.
        assert_eq!(0, ctx.upstream.retries);
        server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!(1, upstream.stats().processing);
        assert_eq!(0, ctx.state.payload_size);

        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!(0, upstream.stats().processing);
    }

    /// A request the upstream cannot take goes to the fallback of its
    /// location: one it could not connect to with no retry set, one whose
    /// retries have all failed, one that the upstream has no backend for.
    /// It is counted in processing on the upstream it goes to, and taken
    /// off the one it leaves.
    #[tokio::test]
    async fn test_fallback_upstream() {
        use pingora::upstreams::peer::{HttpPeer, Peer};
        use pingora::{Error, ErrorType};
        let new_request = async |server: &Server| {
            let mock_io = Builder::new()
                .read(b"POST /vicanso/pingap HTTP/1.1\r\nContent-Length: 4\r\n\r\n")
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .unwrap();
            (session, ctx)
        };
        let failed_connect =
            |server: &Server, session: &mut Session, ctx: &mut Ctx| {
                let peer = HttpPeer::new(
                    ctx.upstream.address.as_ref(),
                    false,
                    String::new(),
                );
                server
                    .fail_to_connect(
                        session,
                        &peer,
                        ctx,
                        Error::new_up(ErrorType::ConnectRefused),
                    )
                    .retry()
            };

        let server = new_server_from(
            &TEST_TOML.replace(
                "upstream = \"charts\"",
                "upstream = \"charts\"\nfallback_upstream = \"diving\"",
            ),
            None,
        );
        let charts = server.upstream_provider.get("charts").unwrap();
        let diving = server.upstream_provider.get("diving").unwrap();
        // The connection could not be made, and no retry is set: once to
        // the fallback, whatever the method.
        let (mut session, mut ctx) = new_request(&server).await;
        let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!("127.0.0.1:5000", peer.address().to_string());
        assert_eq!(
            (1, 0),
            (charts.stats().processing, diving.stats().processing)
        );
        assert_eq!(true, failed_connect(&server, &mut session, &mut ctx));
        assert_eq!(true, ctx.upstream.fallback);
        assert_eq!(None, ctx.upstream.fallback_from);
        let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!("127.0.0.1:5001", peer.address().to_string());
        assert_eq!("diving", &*ctx.upstream.name);
        // the upstream it left, for the dashboard
        assert_eq!(Some("charts"), ctx.upstream.fallback_from.as_deref());
        // and still that one when the attempt on the fallback is retried
        // (a kept connection it had closed)
        server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!(Some("charts"), ctx.upstream.fallback_from.as_deref());
        assert_eq!(
            (0, 1),
            (charts.stats().processing, diving.stats().processing)
        );
        assert_eq!(
            (0, 1),
            (charts.stats().processing, diving.stats().processing)
        );
        // and no further: the fallback has no fallback
        assert_eq!(false, failed_connect(&server, &mut session, &mut ctx));
        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!(
            (0, 0),
            (charts.stats().processing, diving.stats().processing)
        );

        // With a retry: the upstream's one backend has failed the request,
        // and the retry goes to the fallback instead of to it again.
        let server = new_server_from(
            &TEST_TOML.replace(
                "upstream = \"charts\"",
                "upstream = \"charts\"\nfallback_upstream = \"diving\"\nmax_retries = 1",
            ),
            None,
        );
        let (mut session, mut ctx) = new_request(&server).await;
        server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!(true, failed_connect(&server, &mut session, &mut ctx));
        assert_eq!(false, ctx.upstream.fallback);
        let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!("127.0.0.1:5001", peer.address().to_string());
        assert_eq!(true, ctx.upstream.fallback);
        assert_eq!(1, ctx.upstream.retries);

        // The fallback has no backend either: the retry goes to the
        // upstream's backend again, as without a fallback, and not to a 503.
        let server = new_server_from(
            &TEST_TOML
                .replace(
                    "upstream = \"charts\"",
                    "upstream = \"charts\"\nfallback_upstream = \"diving\"\nmax_retries = 1",
                )
                .replace(
                    "addrs = [\"127.0.0.1:5001\"]",
                    "addrs = [\"127.0.0.1:5001\"]\nenable_backend_stats = true\ncircuit_break_max_consecutive_failures = 1",
                ),
            None,
        );
        let charts = server.upstream_provider.get("charts").unwrap();
        let diving = server.upstream_provider.get("diving").unwrap();
        pingap_core::UpstreamInstance::on_transport_failure(
            diving.as_ref(),
            "127.0.0.1:5001",
        );
        let (mut session, mut ctx) = new_request(&server).await;
        server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!(true, failed_connect(&server, &mut session, &mut ctx));
        let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!("127.0.0.1:5000", peer.address().to_string());
        assert_eq!(
            ("charts", false),
            (&*ctx.upstream.name, ctx.upstream.fallback)
        );
        assert_eq!(
            (1, 0),
            (charts.stats().processing, diving.stats().processing)
        );
        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!(
            (0, 0),
            (charts.stats().processing, diving.stats().processing)
        );

        // No backend to be had: the circuit of the one there is is open.
        let server = new_server_from(
            &TEST_TOML
                .replace(
                    "upstream = \"charts\"",
                    "upstream = \"charts\"\nfallback_upstream = \"diving\"",
                )
                .replace(
                    "addrs = [\"127.0.0.1:5000\"]",
                    "addrs = [\"127.0.0.1:5000\"]\nenable_backend_stats = true\ncircuit_break_max_consecutive_failures = 1",
                ),
            None,
        );
        let charts = server.upstream_provider.get("charts").unwrap();
        pingap_core::UpstreamInstance::on_transport_failure(
            charts.as_ref(),
            "127.0.0.1:5000",
        );
        let (mut session, mut ctx) = new_request(&server).await;
        let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!("127.0.0.1:5001", peer.address().to_string());
        assert_eq!(0, charts.stats().processing);
        assert_eq!(Some("charts"), ctx.upstream.fallback_from.as_deref());

        // Without a fallback, as before: no retry set, none made.
        let server = new_server();
        let (mut session, mut ctx) = new_request(&server).await;
        server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!(false, failed_connect(&server, &mut session, &mut ctx));
        assert_eq!(false, ctx.upstream.fallback);
    }

    /// Regression: the ids of a request were set on the response in
    /// `upstream_response_filter`, ahead of the cache. Stored with the
    /// response, they were what every later hit carried: the ids of the
    /// request that had filled the cache. They are set on the way out.
    #[tokio::test]
    async fn test_request_id_is_not_stored_with_the_response() {
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.state.request_id = Some("first".to_string());

        // What the cache stores is the header as this filter leaves it.
        let mut resp = ResponseHeader::build_no_case(200, None).unwrap();
        server
            .upstream_response_filter(&mut session, &mut resp, &mut ctx)
            .await
            .unwrap();
        assert_eq!(false, resp.headers.contains_key("x-request-id"));

        // A hit comes back through `response_filter` only, with the stored
        // header and the context of the request it answers.
        let mut hit_ctx = Ctx::default();
        hit_ctx.state.request_id = Some("second".to_string());
        server
            .response_filter(&mut session, &mut resp, &mut hit_ctx)
            .await
            .unwrap();
        assert_eq!("second", resp.headers.get("x-request-id").unwrap());
    }

    /// The cookies of a request are one field by the time anything reads
    /// them, see `merge_cookie_headers`.
    #[tokio::test]
    async fn test_early_request_filter_merges_cookies() {
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET / HTTP/1.1\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        server
            .early_request_filter(&mut session, &mut Ctx::default())
            .await
            .unwrap();
        assert_eq!(
            Some("2"),
            pingap_core::get_cookie_value(session.req_header(), "b")
        );
        assert_eq!(
            1,
            session
                .req_header()
                .headers
                .get_all("cookie")
                .iter()
                .count()
        );
    }

    /// The upstream's processing count is only taken back for a request
    /// that was counted: a 503 for want of a backend used to push it one
    /// below the truth each time.
    #[tokio::test]
    async fn test_no_backend_keeps_upstream_processing_straight() {
        // a port nothing listens on, so the health check fails
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let toml =
            TEST_TOML.replace("127.0.0.1:5000", &format!("127.0.0.1:{port}"));
        let server = new_server_from(&toml, None);
        let upstream = server.upstream_provider.get("charts").unwrap();
        async fn run(server: &Server) -> (Ctx, bool) {
            let mock_io = Builder::new()
                .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .unwrap();
            let found =
                server.upstream_peer(&mut session, &mut ctx).await.is_ok();
            let counted = ctx.upstream.upstream_instance.is_some();
            server.logging(&mut session, None, &mut ctx).await;
            (ctx, found && counted)
        }

        // A request that gets a peer is counted, and uncounted when logged.
        let (ctx, counted) = run(&server).await;
        assert_eq!(true, counted);
        assert_eq!(Some(0), ctx.upstream.processing_count);
        assert_eq!(0, upstream.stats().processing);

        // No backend left: 503, and nothing to take back.
        let _ = upstream.run_health_check().await;
        for _ in 0..3 {
            let (ctx, counted) = run(&server).await;
            assert_eq!(false, counted);
            assert_eq!(None, ctx.upstream.processing_count);
            assert_eq!("charts", &*ctx.upstream.name);
        }
        assert_eq!(0, upstream.stats().processing);
    }

    #[test]
    fn test_cache_variance() {
        let request = |accept_encoding: Option<&str>, accept: Option<&str>| {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            if let Some(value) = accept_encoding {
                req.append_header("Accept-Encoding", value).unwrap();
            }
            if let Some(value) = accept {
                req.append_header("Accept", value).unwrap();
            }
            req
        };
        let response = |vary: &[&str]| {
            let mut resp = ResponseHeader::build(200, None).unwrap();
            for value in vary {
                resp.append_header("Vary", *value).unwrap();
            }
            resp
        };

        // No Vary: nothing varies, the single-slot behaviour stays.
        assert_eq!(
            None,
            cache_variance(
                &response(&[]).headers,
                &request(Some("gzip"), None),
                None
            )
        );

        // The same headers give the same variance, different values differ,
        // and a missing header is a value of its own.
        let vary_resp = response(&["Accept-Encoding, Accept"]);
        let resp = &vary_resp.headers;
        let gzip = cache_variance(resp, &request(Some("gzip"), None), None);
        assert_eq!(true, gzip.is_some());
        assert_eq!(
            gzip,
            cache_variance(resp, &request(Some("gzip"), None), None)
        );
        assert_ne!(
            gzip,
            cache_variance(resp, &request(Some("br"), None), None)
        );
        assert_ne!(gzip, cache_variance(resp, &request(None, None), None));
        assert_ne!(
            gzip,
            cache_variance(
                resp,
                &request(Some("gzip"), Some("text/html")),
                None
            )
        );

        // Header names are case-insensitive and may be split over several
        // Vary headers.
        assert_eq!(
            gzip,
            cache_variance(
                &response(&["accept-encoding", "ACCEPT"]).headers,
                &request(Some("gzip"), None),
                None
            )
        );

        // An allow list drops the headers it does not name: Accept no longer
        // splits the cache, an unlisted-only Vary varies nothing.
        let allowed = vec!["accept-encoding".to_string()];
        assert_eq!(
            cache_variance(resp, &request(Some("gzip"), None), Some(&allowed)),
            cache_variance(
                resp,
                &request(Some("gzip"), Some("text/html")),
                Some(&allowed)
            )
        );
        assert_eq!(
            None,
            cache_variance(
                &response(&["Cookie"]).headers,
                &request(Some("gzip"), None),
                Some(&allowed)
            )
        );
    }

    fn create_session(path: &str) -> Session {
        let headers = ["Host: example.com"].join("\r\n");
        let input_header =
            format!("GET {} HTTP/1.1\r\n{headers}\r\n\r\n", path);
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        Session::new_h1(Box::new(mock_io))
    }

    #[tokio::test]
    async fn test_handle_acme_challenge_not_enabled() {
        let server = new_server();

        let mut session = create_session("/");
        session.read_request().await.unwrap();

        let result = server
            .handle_acme_challenge(&mut session, &mut Ctx::default())
            .await;
        assert!(
            result.is_none(),
            "When ACME not enabled, should return None"
        );
    }

    #[tokio::test]
    async fn test_handle_acme_challenge_non_challenge_returns_none() {
        let mut server = new_server();
        server.enable_lets_encrypt();

        let test_paths = ["/", "/api", "/test.html", "/normal/path"];

        for path in test_paths {
            let mut session = create_session(path);
            session.read_request().await.unwrap();

            let result = server
                .handle_acme_challenge(&mut session, &mut Ctx::default())
                .await;
            assert!(
                result.is_none(),
                "Path '{}' should return None to continue processing (bug returns Some(Ok(false)))",
                path
            );
        }
    }

    /// A location's processing count is decremented in `logging` for every
    /// request that recorded the instance, so the instance must only be
    /// recorded once the request has been counted: a 413 used to leave the
    /// count one too low each time, and a 429 has to be undone the same
    /// way as any completed request.
    #[tokio::test]
    async fn test_rejected_requests_keep_location_counters_straight() {
        let toml = TEST_TOML.replace(
            "weight = 1024",
            "weight = 1024\nclient_max_body_size = \"1kb\"\nmax_processing = 1",
        );
        let server = new_server_from(&toml, None);
        let location = server.location_provider.get("lo").unwrap();
        async fn run(
            server: &Server,
            request: &str,
        ) -> (Session, Ctx, pingora::Result<()>) {
            let mock_io = Builder::new().read(request.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let result =
                server.early_request_filter(&mut session, &mut ctx).await;
            (session, ctx, result)
        }

        // Too large a body: rejected before the location counts it, so
        // there is nothing for `logging` to undo.
        let (mut session, mut ctx, result) = run(
            &server,
            "POST /vicanso/pingap HTTP/1.1\r\nContent-Length: 2048\r\n\r\n",
        )
        .await;
        let err = result.unwrap_err();
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(413)),
            "{err}"
        );
        assert_eq!("lo", ctx.upstream.location.as_ref());
        assert_eq!(true, ctx.upstream.location_instance.is_none());
        assert_eq!(0, location.stats().processing);
        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!(0, location.stats().processing);

        // Over `max_processing`: counted, rejected, undone once logged.
        let (mut first_session, mut first_ctx, result) =
            run(&server, "GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
        result.unwrap();
        assert_eq!(1, location.stats().processing);
        let (mut session, mut ctx, result) =
            run(&server, "GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
        let err = result.unwrap_err();
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(429)),
            "{err}"
        );
        assert_eq!(true, ctx.upstream.location_instance.is_some());
        assert_eq!(2, location.stats().processing);
        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!(1, location.stats().processing);
        server
            .logging(&mut first_session, None, &mut first_ctx)
            .await;
        assert_eq!(0, location.stats().processing);
    }

    /// Answers at the EarlyRequest step and counts every call at any step.
    struct EarlyResponder {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Plugin for EarlyResponder {
        fn step(&self) -> PluginStep {
            PluginStep::EarlyRequest
        }

        async fn handle_request(
            &self,
            step: PluginStep,
            _session: &mut Session,
            _ctx: &mut Ctx,
        ) -> pingora::Result<RequestPluginResult> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(if step == PluginStep::EarlyRequest {
                RequestPluginResult::Respond(pingap_core::HttpResponse::text(
                    "early",
                ))
            } else {
                RequestPluginResult::Continue
            })
        }
    }

    /// pingora only lets a request stop at `request_filter`, so a response
    /// sent by an EarlyRequest plugin has to be recognised there: the
    /// request is reported as handled, and no later step runs on top of
    /// the answer.
    #[tokio::test]
    async fn test_early_plugin_response_is_final() {
        let calls = Arc::new(AtomicUsize::new(0));
        let server = new_server_with(Some(Arc::new(CountingPluginProvider {
            plugin: Arc::new(EarlyResponder {
                calls: calls.clone(),
            }),
        })));
        let (mut session, client) =
            new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(true, session.response_written().is_some());
        assert_eq!(
            true,
            server.request_filter(&mut session, &mut ctx).await.unwrap()
        );
        assert_eq!(1, calls.load(Ordering::SeqCst));
        assert_eq!(Some(StatusCode::OK), ctx.state.status);
        drop(session);
        let response = read_response(client).await;
        assert_eq!(
            true,
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "{response}"
        );
        assert_eq!(true, response.ends_with("early"), "{response}");
    }

    /// Regression: a response that a plugin answers with goes out from the
    /// request step, and had none of the headers the response step adds: a
    /// cross-origin 401 without the CORS headers never reaches the page.
    /// The plugins that ask for it set their headers on it, the one that
    /// answered and the ones that did not ask do not.
    #[tokio::test]
    async fn test_plugin_response_gets_the_headers_asked_for() {
        struct Adder {
            header: &'static str,
            asks: bool,
        }
        #[async_trait::async_trait]
        impl Plugin for Adder {
            async fn handle_response(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                resp: &mut ResponseHeader,
            ) -> pingora::Result<ResponsePluginResult> {
                resp.insert_header(self.header, "1")?;
                Ok(ResponsePluginResult::Modified)
            }
            fn handles_plugin_response(&self) -> bool {
                self.asks
            }
        }
        let adder = |header, asks| -> Arc<dyn Plugin> {
            Arc::new(Adder { header, asks })
        };
        let plugins: Vec<pingap_core::NamedPlugin> = vec![
            ("cors".into(), adder("X-Cors", true)),
            ("auth".into(), adder("X-Auth", true)),
            ("other".into(), adder("X-Other", false)),
        ];
        let send = async |plugins: &[pingap_core::NamedPlugin],
                          responder: usize| {
            let (mut session, client) =
                new_duplex_session("GET / HTTP/1.1\r\n\r\n").await;
            let mut resp = pingap_core::HttpResponse::text("denied");
            resp.status = StatusCode::UNAUTHORIZED;
            send_plugin_response(
                &mut session,
                &mut Ctx::default(),
                plugins,
                responder,
                resp,
            )
            .await
            .unwrap();
            drop(session);
            read_response(client).await.to_lowercase()
        };

        // `auth`, the second plugin, is the one that answers.
        let response = send(&plugins, 1).await;
        assert_eq!(true, response.starts_with("http/1.1 401 "), "{response}");
        assert_eq!(true, response.contains("x-cors: 1"), "{response}");
        assert_eq!(false, response.contains("x-auth"), "{response}");
        assert_eq!(false, response.contains("x-other"), "{response}");
        assert_eq!(true, response.contains("content-length: 6"), "{response}");
        assert_eq!(true, response.ends_with("denied"), "{response}");

        // Nobody asks: sent as it is.
        let response = send(&plugins[1..], 0).await;
        assert_eq!(true, response.starts_with("http/1.1 401 "), "{response}");
        assert_eq!(false, response.contains("x-"), "{response}");
    }

    /// A backend that takes the connection and then fails the request is
    /// reported to its statistics, once, and only when this request is
    /// what failed.
    #[tokio::test]
    async fn test_error_while_proxy_reports_to_the_backend() {
        use pingap_core::UpstreamInstance;
        use pingora::{Error, ErrorType, RetryType};

        #[derive(Default)]
        struct Recorder(AtomicUsize);
        impl UpstreamInstance for Recorder {
            fn on_transport_failure(&self, _address: &str) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
            fn on_response(&self, _address: &str, _status: StatusCode) {}
            fn completed(&self) -> i32 {
                0
            }
        }

        let server = new_server();
        let peer = HttpPeer::new("127.0.0.1:5000", false, String::new());
        // Returns how often the failure was reported, and whether the
        // request is retried.
        let run = async |method: &str,
                         e: Box<Error>,
                         status: Option<StatusCode>,
                         reused: bool| {
            let mock_io = Builder::new()
                .read(format!("{method} / HTTP/1.1\r\n\r\n").as_bytes())
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let recorder = Arc::new(Recorder::default());
            let mut ctx = Ctx::default();
            ctx.upstream.upstream_instance = Some(recorder.clone());
            ctx.upstream.status = status;
            let e = server.error_while_proxy(
                &peer,
                &mut session,
                e,
                &mut ctx,
                reused,
            );
            (recorder.0.load(Ordering::Relaxed), e.retry())
        };
        let timeout = || Error::new(ErrorType::ReadTimedout).into_up();
        let closed = || {
            let mut e = Error::new(ErrorType::ConnectionClosed).into_up();
            e.retry = RetryType::ReusedOnly;
            e
        };

        // The backend never answered.
        assert_eq!((1, false), run("GET", timeout(), None, false).await);
        assert_eq!((1, false), run("GET", timeout(), None, true).await);
        // It closed a fresh connection before answering.
        assert_eq!((1, false), run("GET", closed(), None, false).await);
        // A reused connection it had already closed says nothing about the
        // backend, retried (GET) or not (POST).
        assert_eq!((0, true), run("GET", closed(), None, true).await);
        assert_eq!((0, false), run("POST", closed(), None, true).await);
        // On a fresh connection the same error is the backend's doing.
        assert_eq!((1, false), run("POST", closed(), None, false).await);
        // The response header came, `on_response` has counted it.
        assert_eq!(
            (0, false),
            run("GET", timeout(), Some(StatusCode::OK), false).await
        );
        // The client's doing.
        assert_eq!(
            (0, false),
            run(
                "GET",
                Error::new(ErrorType::ReadError).into_down(),
                None,
                false
            )
            .await
        );
    }

    #[test]
    fn test_classify_proxy_error() {
        use pingora::ErrorType::*;
        let down = pingora::Error::new_down;
        let up = pingora::Error::new_up;
        assert_eq!(
            (404, false),
            classify_proxy_error(&new_internal_error(404, "no route"))
        );
        assert_eq!((502, false), classify_proxy_error(&up(ConnectRefused)));
        // An upstream that went away mid-transfer is still ours to report.
        assert_eq!((502, false), classify_proxy_error(&up(ReadError)));
        // Regression: one that did not answer in time was a 502 as well,
        // the same as one that is down.
        for timeout in [
            ConnectTimedout,
            ReadTimedout,
            WriteTimedout,
            TLSHandshakeTimedout,
            pingora::protocols::http::v2::client::PING_TIMEDOUT,
        ] {
            assert_eq!((504, false), classify_proxy_error(&up(timeout)));
        }
        assert_eq!((499, true), classify_proxy_error(&down(ConnectionClosed)));
        assert_eq!((499, true), classify_proxy_error(&down(ReadError)));
        assert_eq!((499, true), classify_proxy_error(&down(WriteError)));
        assert_eq!((499, true), classify_proxy_error(&down(WriteTimedout)));
        assert_eq!((499, true), classify_proxy_error(&down(H2Error)));
        assert_eq!((408, false), classify_proxy_error(&down(ReadTimedout)));
        assert_eq!(
            (400, false),
            classify_proxy_error(&down(InvalidHTTPHeader))
        );
        assert_eq!((500, false), classify_proxy_error(&down(UnknownError)));
        assert_eq!(
            (500, false),
            classify_proxy_error(&pingora::Error::new_in(InternalError))
        );
    }

    #[test]
    fn test_error_response_header() {
        // Prebuilt or generated, the header is the same one.
        for code in [404, 418] {
            let prebuilt = error_response_header(code);
            let generated = error_resp::gen_error_response(code);
            assert_eq!(generated.status, prebuilt.status);
            assert_eq!(generated.headers, prebuilt.headers);
        }
    }

    /// The connection is dead or stuck: nothing is written (the mock has no
    /// write expectation and panics on one), and the access log gets a 499.
    #[tokio::test]
    async fn test_dead_client_gets_no_error_page() {
        use pingora::ErrorType::*;
        let server = new_server();
        for error_type in
            [ConnectionClosed, ReadError, WriteError, WriteTimedout]
        {
            let mock_io = Builder::new()
                .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let result = server
                .fail_to_proxy(
                    &mut session,
                    &pingora::Error::new_down(error_type),
                    &mut ctx,
                )
                .await;
            assert_eq!(499, result.error_code);
            assert_eq!(false, result.can_reuse_downstream);
            assert_eq!(
                Some(StatusCode::from_u16(499).unwrap()),
                ctx.state.status
            );
            assert_eq!(true, session.response_written().is_none());
        }
    }

    /// A downstream read timeout is the client's slowness: 408, with the
    /// page from the template.
    /// The page says what a 4xx was about and nothing about the inside:
    /// an upstream failure or a 5xx only names the status.
    #[test]
    fn test_client_error_message() {
        let not_found = new_internal_error(404, "No matching location, host:a");
        assert_eq!(
            "No matching location, host:a",
            client_error_message(&not_found, 404)
        );
        let too_many = new_internal_error(429, "Too many requests");
        assert_eq!("Too many requests", client_error_message(&too_many, 429));

        // A 5xx of pingap's own: its message may quote a path or a name.
        let unavailable =
            new_internal_error(503, "No available upstream for api");
        assert_eq!(
            "Service Unavailable",
            client_error_message(&unavailable, 503)
        );
        // An upstream failure carries the peer's address.
        let connect = pingora::Error::explain(
            pingora::ErrorType::ConnectTimedout,
            "timeout 300ms connecting to server addr: 10.9.8.7:65001",
        )
        .into_up();
        assert_eq!(
            true,
            connect.to_string().contains("10.9.8.7"),
            "the error itself keeps the detail for the log"
        );
        assert_eq!("Bad Gateway", client_error_message(&connect, 502));
        // A client error pingora found has no message for the client.
        let timeout =
            pingora::Error::new_down(pingora::ErrorType::ReadTimedout);
        assert_eq!("Request Timeout", client_error_message(&timeout, 408));
    }

    /// What the client put in its request comes back escaped, and an
    /// upstream failure does not show where the upstream is.
    #[tokio::test]
    async fn test_error_page_content() {
        let server = new_server();
        let page = async |e: Box<pingora::Error>| {
            let (mut session, client) = new_duplex_session(
                "GET /vicanso/pingap HTTP/1.1\r\nHost: example.com\r\n\r\n",
            )
            .await;
            let mut ctx = Ctx::default();
            server.fail_to_proxy(&mut session, &e, &mut ctx).await;
            drop(session);
            read_response(client).await
        };

        let response = page(new_internal_error(
            404,
            "No matching location, host:<img src=x onerror=alert(1)> path:/a\"b",
        ))
        .await;
        assert_eq!(
            true,
            response.contains(
                "No matching location, host:&lt;img src=x onerror=alert(1)&gt; path:/a&quot;b"
            ),
            "{response}"
        );
        assert_eq!(false, response.contains("<img"), "{response}");

        let response = page(
            pingora::Error::explain(
                pingora::ErrorType::ConnectTimedout,
                "timeout 300ms connecting to server addr: 10.9.8.7:65001",
            )
            .into_up(),
        )
        .await;
        assert_eq!(
            true,
            response.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"),
            "{response}"
        );
        assert_eq!(
            true,
            response.contains("X-Pingap-EType: ConnectTimedout\r\n"),
            "{response}"
        );
        assert_eq!(true, response.contains(">Gateway Timeout<"), "{response}");
        assert_eq!(false, response.contains("10.9.8.7"), "{response}");
    }

    #[tokio::test]
    async fn test_read_timeout_gets_408_page() {
        let server = new_server();
        let (mut session, client) = new_duplex_session(
            "GET /vicanso/pingap HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .await;
        let mut ctx = Ctx::default();
        let result = server
            .fail_to_proxy(
                &mut session,
                &pingora::Error::new_down(pingora::ErrorType::ReadTimedout),
                &mut ctx,
            )
            .await;
        assert_eq!(408, result.error_code);
        assert_eq!(Some(StatusCode::REQUEST_TIMEOUT), ctx.state.status);
        drop(session);
        let response = read_response(client).await;
        assert_eq!(
            true,
            response.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
            "{response}"
        );
        assert_eq!(
            true,
            response.contains("X-Pingap-EType: ReadTimedout\r\n"),
            "{response}"
        );
        assert_eq!(
            true,
            response.contains("Content-Type: text/html; charset=utf-8\r\n"),
            "{response}"
        );
    }

    /// Regression: the log and the metrics took the upstream's status for
    /// the response's. On a revalidation the upstream says 304 and the
    /// client gets the stored 200.
    #[tokio::test]
    async fn test_logging_records_the_status_the_client_got() {
        let server = new_server();
        let (mut session, _client) =
            new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
        let mut ctx = Ctx::default();
        // As `upstream_response_filter` leaves it on a revalidation.
        ctx.state.status = Some(StatusCode::NOT_MODIFIED);
        let mut header = ResponseHeader::build(200, None).unwrap();
        header.insert_header("Content-Length", "0").unwrap();
        session
            .as_mut()
            .write_response_header(Box::new(header))
            .await
            .unwrap();
        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!(Some(StatusCode::OK), ctx.state.status);

        // Nothing was sent: what was noted stays, a 499 for instance.
        let (mut session, _client) =
            new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
        let mut ctx = Ctx::default();
        ctx.state.status = StatusCode::from_u16(499).ok();
        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!(StatusCode::from_u16(499).ok(), ctx.state.status);
    }

    /// Regression: every error page closed the connection it was sent
    /// over, so a client that was refused made a new one, handshake and
    /// all, for each request. It is kept when the request is all read and
    /// the failure is not one of reading it.
    #[tokio::test]
    async fn test_error_page_keeps_the_connection() {
        let server = new_server();
        let fail = async |request: &str,
                          error: Box<pingora::Error>,
                          proxying: bool| {
            let (mut session, client) = new_duplex_session(request).await;
            // As the proxy does for a request that asks to be kept alive.
            session.set_keepalive(Some(60));
            let mut ctx = Ctx::default();
            ctx.state.proxying = proxying;
            let result =
                server.fail_to_proxy(&mut session, &error, &mut ctx).await;
            drop(session);
            (result, read_response(client).await.to_lowercase())
        };
        let no_location =
            || pingap_core::new_internal_error(404, "No matching location");
        let get = "GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n";

        let (result, response) = fail(get, no_location(), false).await;
        assert_eq!(404, result.error_code);
        assert_eq!(true, result.can_reuse_downstream);
        assert_eq!(false, response.contains("connection: close"), "{response}");

        // On its way to an upstream: pingora closes the connection after
        // such a failure whatever is answered, so the page says so.
        for error in [
            pingora::Error::new_up(pingora::ErrorType::ConnectRefused),
            pingap_core::new_internal_error(503, "No available upstream"),
        ] {
            let (result, response) = fail(get, error, true).await;
            assert_eq!(false, result.can_reuse_downstream);
            assert_eq!(
                true,
                response.contains("connection: close"),
                "{response}"
            );
        }

        // A body that was not read is not read for the sake of an error.
        let (result, response) = fail(
            "POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nhello",
            no_location(),
            false,
        )
        .await;
        assert_eq!(false, result.can_reuse_downstream);
        assert_eq!(true, response.contains("connection: close"), "{response}");

        // What went wrong was the reading itself.
        let (result, response) = fail(
            get,
            pingora::Error::new_down(pingora::ErrorType::InvalidHTTPHeader),
            false,
        )
        .await;
        assert_eq!(400, result.error_code);
        assert_eq!(false, result.can_reuse_downstream);
        assert_eq!(true, response.contains("connection: close"), "{response}");
    }

    /// The error page of a request that had a location carries what the
    /// plugins of that location set on the responses of other plugins.
    /// Without them a `502` had no CORS headers, so the page never saw
    /// the status, and none of the security headers of the site.
    #[tokio::test]
    async fn test_error_page_carries_the_headers_of_the_location() {
        struct Marks {
            asks: bool,
        }
        #[async_trait]
        impl pingap_core::Plugin for Marks {
            fn handles_plugin_response(&self) -> bool {
                self.asks
            }
            async fn handle_response(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                upstream_response: &mut ResponseHeader,
            ) -> pingora::Result<pingap_core::ResponsePluginResult>
            {
                let name = if self.asks { "x-asked" } else { "x-not-asked" };
                upstream_response.insert_header(name, "1")?;
                Ok(pingap_core::ResponsePluginResult::Modified)
            }
        }
        let server = new_server();
        let page = async |plugins: Option<Vec<pingap_core::NamedPlugin>>| {
            let (mut session, client) =
                new_duplex_session("GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n")
                    .await;
            let mut ctx = Ctx::default();
            ctx.state.proxying = true;
            ctx.response_plugins = plugins.map(Arc::from);
            let error =
                pingora::Error::new_up(pingora::ErrorType::ConnectRefused);
            let result =
                server.fail_to_proxy(&mut session, &error, &mut ctx).await;
            drop(session);
            (
                result.error_code,
                read_response(client).await.to_lowercase(),
            )
        };
        let plugins: Vec<pingap_core::NamedPlugin> = vec![
            ("asks".into(), Arc::new(Marks { asks: true })),
            ("other".into(), Arc::new(Marks { asks: false })),
        ];
        let (code, response) = page(Some(plugins)).await;
        assert_eq!(502, code);
        assert_eq!(true, response.contains("x-asked: 1"), "{response}");
        assert_eq!(false, response.contains("x-not-asked"), "{response}");
        // The page is still the page.
        assert_eq!(true, response.contains("x-pingap-etype:"), "{response}");
        // No location, no plugins: as before.
        let (code, response) = page(None).await;
        assert_eq!(502, code);
        assert_eq!(false, response.contains("x-asked"), "{response}");
    }

    /// Once a final header is out the rest of the response is not ours to
    /// replace: the status stays what the client saw, and no page is
    /// appended to the body.
    #[tokio::test]
    async fn test_no_error_page_after_response_started() {
        let server = new_server();
        let (mut session, client) =
            new_duplex_session("GET /vicanso/pingap HTTP/1.1\r\n\r\n").await;
        let mut ctx = Ctx::default();
        let mut header = ResponseHeader::build(200, None).unwrap();
        header.insert_header("Content-Length", "100").unwrap();
        session
            .as_mut()
            .write_response_header(Box::new(header))
            .await
            .unwrap();
        ctx.state.status = Some(StatusCode::OK);
        let result = server
            .fail_to_proxy(
                &mut session,
                &pingora::Error::new_up(pingora::ErrorType::ReadError),
                &mut ctx,
            )
            .await;
        assert_eq!(502, result.error_code);
        assert_eq!(Some(StatusCode::OK), ctx.state.status);
        drop(session);
        let response = read_response(client).await;
        assert_eq!(
            true,
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "{response}"
        );
        assert_eq!(false, response.contains("ReadError"), "{response}");
    }

    impl Server {
        fn update_runtime_for_test(&self, f: impl FnOnce(&mut ServerRuntime)) {
            let current = self.runtime.load();
            assert!(
                current.log_filter.is_none(),
                "test helper requires no AccessLogFilter"
            );
            let mut next = ServerRuntime {
                log_parser: current.log_parser.clone(),
                log_filter: None,
                access_log_to_application: current.access_log_to_application,
                error_template: current.error_template.clone(),
                strict_sni: current.strict_sni,
                enable_server_timing: current.enable_server_timing,
                downstream_read_timeout: current.downstream_read_timeout,
                downstream_write_timeout: current.downstream_write_timeout,
                h1_pipelining: current.h1_pipelining,
                allow_ips: current.allow_ips.clone(),
                deny_ips: current.deny_ips.clone(),
                min_send_rate: current.min_send_rate,
                total_drain_timeout: current.total_drain_timeout,
                keepalive_request_limit: current.keepalive_request_limit,
                enabled_ja4: current.enabled_ja4,
                enabled_grpc_web: current.enabled_grpc_web,
                #[cfg(feature = "tracing")]
                prometheus_pull_path: current.prometheus_pull_path.clone(),
                #[cfg(feature = "tracing")]
                prometheus_push_target: current.prometheus_push_target.clone(),
                #[cfg(feature = "tracing")]
                enabled_otel: current.enabled_otel,
            };
            f(&mut next);
            self.runtime.store(Arc::new(next));
        }
    }

    #[tokio::test]
    async fn test_strict_sni() {
        let server = new_server();
        server.update_runtime_for_test(|rt| rt.strict_sni = true);

        let run = async |server: &Server, sni: Option<&str>, host: &str| {
            let req =
                format!("GET /vicanso/pingap HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let mock_io = Builder::new().read(req.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            ctx.conn.tls_version = Some("TLSv1.3".into());
            ctx.conn.tls_server_name = sni.map(Arc::from);
            let res = server.early_request_filter(&mut session, &mut ctx).await;
            (res, ctx)
        };

        // Matching SNI and Host: accepted.
        let (res, ctx) =
            run(&server, Some("a.example.com"), "a.example.com:443").await;
        assert_eq!(true, res.is_ok());
        assert_eq!(true, ctx.upstream.location_instance.is_some());

        // Mismatched Host: rejected with 421 Misdirected Request before
        // location matching.
        let (res, ctx) =
            run(&server, Some("a.example.com"), "b.example.com").await;
        let err = res.unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
        assert_eq!(true, ctx.upstream.location_instance.is_none());

        // Missing SNI on a TLS connection: rejected with 421.
        let (res, _) = run(&server, None, "a.example.com").await;
        let err = res.unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());

        // Without strict_sni: mismatched Host is allowed.
        server.update_runtime_for_test(|rt| rt.strict_sni = false);
        let (res, ctx) =
            run(&server, Some("a.example.com"), "b.example.com").await;
        assert_eq!(true, res.is_ok());
        assert_eq!(true, ctx.upstream.location_instance.is_some());
    }

    #[tokio::test]
    async fn test_write_access_log_overload_vs_shutdown() {
        let server = new_server();
        server.update_runtime_for_test(|rt| {
            rt.access_log_to_application = true;
        });

        let (tx, rx) = tokio::sync::mpsc::channel::<BytesMut>(1);
        server.access_logger.store(Arc::new(ActiveAccessLogger {
            sink_key: None,
            to_application: true,
            sender: Some(tx),
        }));

        let before = ACCESS_LOG_DROPPED.load(Ordering::Relaxed);
        // First message fills the channel without dropping.
        server.write_access_log(BytesMut::from("first"), true);
        assert_eq!(before, ACCESS_LOG_DROPPED.load(Ordering::Relaxed));

        // Second message hits `TrySendError::Full`: dropped without blocking
        // even when `access_log_to_application` is true.
        server.write_access_log(BytesMut::from("second"), true);
        let after_full = ACCESS_LOG_DROPPED.load(Ordering::Relaxed);
        assert_eq!(before + 1, after_full);

        // Once the receiver shuts down (`TrySendError::Closed`), draining
        // requests write inline instead of being counted as dropped.
        drop(rx);
        server.write_access_log(BytesMut::from("draining"), true);
        assert_eq!(after_full, ACCESS_LOG_DROPPED.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_keepalive_request_limit_closes_after_n_requests() {
        use pingora::apps::ServerApp;
        use pingora::protocols::GetSocketDigest;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct PongPlugin;
        #[async_trait]
        impl Plugin for PongPlugin {
            async fn handle_request(
                &self,
                step: PluginStep,
                _session: &mut Session,
                _ctx: &mut Ctx,
            ) -> pingora::Result<RequestPluginResult> {
                if step != PluginStep::Request {
                    return Ok(RequestPluginResult::Skipped);
                }
                Ok(RequestPluginResult::Respond(
                    pingap_core::HttpResponse::text("pong"),
                ))
            }
        }
        struct PongProvider;
        impl PluginProvider for PongProvider {
            fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                Some(Arc::new(PongPlugin))
            }
        }

        async fn read_one_response(
            stream: &mut tokio::net::TcpStream,
        ) -> String {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                let n = stream.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) =
                    buf.windows(4).position(|window| window == b"\r\n\r\n")
                {
                    let head_end = pos + 4;
                    if buf.len() >= head_end + 4 {
                        break;
                    }
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        }

        async fn spawn_with_limit(
            limit: Option<u32>,
        ) -> (
            tokio::net::TcpStream,
            Arc<ArcSwap<ServerRuntime>>,
            tokio::task::JoinHandle<()>,
        ) {
            let server = new_server_with(Some(Arc::new(PongProvider)));
            server.update_runtime_for_test(|rt| {
                rt.keepalive_request_limit = limit;
            });
            let runtime = server.runtime.clone();
            let options = server.http_server_options(false);
            let conf = Arc::new(configuration::ServerConf::default());
            let mut http_logic = http_proxy(&conf, server);
            http_logic.server_options = Some(options);
            let app = Arc::new(http_logic);

            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            let task = tokio::spawn(async move {
                let mut stream = L4Stream::from(accepted);
                #[cfg(unix)]
                {
                    use std::os::unix::io::AsRawFd;
                    let fd = stream.as_raw_fd();
                    stream.set_socket_digest(
                        pingora::protocols::SocketDigest::from_raw_fd(fd),
                    );
                }
                let (_tx, rx) = tokio::sync::watch::channel(false);
                let _ = app.process_new(Box::new(stream), &rx).await;
            });
            (client, runtime, task)
        }

        let req = b"GET /vicanso/pingap HTTP/1.1\r\nHost: test\r\n\r\n";

        // Limit of 0 clamps safely (saturating_sub(1) -> 0 reuses) and closes after the 1st request.
        let zero_server = new_server_with(Some(Arc::new(PongProvider)));
        zero_server.update_runtime_for_test(|rt| {
            rt.keepalive_request_limit = Some(0);
        });
        assert_eq!(
            Some(0),
            zero_server
                .http_server_options(false)
                .keepalive_request_limit
        );
        let (mut client, _rt, task) = spawn_with_limit(Some(0)).await;
        client.write_all(req).await.unwrap();
        let resp0 = read_one_response(&mut client).await.to_lowercase();
        assert_eq!(true, resp0.starts_with("http/1.1 200 ok"));
        assert_eq!(true, resp0.contains("connection: close"), "{resp0}");
        let mut eof = [0u8; 8];
        assert_eq!(0, client.read(&mut eof).await.unwrap());
        task.await.unwrap();

        // Limit of 1 closes after the very first response.
        let (mut client, _rt, task) = spawn_with_limit(Some(1)).await;
        client.write_all(req).await.unwrap();
        let resp1 = read_one_response(&mut client).await.to_lowercase();
        assert_eq!(true, resp1.starts_with("http/1.1 200 ok"));
        assert_eq!(true, resp1.contains("connection: close"), "{resp1}");
        assert_eq!(0, client.read(&mut eof).await.unwrap());
        task.await.unwrap();

        // Limit of 2 keeps alive after the 1st request and closes after the 2nd.
        let (mut client, _rt, task) = spawn_with_limit(Some(2)).await;
        client.write_all(req).await.unwrap();
        let resp1 = read_one_response(&mut client).await.to_lowercase();
        assert_eq!(true, resp1.starts_with("http/1.1 200 ok"));
        assert_eq!(false, resp1.contains("connection: close"), "{resp1}");

        client.write_all(req).await.unwrap();
        let resp2 = read_one_response(&mut client).await.to_lowercase();
        assert_eq!(true, resp2.starts_with("http/1.1 200 ok"));
        assert_eq!(true, resp2.contains("connection: close"), "{resp2}");
        assert_eq!(0, client.read(&mut eof).await.unwrap());
        task.await.unwrap();

        // Unset limit keeps alive across multiple requests.
        let (mut client, _rt, task) = spawn_with_limit(None).await;
        for _ in 0..2 {
            client.write_all(req).await.unwrap();
            let resp = read_one_response(&mut client).await.to_lowercase();
            assert_eq!(true, resp.starts_with("http/1.1 200 ok"));
            assert_eq!(false, resp.contains("connection: close"), "{resp}");
        }
        drop(client);
        task.await.unwrap();

        let update_limit = |runtime: &ArcSwap<ServerRuntime>,
                            limit: Option<u32>| {
            let current = runtime.load();
            runtime.store(Arc::new(ServerRuntime {
                log_parser: current.log_parser.clone(),
                log_filter: None,
                access_log_to_application: current.access_log_to_application,
                error_template: current.error_template.clone(),
                strict_sni: current.strict_sni,
                enable_server_timing: current.enable_server_timing,
                downstream_read_timeout: current.downstream_read_timeout,
                downstream_write_timeout: current.downstream_write_timeout,
                h1_pipelining: current.h1_pipelining,
                allow_ips: current.allow_ips.clone(),
                deny_ips: current.deny_ips.clone(),
                min_send_rate: current.min_send_rate,
                total_drain_timeout: current.total_drain_timeout,
                keepalive_request_limit: limit,
                enabled_ja4: current.enabled_ja4,
                enabled_grpc_web: current.enabled_grpc_web,
                #[cfg(feature = "tracing")]
                prometheus_pull_path: current.prometheus_pull_path.clone(),
                #[cfg(feature = "tracing")]
                prometheus_push_target: current.prometheus_push_target.clone(),
                #[cfg(feature = "tracing")]
                enabled_otel: current.enabled_otel,
            }));
        };

        // Hot-reload on open connection: None -> 2 requests -> reload Some(3) -> 3rd closes.
        let (mut client, runtime, task) = spawn_with_limit(None).await;
        for _ in 0..2 {
            client.write_all(req).await.unwrap();
            let resp = read_one_response(&mut client).await.to_lowercase();
            assert_eq!(true, resp.starts_with("http/1.1 200 ok"));
            assert_eq!(false, resp.contains("connection: close"), "{resp}");
        }
        update_limit(&runtime, Some(3));
        client.write_all(req).await.unwrap();
        let resp3 = read_one_response(&mut client).await.to_lowercase();
        assert_eq!(true, resp3.starts_with("http/1.1 200 ok"));
        assert_eq!(true, resp3.contains("connection: close"), "{resp3}");
        assert_eq!(0, client.read(&mut eof).await.unwrap());
        task.await.unwrap();

        // Hot-reload limit below current connection request count (Some(1) after 2 requests).
        let (mut client, runtime, task) = spawn_with_limit(None).await;
        for _ in 0..2 {
            client.write_all(req).await.unwrap();
            let resp = read_one_response(&mut client).await.to_lowercase();
            assert_eq!(true, resp.starts_with("http/1.1 200 ok"));
            assert_eq!(false, resp.contains("connection: close"), "{resp}");
        }
        update_limit(&runtime, Some(1));
        client.write_all(req).await.unwrap();
        let resp3 = read_one_response(&mut client).await.to_lowercase();
        assert_eq!(true, resp3.starts_with("http/1.1 200 ok"));
        assert_eq!(true, resp3.contains("connection: close"), "{resp3}");
        assert_eq!(0, client.read(&mut eof).await.unwrap());
        task.await.unwrap();

        // Hot-reload clearing limit (Some(2) -> None) restores keep-alive on 2nd+ requests.
        let (mut client, runtime, task) = spawn_with_limit(Some(2)).await;
        client.write_all(req).await.unwrap();
        let resp1 = read_one_response(&mut client).await.to_lowercase();
        assert_eq!(true, resp1.starts_with("http/1.1 200 ok"));
        assert_eq!(false, resp1.contains("connection: close"), "{resp1}");
        update_limit(&runtime, None);
        for _ in 0..2 {
            client.write_all(req).await.unwrap();
            let resp = read_one_response(&mut client).await.to_lowercase();
            assert_eq!(true, resp.starts_with("http/1.1 200 ok"));
            assert_eq!(false, resp.contains("connection: close"), "{resp}");
        }
        drop(client);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn test_logging_records_recent_5xx_event() {
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /boom HTTP/1.1\r\nHost: api.test\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.state.status = Some(StatusCode::BAD_GATEWAY);
        ctx.upstream.location = "api".into();
        let err = pingora::Error::new_up(pingora::ErrorType::ConnectRefused);
        server.logging(&mut session, Some(&err), &mut ctx).await;

        let events = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::Status5xx),
            10,
        );
        assert_eq!(
            true,
            events.iter().any(|ev| {
                ev.status == Some(502)
                    && ev.uri.as_deref() == Some("/boom")
                    && ev.location.as_deref() == Some("api")
                    && ev.message.contains("ConnectRefused")
            })
        );
    }

    #[tokio::test]
    async fn test_logging_live_tail_sampling_and_top_n_meta() {
        static LIVE_TAIL_TEST_LOCK: tokio::sync::Mutex<()> =
            tokio::sync::Mutex::const_new(());

        struct ResetLiveTail;
        impl Drop for ResetLiveTail {
            fn drop(&mut self) {
                pingap_core::clear_live_requests();
                pingap_core::touch_live_tail_lease(0);
                pingap_core::set_live_tail_sample_rate(100);
            }
        }

        let _guard = LIVE_TAIL_TEST_LOCK.lock().await;
        pingap_core::clear_live_requests();
        pingap_core::touch_live_tail_lease(0);
        pingap_core::set_live_tail_sample_rate(100);
        let _reset = ResetLiveTail;
        pingap_performance::set_traffic_enabled(true);

        let server = new_server();

        // 1. Inactive live tail: should_sample_live_request() is false and no entry is buffered.
        assert_eq!(false, pingap_core::should_sample_live_request());
        let before_snap = pingap_performance::traffic_snapshot();
        let burst = before_snap
            .top_paths
            .get(9)
            .map_or(0, |item| item.requests)
            .max(
                before_snap
                    .top_client_ips
                    .get(9)
                    .map_or(0, |item| item.requests),
            )
            + 32;
        for _ in 0..burst {
            let (mut inactive_session, _client) = new_duplex_session(
                "GET /inactive/live-tail-top-n-probe?token=1 HTTP/1.1\r\nHost: inactive.test\r\nUser-Agent: curl/8.0\r\nReferer: https://ref.example/page\r\nX-Forwarded-For: 198.51.100.10\r\n\r\n",
            )
            .await;
            let mut inactive_ctx = Ctx::default();
            inactive_ctx.state.status = Some(StatusCode::OK);
            server
                .logging(&mut inactive_session, None, &mut inactive_ctx)
                .await;
        }
        assert_eq!(
            true,
            pingap_core::query_live_requests(&pingap_core::LiveRequestFilter {
                limit: 50,
                ..Default::default()
            })
            .is_empty()
        );

        // Top-N traffic metadata was still recorded when traffic collection is enabled.
        let snap = pingap_performance::traffic_snapshot();
        assert_eq!(
            true,
            snap.top_paths.iter().any(|item| {
                item.key == "/inactive/live-tail-top-n-probe"
                    && item.requests >= burst
            })
        );
        assert_eq!(
            true,
            snap.top_client_ips.iter().any(|item| {
                item.key == "198.51.100.10" && item.requests >= burst
            })
        );

        // 2. Active live tail via subscriber: normal request is sampled and broadcast;
        //    admin requests and subrequests are skipped.
        let (_sub_guard, mut rx) =
            pingap_core::subscribe_live_requests().unwrap();
        assert_eq!(true, pingap_core::is_live_tail_active());

        let (mut active_session, _client) = new_duplex_session(
            "POST /rewritten HTTP/1.1\r\nHost: live.test\r\nUser-Agent: Mozilla/5.0\r\nX-Forwarded-For: 203.0.113.88\r\n\r\n",
        )
        .await;
        let mut active_ctx = Ctx::default();
        active_ctx.conn.tls_version = Some("TLSv1.3".into());
        active_ctx.upstream.location = "api-loc".into();
        active_ctx.upstream.name = "api-up".into();
        active_ctx.upstream.address = "10.0.0.5:8080".into();
        active_ctx.state.status = Some(StatusCode::CREATED);
        active_ctx.state.payload_size = 256;
        active_ctx.state.request_id = Some("req-live-1".to_string());
        active_ctx.timing.upstream_processing = Some(12);
        active_ctx.timing.upstream_response = Some(5);
        active_ctx.features.get_or_insert_default().original_uri =
            Some("/v1/items?page=2".parse().unwrap());
        server
            .logging(&mut active_session, None, &mut active_ctx)
            .await;

        // Admin request must NOT be recorded.
        let (mut admin_session, _client) = new_duplex_session(
            "GET /api/basic HTTP/1.1\r\nHost: live.test\r\n\r\n",
        )
        .await;
        let mut admin_ctx = Ctx::default();
        admin_ctx.state.admin = true;
        admin_ctx.state.status = Some(StatusCode::OK);
        server
            .logging(&mut admin_session, None, &mut admin_ctx)
            .await;

        // Subrequest must NOT be recorded.
        let (mut sub_session, _client) = new_duplex_session(
            "GET /slice/0 HTTP/1.1\r\nHost: live.test\r\n\r\n",
        )
        .await;
        sub_session.subrequest_ctx =
            Some(Box::new(pingora::proxy::subrequest::Ctx::builder().build()));
        let mut sub_ctx = Ctx::default();
        sub_ctx.state.status = Some(StatusCode::OK);
        server.logging(&mut sub_session, None, &mut sub_ctx).await;

        let entries =
            pingap_core::query_live_requests(&pingap_core::LiveRequestFilter {
                host: Some("live.test".to_string()),
                limit: 10,
                ..Default::default()
            });
        assert_eq!(1, entries.len());
        let entry = &entries[0];
        assert_eq!("test", entry.server);
        assert_eq!("https", entry.scheme);
        assert_eq!("live.test", entry.host);
        assert_eq!("POST", entry.method);
        assert_eq!("/v1/items?page=2", entry.uri);
        assert_eq!("/v1/items", entry.path);
        assert_eq!("api-loc", entry.location);
        assert_eq!("api-up", entry.upstream);
        assert_eq!("10.0.0.5:8080", entry.upstream_addr);
        assert_eq!(201, entry.status);
        assert_eq!(Some(17), entry.upstream_latency_ms);
        assert_eq!(256, entry.req_bytes);
        assert_eq!("203.0.113.88", entry.client_ip);
        assert_eq!(Some("req-live-1".to_string()), entry.request_id);
        assert_eq!("HTTP/1.1", entry.proto);
        assert_eq!(Some("TLSv1.3".to_string()), entry.tls_version);

        let streamed = rx.try_recv().unwrap();
        assert_eq!(entry, &streamed);
        assert!(rx.try_recv().is_err());

        drop(_sub_guard);
        pingap_core::touch_live_tail_lease(0);
        assert_eq!(false, pingap_core::should_sample_live_request());
    }

    #[tokio::test]
    async fn test_error_while_proxy_respects_retry_budget_and_window() {
        use pingora::upstreams::peer::HttpPeer;
        use pingora::{Error, ErrorType, RetryType};

        let server = new_server();
        let peer = HttpPeer::new("127.0.0.1:5000", false, String::new());
        let new_session = async || {
            let mock_io = Builder::new()
                .read(b"GET /retry HTTP/1.1\r\nHost: a\r\n\r\n")
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            session
        };
        let make_err = |etype: ErrorType, retry: RetryType| {
            let mut e = Error::new_up(etype);
            e.retry = retry;
            e
        };

        // `max_retries = Some(0)` refuses backend error retries immediately.
        let mut session = new_session().await;
        let mut ctx = Ctx::default();
        ctx.upstream.address = "127.0.0.1:5000".into();
        ctx.upstream.max_retries = Some(0);
        let e = server.error_while_proxy(
            &peer,
            &mut session,
            make_err(ErrorType::ReadError, RetryType::Decided(true)),
            &mut ctx,
            false,
        );
        assert_eq!(false, e.retry());
        assert_eq!(0, ctx.upstream.retries);
        assert_eq!(true, ctx.upstream.failed_addresses.is_empty());

        // `max_retries = Some(1)` permits one retry and rejects the second.
        let mut ctx = Ctx::default();
        ctx.upstream.address = "127.0.0.1:5000".into();
        ctx.upstream.max_retries = Some(1);
        let e1 = server.error_while_proxy(
            &peer,
            &mut session,
            make_err(ErrorType::ReadError, RetryType::Decided(true)),
            &mut ctx,
            false,
        );
        assert_eq!(true, e1.retry());
        assert_eq!(1, ctx.upstream.retries);
        assert_eq!(
            vec!["127.0.0.1:5000".to_string()],
            ctx.upstream.failed_addresses
        );

        let e2 = server.error_while_proxy(
            &peer,
            &mut session,
            make_err(ErrorType::ReadError, RetryType::Decided(true)),
            &mut ctx,
            false,
        );
        assert_eq!(false, e2.retry());
        assert_eq!(1, ctx.upstream.retries);

        // Retry budget is shared with `fail_to_connect`.
        let mut ctx = Ctx::default();
        ctx.upstream.address = "127.0.0.1:5000".into();
        ctx.upstream.max_retries = Some(1);
        let e_conn = server.fail_to_connect(
            &mut session,
            &peer,
            &mut ctx,
            Error::new_up(ErrorType::ConnectRefused),
        );
        assert_eq!(true, e_conn.retry());
        assert_eq!(1, ctx.upstream.retries);
        let e_proxy = server.error_while_proxy(
            &peer,
            &mut session,
            make_err(ErrorType::ReadError, RetryType::Decided(true)),
            &mut ctx,
            false,
        );
        assert_eq!(false, e_proxy.retry());
        assert_eq!(1, ctx.upstream.retries);

        // `connection_only` (stale pooled connection & H2 connection errors)
        // stays allowed within window even when `max_retries = Some(0)`.
        for (etype, retry, reused) in [
            (ErrorType::ReadError, RetryType::ReusedOnly, true),
            (ErrorType::H2Error, RetryType::Decided(true), true),
        ] {
            let mut ctx = Ctx::default();
            ctx.upstream.address = "127.0.0.1:5000".into();
            ctx.upstream.max_retries = Some(0);
            let e = server.error_while_proxy(
                &peer,
                &mut session,
                make_err(etype, retry),
                &mut ctx,
                reused,
            );
            assert_eq!(true, e.retry());
            assert_eq!(0, ctx.upstream.retries);
        }

        // Expired `max_retry_window` stops both normal and `connection_only` retries.
        let mut ctx = Ctx::default();
        ctx.upstream.address = "127.0.0.1:5000".into();
        ctx.upstream.max_retries = Some(3);
        ctx.upstream.max_retry_window = Some(Duration::from_millis(5));
        tokio::time::sleep(Duration::from_millis(15)).await;
        let e_expired = server.error_while_proxy(
            &peer,
            &mut session,
            make_err(ErrorType::ReadError, RetryType::Decided(true)),
            &mut ctx,
            false,
        );
        assert_eq!(false, e_expired.retry());
        assert_eq!(0, ctx.upstream.retries);

        let e_stale_expired = server.error_while_proxy(
            &peer,
            &mut session,
            make_err(ErrorType::ConnectionClosed, RetryType::ReusedOnly),
            &mut ctx,
            true,
        );
        assert_eq!(false, e_stale_expired.retry());
    }

    #[cfg(feature = "tracing")]
    #[tokio::test]
    async fn test_otel_upstream_span_retry_and_early_abort() {
        use pingap_core::{Features, OtelTracer};
        use pingap_otel::Context as OtelContext;
        use pingap_otel::global::BoxedTracer;
        use pingap_otel::trace::{
            Span, SpanBuilder, SpanContext, SpanId, Status, TraceFlags,
            TraceId, TraceState, Tracer,
        };
        use std::borrow::Cow;
        use std::sync::Mutex;

        #[derive(Clone, Default)]
        struct SpanState {
            ended: bool,
            attrs: Vec<KeyValue>,
            status: Status,
        }

        struct MockSpan {
            context: SpanContext,
            state: Arc<Mutex<SpanState>>,
        }

        type MockSpans = Arc<Mutex<Vec<Arc<Mutex<SpanState>>>>>;

        struct MockTracer {
            spans: MockSpans,
        }

        impl MockTracer {
            fn create() -> (BoxedTracer, MockSpans) {
                let spans = Arc::new(Mutex::new(Vec::new()));
                let tracer = BoxedTracer::new(Box::new(Self {
                    spans: spans.clone(),
                }));
                (tracer, spans)
            }
        }

        impl Tracer for MockTracer {
            type Span = MockSpan;

            fn build_with_context(
                &self,
                _builder: SpanBuilder,
                _parent_cx: &OtelContext,
            ) -> Self::Span {
                let state = Arc::new(Mutex::new(SpanState::default()));
                self.spans.lock().unwrap().push(state.clone());
                MockSpan {
                    context: SpanContext::new(
                        TraceId::from(11),
                        SpanId::from(22),
                        TraceFlags::SAMPLED,
                        false,
                        TraceState::default(),
                    ),
                    state,
                }
            }
        }

        impl Span for MockSpan {
            fn add_event_with_timestamp<T>(
                &mut self,
                _name: T,
                _timestamp: SystemTime,
                _attributes: Vec<KeyValue>,
            ) where
                T: Into<Cow<'static, str>>,
            {
            }
            fn span_context(&self) -> &SpanContext {
                &self.context
            }
            fn is_recording(&self) -> bool {
                true
            }
            fn set_attribute(&mut self, attribute: KeyValue) {
                self.state.lock().unwrap().attrs.push(attribute);
            }
            fn set_status(&mut self, status: Status) {
                self.state.lock().unwrap().status = status;
            }
            fn update_name<T>(&mut self, _new_name: T)
            where
                T: Into<Cow<'static, str>>,
            {
            }
            fn add_link(
                &mut self,
                _span_context: SpanContext,
                _attributes: Vec<KeyValue>,
            ) {
            }
            fn end_with_timestamp(&mut self, _timestamp: SystemTime) {
                self.state.lock().unwrap().ended = true;
            }
        }

        let server = new_server();
        let upstream = server.upstream_provider.get("charts").unwrap();
        let mock_io = Builder::new()
            .read(b"GET /trace HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let (tracer, spans) = MockTracer::create();
        let req_span = tracer.start("http");
        let prior_span = tracer.start("upstream-1");
        let mut ctx = Ctx {
            features: Some(Box::new(Features {
                otel_tracer: Some(OtelTracer::new(Arc::new(tracer), req_span)),
                upstream_span: Some(prior_span),
                ..Features::default()
            })),
            ..Ctx::default()
        };
        ctx.upstream.address = "10.0.0.9:80".into();
        ctx.upstream.reused = false;
        ctx.timing.upstream_connect = Some(7);
        ctx.timing.upstream_processing = Some(-10);

        // `new_peer` on retry must finish the prior failed attempt's span
        // with error status and prior attributes before creating the new span.
        let peer = new_peer(&session, &mut ctx, upstream, None).await.unwrap();
        assert_eq!("127.0.0.1:5000", peer.address().to_string());
        assert_eq!("127.0.0.1:5000", &*ctx.upstream.address);
        assert_eq!(
            true,
            ctx.features.as_ref().unwrap().upstream_span.is_some()
        );
        {
            let recorded = spans.lock().unwrap();
            // [0] req_span, [1] prior_span, [2] retry span created by `new_peer`
            assert_eq!(3, recorded.len());
            let state = recorded[1].lock().unwrap();
            assert_eq!(true, state.ended);
            assert!(matches!(state.status, Status::Error { .. }));
            assert_eq!(
                vec![
                    KeyValue::new("upstream.addr", "10.0.0.9:80"),
                    KeyValue::new("upstream.reused", false),
                    KeyValue::new("upstream.connect_time", 7_i64),
                    KeyValue::new("upstream.processing_time", 0_i64),
                    KeyValue::new("upstream.response_time", 0_i64),
                ],
                state.attrs
            );
            assert_eq!(false, recorded[2].lock().unwrap().ended);
        }

        // `logging` on early abort must annotate `upstream.*` attributes, set
        // error status, and clear/end the retry span created by `new_peer`.
        ctx.upstream.reused = true;
        ctx.timing.upstream_connect = Some(3);
        ctx.timing.upstream_processing = Some(9);
        ctx.timing.upstream_response = Some(-15);
        let err = pingora::Error::new_up(pingora::ErrorType::ReadError);
        server.logging(&mut session, Some(&err), &mut ctx).await;
        assert_eq!(
            true,
            ctx.features.as_ref().unwrap().upstream_span.is_none()
        );
        {
            let recorded = spans.lock().unwrap();
            let state = recorded[2].lock().unwrap();
            assert_eq!(true, state.ended);
            assert!(matches!(state.status, Status::Error { .. }));
            assert_eq!(
                vec![
                    KeyValue::new("upstream.connected", 0_i64),
                    KeyValue::new("upstream.addr", "127.0.0.1:5000"),
                    KeyValue::new("upstream.reused", true),
                    KeyValue::new("upstream.connect_time", 3_i64),
                    KeyValue::new("upstream.processing_time", 9_i64),
                    KeyValue::new("upstream.response_time", 0_i64),
                ],
                state.attrs
            );
        }

        // `logging` without error (e.g. bodyless path where `upstream_span`
        // remained) ends with attributes and `Status::Unset`.
        let clean_span = ctx
            .features
            .as_ref()
            .unwrap()
            .otel_tracer
            .as_ref()
            .unwrap()
            .tracer
            .start("upstream-3");
        ctx.features.as_mut().unwrap().upstream_span = Some(clean_span);
        server.logging(&mut session, None, &mut ctx).await;
        {
            let recorded = spans.lock().unwrap();
            let state = recorded[3].lock().unwrap();
            assert_eq!(true, state.ended);
            assert_eq!(Status::Unset, state.status);
            assert_eq!(5, state.attrs.len());
        }
    }

    #[tokio::test]
    async fn test_keepalive_reuse_restores_ja4_and_skips_store_lookup() {
        use pingap_core::Ja4Fingerprint;
        use pingap_core::ja4::testing::spec_example_body;
        use pingora::protocols::SocketDigest;

        assert!(std::mem::align_of::<ServerCounters>() >= 128);
        assert!(std::mem::size_of::<ServerCounters>() >= 128);
        assert_eq!(
            std::mem::size_of::<u32>(),
            std::mem::size_of::<KeepaliveReuse>()
        );

        let mut server = new_server();
        server.update_runtime_for_test(|rt| rt.enabled_ja4 = true);
        let store = Arc::new(Ja4Store::default());
        server.ja4 = Some(store.clone());

        let fp = Arc::new(
            Ja4Fingerprint::from_client_hello(&spec_example_body())
                .expect("spec example"),
        );
        #[cfg(unix)]
        let socket_digest = Arc::new(SocketDigest::from_raw_fd(0));
        #[cfg(unix)]
        store.insert(&socket_digest, fp.clone());

        let input_header =
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut ctx = Ctx::new();
        ctx.conn.ja4 = Some(fp.clone());
        let carried = server
            .persist_connection_context(&session, &ctx)
            .expect("carried marker");

        let mut reused_ctx = Ctx::new();
        server.on_connection_reuse(&mut session, &mut reused_ctx, carried);
        assert_eq!(true, reused_ctx.conn.reused);
        assert_eq!(2, reused_ctx.conn.requests_on_connection);
        assert_eq!(
            Some(fp.ja4()),
            reused_ctx.conn.ja4.as_deref().map(|f| f.ja4())
        );

        // Even if the store no longer holds a matching fingerprint (e.g., if
        // dropped/cleared), `initialize_context` keeps the restored one
        // without calling `store.get`.
        let another_fp = Arc::new(
            Ja4Fingerprint::from_client_hello(&spec_example_body())
                .expect("spec example"),
        );
        reused_ctx.conn.ja4 = Some(another_fp.clone());
        server.initialize_context(&mut session, &mut reused_ctx);
        assert_eq!(
            true,
            Arc::ptr_eq(reused_ctx.conn.ja4.as_ref().unwrap(), &another_fp)
        );
    }

    #[tokio::test]
    async fn test_keepalive_zst_markers_and_overflow_fallback() {
        assert_eq!(0, std::mem::size_of::<KeepaliveReuseZst<1>>());
        assert_eq!(0, std::mem::size_of::<KeepaliveReuseZst<32>>());

        let server = new_server();
        let input_header = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        for n in 1..=32u32 {
            let mut ctx = Ctx::new();
            ctx.conn.requests_on_connection = n;
            let carried = server
                .persist_connection_context(&session, &ctx)
                .expect("zst marker");
            assert_eq!(
                KEEPALIVE_ZST_TYPE_IDS[(n - 1) as usize],
                (*carried).type_id()
            );

            let mut reused_ctx = Ctx::new();
            server.on_connection_reuse(&mut session, &mut reused_ctx, carried);
            assert_eq!(true, reused_ctx.conn.reused);
            assert_eq!(n + 1, reused_ctx.conn.requests_on_connection);
        }

        // n > 32 falls back to KeepaliveReuse(u32).
        let mut ctx_33 = Ctx::new();
        ctx_33.conn.requests_on_connection = 33;
        let carried_33 = server
            .persist_connection_context(&session, &ctx_33)
            .expect("heap fallback");
        assert_eq!(
            std::any::TypeId::of::<KeepaliveReuse>(),
            (*carried_33).type_id()
        );
        let mut reused_33 = Ctx::new();
        server.on_connection_reuse(&mut session, &mut reused_33, carried_33);
        assert_eq!(34, reused_33.conn.requests_on_connection);
    }

    #[tokio::test]
    async fn test_server_route_cache_versioned_and_unversioned() {
        use pingap_config::LocationConf;
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

        struct CountingRouteProvider {
            version: AtomicU64,
            get_calls: AtomicUsize,
            route: ArcSwap<Option<Arc<ServerLocationRoute>>>,
        }
        impl ServerLocationsProvider for CountingRouteProvider {
            fn get(&self, _name: &str) -> Option<Arc<ServerLocationRoute>> {
                self.get_calls.fetch_add(1, Ordering::Relaxed);
                self.route.load().as_ref().clone()
            }
            fn version(&self) -> u64 {
                self.version.load(Ordering::Acquire)
            }
        }

        let loc_v1 = Arc::new(
            Location::new(
                "loc_v1",
                &LocationConf {
                    path: Some("/v1".to_string()),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let route_v1 = Arc::new(ServerLocationRoute::build(
            vec!["loc_v1".to_string()],
            |_| Some(loc_v1.clone()),
        ));
        let versioned = Arc::new(CountingRouteProvider {
            version: AtomicU64::new(1),
            get_calls: AtomicUsize::new(0),
            route: ArcSwap::from_pointee(Some(route_v1)),
        });

        let mut server = new_server();
        server.server_locations_provider = versioned.clone();

        for _ in 0..3 {
            let mock_io = Builder::new()
                .read(b"GET /v1 HTTP/1.1\r\nHost: a\r\n\r\n")
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::new();
            server
                .find_and_apply_location(&mut session, &mut ctx)
                .await
                .unwrap();
            assert_eq!("loc_v1", ctx.upstream.location.as_ref());
        }
        assert_eq!(1, versioned.get_calls.load(Ordering::Relaxed));

        // Bumping version refreshes the per-server cache once.
        let loc_v2 = Arc::new(
            Location::new(
                "loc_v2",
                &LocationConf {
                    path: Some("/v2".to_string()),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let route_v2 = Arc::new(ServerLocationRoute::build(
            vec!["loc_v2".to_string()],
            |_| Some(loc_v2.clone()),
        ));
        versioned.route.store(Arc::new(Some(route_v2)));
        versioned.version.store(2, Ordering::Release);

        let mock_io = Builder::new()
            .read(b"GET /v2 HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::new();
        server
            .find_and_apply_location(&mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!("loc_v2", ctx.upstream.location.as_ref());
        assert_eq!(2, versioned.get_calls.load(Ordering::Relaxed));

        // Unversioned provider (version == 0) bypasses the cache.
        let loc_u = Arc::new(
            Location::new(
                "loc_u",
                &LocationConf {
                    path: Some("/u".to_string()),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        struct UnversionedProvider {
            calls: AtomicUsize,
            route: Arc<ServerLocationRoute>,
        }
        impl ServerLocationsProvider for UnversionedProvider {
            fn get(&self, _name: &str) -> Option<Arc<ServerLocationRoute>> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                Some(self.route.clone())
            }
        }
        let unversioned = Arc::new(UnversionedProvider {
            calls: AtomicUsize::new(0),
            route: Arc::new(ServerLocationRoute::build(
                vec!["loc_u".to_string()],
                |_| Some(loc_u.clone()),
            )),
        });
        let mut unv_server = new_server();
        unv_server.server_locations_provider = unversioned.clone();
        for _ in 0..2 {
            let mock_io = Builder::new()
                .read(b"GET /u HTTP/1.1\r\nHost: a\r\n\r\n")
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::new();
            unv_server
                .find_and_apply_location(&mut session, &mut ctx)
                .await
                .unwrap();
            assert_eq!("loc_u", ctx.upstream.location.as_ref());
        }
        assert_eq!(2, unversioned.calls.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_plugin_chain_flags_short_circuit_unused_hooks() {
        struct ForbiddenCallPlugin;
        #[async_trait::async_trait]
        impl Plugin for ForbiddenCallPlugin {
            fn step(&self) -> PluginStep {
                panic!("step() must not be inspected when skipped by flags");
            }
            fn handles_upstream_response_body(&self) -> bool {
                panic!("handles_upstream_response_body() must not run");
            }
            fn handles_response_body(&self) -> bool {
                panic!("handles_response_body() must not run");
            }
            fn handles_plugin_response(&self) -> bool {
                panic!("handles_plugin_response() must not run");
            }
            fn handle_upstream_response(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                _upstream_response: &mut pingora::http::ResponseHeader,
            ) -> pingora::Result<ResponsePluginResult> {
                panic!("handle_upstream_response() must not run when EMPTY");
            }
            async fn handle_response(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                _upstream_response: &mut pingora::http::ResponseHeader,
            ) -> pingora::Result<ResponsePluginResult> {
                panic!("handle_response() must not run when EMPTY");
            }
        }

        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let forbidden: Arc<[pingap_core::NamedPlugin]> = Arc::from([(
            Arc::from("forbidden"),
            Arc::new(ForbiddenCallPlugin) as Arc<dyn Plugin>,
        )]);

        let mut ctx = Ctx::new();
        ctx.plugins = Some(forbidden.clone());
        ctx.plugin_flags = PluginChainFlags {
            request_step_mask: PluginChainFlags::step_bit(PluginStep::Request),
            has_upstream_response_body: false,
            has_response_body: false,
            has_plugin_response: false,
        };

        assert_eq!(
            false,
            server
                .handle_request_plugin(
                    PluginStep::EarlyRequest,
                    &mut session,
                    &mut ctx,
                )
                .await
                .unwrap()
        );
        assert_eq!(
            false,
            server
                .handle_request_plugin(
                    PluginStep::ProxyUpstream,
                    &mut session,
                    &mut ctx,
                )
                .await
                .unwrap()
        );
        let mut body = Some(Bytes::from_static(b"hello"));
        server
            .handle_upstream_response_body_plugin(
                &mut session,
                &mut ctx,
                &mut body,
                true,
            )
            .unwrap();
        server
            .handle_response_body_plugin(
                &mut session,
                &mut ctx,
                &mut body,
                true,
            )
            .unwrap();
        assert_eq!(true, ctx.plugins.is_some());
        assert_eq!(true, ctx.response_plugins.is_none());

        // EMPTY skips response and upstream_response header hooks too.
        let mut empty_ctx = Ctx::new();
        empty_ctx.plugins = Some(forbidden);
        empty_ctx.plugin_flags = PluginChainFlags::EMPTY;
        let mut header =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        server
            .handle_upstream_response_plugin(
                &mut session,
                &mut empty_ctx,
                &mut header,
            )
            .unwrap();
        server
            .handle_response_plugin(&mut session, &mut empty_ctx, &mut header)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_plugin_timing_skipped_when_server_timing_disabled() {
        struct ModifyingPlugin;
        #[async_trait::async_trait]
        impl Plugin for ModifyingPlugin {
            fn handles_response_body(&self) -> bool {
                true
            }
            async fn handle_request(
                &self,
                _step: PluginStep,
                _session: &mut Session,
                _ctx: &mut Ctx,
            ) -> pingora::Result<RequestPluginResult> {
                Ok(RequestPluginResult::Continue)
            }
            fn handle_response_body(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                _body: &mut Option<bytes::Bytes>,
                _end_of_stream: bool,
            ) -> pingora::Result<ResponseBodyPluginResult> {
                Ok(ResponseBodyPluginResult::PartialReplaced)
            }
        }
        struct ModifyingProvider;
        impl PluginProvider for ModifyingProvider {
            fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                Some(Arc::new(ModifyingPlugin))
            }
        }

        let input_header = "GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let server = new_server_with(Some(Arc::new(ModifyingProvider)));
        server.update_runtime_for_test(|rt| rt.enable_server_timing = false);
        let mut ctx = Ctx {
            plugins: Some(Arc::from(vec![(
                Arc::from("mod"),
                Arc::new(ModifyingPlugin) as Arc<dyn Plugin>,
            )])),
            ..Default::default()
        };

        server
            .handle_request_plugin(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        let mut body = Some(bytes::Bytes::from_static(b"hi"));
        server
            .handle_response_body_plugin(
                &mut session,
                &mut ctx,
                &mut body,
                true,
            )
            .unwrap();
        assert_eq!(
            true,
            ctx.features
                .as_ref()
                .and_then(|f| f.plugin_processing_times.as_ref())
                .is_none()
        );

        server.update_runtime_for_test(|rt| rt.enable_server_timing = true);
        server
            .handle_request_plugin(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            true,
            ctx.features
                .as_ref()
                .and_then(|f| f.plugin_processing_times.as_ref())
                .is_some_and(|times| times.len() == 1)
        );
    }

    #[test]
    fn test_access_log_sink_key_distinguishes_filter_and_writer_params() {
        let s = |v: &str| v.to_string();
        assert_eq!(None, access_log_sink_key(None));
        assert_eq!(None, access_log_sink_key(Some(&s("tiny"))));
        assert_eq!(None, access_log_sink_key(Some(&s("{method} {uri}"))));

        assert_eq!(
            Some("stdout".to_string()),
            access_log_sink_key(Some(&s("stdout tiny")))
        );
        assert_eq!(
            Some("stdout".to_string()),
            access_log_sink_key(Some(&s(
                "/dev/stdout?skip=^/health&min_status=500&sample=0.5 json"
            )))
        );
        assert_eq!(
            Some("stdout?flush_timeout=1s".to_string()),
            access_log_sink_key(Some(&s(
                "stdout?flush_timeout=1s&min_latency=100ms tiny"
            )))
        );

        assert_eq!(
            Some("/var/log/a.log?keep=7d&rolling=hourly".to_string()),
            access_log_sink_key(Some(&s(
                "/var/log/a.log?rolling=hourly&skip=/ping&keep=7d tiny"
            )))
        );
        assert_eq!(
            Some("/var/log/a.log?keep=7d&rolling=hourly".to_string()),
            access_log_sink_key(Some(&s(
                "/var/log/a.log?keep=7d&min_status=400&rolling=hourly&sample=0.1 combined"
            )))
        );
        assert_ne!(
            access_log_sink_key(Some(&s("/var/log/a.log?rolling=hourly tiny"))),
            access_log_sink_key(Some(&s("/var/log/a.log?rolling=daily tiny")))
        );
        assert_ne!(
            access_log_sink_key(Some(&s("/var/log/a.log tiny"))),
            access_log_sink_key(Some(&s("/var/log/b.log tiny")))
        );
        assert_eq!(
            Some(
                "syslog://127.0.0.1:514?process=pingap&protocol=tcp"
                    .to_string()
            ),
            access_log_sink_key(Some(&s(
                "syslog://127.0.0.1:514?protocol=tcp&skip=/ping&process=pingap tiny"
            )))
        );
    }

    #[tokio::test]
    async fn test_server_runtime_hot_swap_and_access_log_routing() {
        let _access_log_lock =
            crate::access_log::ACCESS_LOG_TEST_LOCK.lock().await;

        struct Cleanup(&'static str);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                SERVER_REGISTRY.write().remove(self.0);
            }
        }

        const SERVER_NAME: &str = "runtime-hot-swap-test";
        let _cleanup = Cleanup(SERVER_NAME);

        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let initial_access_log = format!(
            "{}?rolling=hourly&skip=^/health$ tiny",
            log_path.display()
        );

        let mut base_conf = ServerConf {
            name: SERVER_NAME.to_string(),
            addr: "127.0.0.1:0".to_string(),
            access_log: Some(initial_access_log.clone()),
            error_template: "<html>{{content}}</html>".to_string(),
            strict_sni: false,
            enable_server_timing: false,
            downstream_read_timeout: Some(Duration::from_secs(5)),
            downstream_write_timeout: Some(Duration::from_secs(6)),
            h1_pipelining: false,
            ..Default::default()
        };

        let (tx, mut rx) = tokio::sync::mpsc::channel::<BytesMut>(8);
        let pingap_conf = PingapConfig::new(TEST_TOML.as_ref(), false).unwrap();
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        let config_manager = Arc::new(
            new_file_config_manager(&file.path().to_string_lossy()).unwrap(),
        );
        let ctx_template = AppContext {
            logger: Some(tx),
            config_manager,
            server_locations_provider: Arc::new({
                struct EmptyServerLocations;
                impl ServerLocationsProvider for EmptyServerLocations {
                    fn get(
                        &self,
                        _name: &str,
                    ) -> Option<Arc<crate::ServerLocationRoute>>
                    {
                        None
                    }
                }
                EmptyServerLocations
            }),
            location_provider: Arc::new({
                struct EmptyLocations;
                impl LocationProvider for EmptyLocations {
                    fn get(&self, _name: &str) -> Option<Arc<Location>> {
                        None
                    }
                    fn stats(&self) -> HashMap<String, LocationStats> {
                        HashMap::new()
                    }
                }
                EmptyLocations
            }),
            upstream_provider: Arc::new({
                struct EmptyUpstreams;
                impl UpstreamProvider for EmptyUpstreams {
                    fn get(&self, _name: &str) -> Option<Arc<Upstream>> {
                        None
                    }
                    fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                        vec![]
                    }
                }
                EmptyUpstreams
            }),
            plugin_provider: Arc::new({
                struct EmptyPlugins;
                impl PluginProvider for EmptyPlugins {
                    fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                        None
                    }
                }
                EmptyPlugins
            }),
            certificate_provider: Arc::new({
                struct EmptyCerts;
                impl CertificateProvider for EmptyCerts {
                    fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
                        None
                    }
                    fn list(&self) -> Arc<DynamicCertificates> {
                        Arc::new(AHashMap::new())
                    }
                    fn store(&self, _data: DynamicCertificates) {}
                }
                EmptyCerts
            }),
        };
        let _ = pingap_conf;

        let server = Server::new(&base_conf, ctx_template).unwrap();
        let runtime_ref = server.runtime.clone();
        // `check` must NOT register in SERVER_REGISTRY.
        assert_eq!(false, SERVER_REGISTRY.read().contains_key(SERVER_NAME));

        // Hold a second Server clone via `runtime_ref`? Instead keep one Server
        // to drive hooks and register via `run()` on a matching Server sharing
        // `SERVER_REGISTRY`! Wait: `run` consumes `self` into HttpProxy, so
        // let's drive hooks via `Server` before `run`? Wait: `Server::run` builds
        // HttpProxy which owns `Server`, and we also want to call `server.logging`!
        // Let's register via a `Server` built with `Server::new` -> `run`, and
        // inspect `runtime_ref` + `SERVER_REGISTRY`!
        let server_for_run = Server::new(
            &base_conf,
            AppContext {
                logger: server.access_logger.load().sender.clone(),
                config_manager: server.config_manager.clone(),
                server_locations_provider: server
                    .server_locations_provider
                    .clone(),
                location_provider: server.location_provider.clone(),
                upstream_provider: server.upstream_provider.clone(),
                plugin_provider: server.plugin_provider.clone(),
                certificate_provider: server.certificate_provider.clone(),
            },
        )
        .unwrap();
        let _services = server_for_run
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();
        assert_eq!(true, SERVER_REGISTRY.read().contains_key(SERVER_NAME));
        // Point `server.runtime` and `server.access_logger` to the registered
        // server's handles so calling `server.logging` / `write_access_log`
        // observes the live swap too.
        let mut live_server = server;
        {
            let registry = SERVER_REGISTRY.read();
            let entry = registry.get(SERVER_NAME).unwrap();
            live_server.runtime = entry.runtime.clone();
            live_server.access_logger = entry.access_logger.clone();
        }
        drop(runtime_ref);

        // Compatible filter + format + runtime field updates swap in place
        // and keep the existing startup sender channel.
        let same_sink_new_filter = format!(
            "{}?rolling=hourly&min_status=500 json",
            log_path.display()
        );
        assert_eq!(
            true,
            can_hot_reload_server_access_log(
                SERVER_NAME,
                base_conf.access_log.as_ref(),
                Some(&same_sink_new_filter),
            )
        );
        let file_b_path = dir.path().join("other.log");
        let new_file_sink =
            format!("{}?rolling=hourly tiny", file_b_path.display());
        assert_eq!(
            true,
            can_hot_reload_server_access_log(
                SERVER_NAME,
                base_conf.access_log.as_ref(),
                Some(&new_file_sink),
            )
        );

        base_conf.access_log = Some(same_sink_new_filter.clone());
        base_conf.error_template = r#"{"err":"{{content}}"}"#.to_string();
        base_conf.strict_sni = true;
        base_conf.enable_server_timing = true;
        base_conf.downstream_read_timeout = Some(Duration::from_secs(12));
        base_conf.downstream_write_timeout = Some(Duration::from_secs(15));
        base_conf.h1_pipelining = true;

        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &base_conf).unwrap()
        );
        {
            let rt = live_server.runtime.load();
            assert_eq!(true, rt.strict_sni);
            assert_eq!(true, rt.enable_server_timing);
            assert_eq!(
                Some(Duration::from_secs(12)),
                rt.downstream_read_timeout
            );
            assert_eq!(
                Some(Duration::from_secs(15)),
                rt.downstream_write_timeout
            );
            assert_eq!(true, rt.h1_pipelining);
            assert_eq!(true, rt.error_template.is_json());
            assert_eq!(false, rt.access_log_to_application);
            assert_eq!(true, rt.log_filter.is_some());
        }
        live_server.write_access_log(
            BytesMut::from("still-startup-rx"),
            live_server.runtime.load().access_log_to_application,
        );
        assert_eq!(
            BytesMut::from("still-startup-rx"),
            rx.recv().await.unwrap()
        );

        // Invalid filter fails validation and leaves previous runtime & logger intact.
        let mut bad_conf = ServerConf {
            name: SERVER_NAME.to_string(),
            access_log: Some(format!(
                "{}?rolling=hourly&skip=( tiny",
                log_path.display()
            )),
            ..Default::default()
        };
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &bad_conf).is_err()
        );
        assert_eq!(true, live_server.runtime.load().strict_sni);

        // Switching to application log swaps away from startup file channel.
        let app_log = "tiny".to_string();
        base_conf.access_log = Some(app_log.clone());
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &base_conf).unwrap()
        );
        assert_eq!(true, live_server.runtime.load().access_log_to_application);
        assert_eq!(true, live_server.access_logger.load().to_application);
        assert_eq!(true, live_server.access_logger.load().sender.is_some());
        live_server.write_access_log(
            BytesMut::from("to-app-log"),
            live_server.runtime.load().access_log_to_application,
        );
        assert_eq!(true, rx.try_recv().is_err());

        // Helper to read all matching rolled/plain file lines in `dir` by prefix.
        let read_prefix = |prefix: &str| -> String {
            let mut out = String::new();
            for entry in std::fs::read_dir(dir.path()).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(prefix) {
                    out.push_str(
                        &std::fs::read_to_string(entry.path()).unwrap(),
                    );
                }
            }
            out
        };

        // Switching to a new file sink (`file_a`) writes real lines to `file_a`.
        let file_a_path = dir.path().join("live_a.log");
        let file_a_conf =
            format!("{}?rolling=never tiny", file_a_path.display());
        base_conf.access_log = Some(file_a_conf);
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &base_conf).unwrap()
        );
        assert_eq!(false, live_server.runtime.load().access_log_to_application);
        live_server.write_access_log(
            BytesMut::from("line-in-file-a\n"),
            live_server.runtime.load().access_log_to_application,
        );

        // Switching from `file_a` -> `file_b` drops `file_a`'s sender (flushing it)
        // and routes subsequent lines to `file_b`.
        base_conf.access_log =
            Some(format!("{}?rolling=never tiny", file_b_path.display()));
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &base_conf).unwrap()
        );
        live_server.write_access_log(
            BytesMut::from("line-in-file-b\n"),
            live_server.runtime.load().access_log_to_application,
        );

        // An unopenable sink fails cleanly and keeps `file_b` active!
        let blocking_file = dir.path().join("not_a_dir");
        std::fs::write(&blocking_file, b"x").unwrap();
        bad_conf.access_log =
            Some(format!("{}/bad.log tiny", blocking_file.display()));
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &bad_conf).is_err()
        );
        live_server.write_access_log(
            BytesMut::from("still-in-file-b\n"),
            live_server.runtime.load().access_log_to_application,
        );

        // Disabling `access_log` clears `ActiveAccessLogger` (`sender = None`),
        // dropping `file_b`'s sender so it drains and flushes immediately.
        base_conf.access_log = None;
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &base_conf).unwrap()
        );
        assert_eq!(true, live_server.access_logger.load().sender.is_none());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let a = read_prefix("live_a.log");
            let b = read_prefix("other.log");
            if a.contains("line-in-file-a")
                && b.contains("line-in-file-b")
                && b.contains("still-in-file-b")
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for access logs: a={a:?}, b={b:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Unregistered server returns Ok(false).
        assert_eq!(
            false,
            try_reload_server_runtime("unregistered-server", &base_conf)
                .unwrap()
        );
    }

    #[test]
    fn test_server_runtime_ip_acl_and_rate_drain_config() {
        let mut conf = ServerConf {
            name: "acl-rate-test".to_string(),
            allow_ips: Some(vec!["10.0.0.0/8".to_string()]),
            deny_ips: Some(vec!["10.0.0.99".to_string()]),
            min_send_rate: Some(4096),
            total_drain_timeout: Some(Duration::from_secs(9)),
            ..Default::default()
        };
        let rt = ServerRuntime::try_from_conf(&conf).unwrap();
        assert_eq!(true, rt.is_ip_allowed("10.0.0.5".parse().unwrap()));
        assert_eq!(false, rt.is_ip_allowed("10.0.0.99".parse().unwrap()));
        assert_eq!(false, rt.is_ip_allowed("192.168.1.1".parse().unwrap()));
        // IPv4-mapped IPv6 address canonicalizes cleanly.
        assert_eq!(true, rt.is_ip_allowed("::ffff:10.0.0.5".parse().unwrap()));
        assert_eq!(Some(4096), rt.min_send_rate);
        assert_eq!(Some(Duration::from_secs(9)), rt.total_drain_timeout);

        conf.allow_ips = Some(vec!["not-an-ip".to_string()]);
        assert_eq!(true, ServerRuntime::try_from_conf(&conf).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_server_proxy_protocol_tlvs_reuse_and_plain_http_acl_hot_reload()
     {
        use pingora::protocols::GetSocketDigest;
        use std::os::unix::io::AsRawFd;
        use tokio::net::{TcpListener, TcpStream};

        struct Cleanup(&'static str);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                SERVER_REGISTRY.write().remove(self.0);
            }
        }
        const SERVER_NAME: &str = "acl-tlv-live-test";
        let _cleanup = Cleanup(SERVER_NAME);

        let dir = tempfile::tempdir().unwrap();
        let toml = TEST_TOML
            .replace("proxy_protocol = false", "proxy_protocol = true");
        let mut server = new_server_from(&toml, None);
        server.name = SERVER_NAME.to_string();
        if server.proxy_protocol_tlvs.is_none() {
            server.proxy_protocol_tlvs =
                Some(Arc::new(ProxyProtocolTlvStore::default()));
        }
        let store = server.proxy_protocol_tlvs.clone().unwrap();

        let _ = dir;
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        let config_manager = Arc::new(
            new_file_config_manager(&file.path().to_string_lossy()).unwrap(),
        );
        let mut base_conf = ServerConf {
            name: SERVER_NAME.to_string(),
            addr: "127.0.0.1:0".to_string(),
            proxy_protocol: true,
            allow_ips: Some(vec!["127.0.0.1".to_string()]),
            min_send_rate: Some(1024),
            total_drain_timeout: Some(Duration::from_secs(4)),
            ..Default::default()
        };
        let run_ctx = AppContext {
            logger: server.access_logger.load().sender.clone(),
            config_manager,
            server_locations_provider: server.server_locations_provider.clone(),
            location_provider: server.location_provider.clone(),
            upstream_provider: server.upstream_provider.clone(),
            plugin_provider: server.plugin_provider.clone(),
            certificate_provider: server.certificate_provider.clone(),
        };
        let _services = Server::new(&base_conf, run_ctx)
            .unwrap()
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();
        server.runtime = SERVER_REGISTRY
            .read()
            .get(SERVER_NAME)
            .unwrap()
            .runtime
            .clone();

        // Real connected socket gives Session a SocketDigest without TLS (`ssl_digest = None`).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(
            &mut client,
            b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n",
        )
        .await
        .unwrap();
        let (sock, _) = listener.accept().await.unwrap();
        let mut l4 = pingora::protocols::l4::stream::Stream::from(sock);
        let digest = Arc::new(pingora::protocols::SocketDigest::from_raw_fd(
            l4.as_raw_fd(),
        ));
        l4.set_socket_digest(pingora::protocols::SocketDigest::from_raw_fd(
            l4.as_raw_fd(),
        ));
        let real_digest = l4.get_socket_digest().unwrap();
        drop(digest);
        let expected_tlvs = Arc::new(pingap_core::ProxyProtocolTlvs {
            authority: Some("pp.example.com".to_string()),
            aws_vpce_id: Some("vpce-abc".to_string()),
            ..Default::default()
        });
        store.insert(&real_digest, expected_tlvs.clone());

        let mut session = Session::new_h1(Box::new(l4));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        assert_eq!(
            true,
            server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .is_ok()
        );
        assert_eq!(Some(expected_tlvs.clone()), ctx.conn.proxy_protocol_tlvs);

        // Verify persist_connection_context + on_connection_reuse carry TLVs across keepalive.
        let persisted =
            server.persist_connection_context(&session, &ctx).unwrap();
        let mut reused_ctx = Ctx::default();
        server.on_connection_reuse(&mut session, &mut reused_ctx, persisted);
        assert_eq!(true, reused_ctx.conn.reused);
        assert_eq!(Some(expected_tlvs), reused_ctx.conn.proxy_protocol_tlvs);

        // Hot-reload deny_ips to block 127.0.0.1; plain-HTTP early_request_filter rejects cleanly.
        base_conf.deny_ips = Some(vec!["127.0.0.1".to_string()]);
        base_conf.min_send_rate = Some(2048);
        base_conf.total_drain_timeout = Some(Duration::from_secs(7));
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &base_conf).unwrap()
        );
        assert_eq!(Some(2048), server.runtime.load().min_send_rate);
        assert_eq!(
            Some(Duration::from_secs(7)),
            server.runtime.load().total_drain_timeout
        );

        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let mut client2 = TcpStream::connect(addr2).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(
            &mut client2,
            b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n",
        )
        .await
        .unwrap();
        let (sock2, _) = listener2.accept().await.unwrap();
        let mut l4_2 = pingora::protocols::l4::stream::Stream::from(sock2);
        l4_2.set_socket_digest(pingora::protocols::SocketDigest::from_raw_fd(
            l4_2.as_raw_fd(),
        ));
        let mut session2 = Session::new_h1(Box::new(l4_2));
        session2.read_request().await.unwrap();
        let mut ctx2 = Ctx::default();
        let err = server
            .early_request_filter(&mut session2, &mut ctx2)
            .await
            .unwrap_err();
        assert_eq!(pingora::ErrorType::ConnectionClosed, *err.etype());
    }

    #[cfg(unix)]
    fn build_pp2_ssl_header(
        src_ip: [u8; 4],
        src_port: u16,
        sub_tlvs: &[(u8, &[u8])],
    ) -> Vec<u8> {
        let mut ssl_payload = vec![0x01, 0x00, 0x00, 0x00, 0x00];
        for (sub_type, val) in sub_tlvs {
            ssl_payload.push(*sub_type);
            ssl_payload.extend_from_slice(&(val.len() as u16).to_be_bytes());
            ssl_payload.extend_from_slice(val);
        }
        let mut tlv = vec![pingap_core::PP2_TYPE_SSL];
        tlv.extend_from_slice(&(ssl_payload.len() as u16).to_be_bytes());
        tlv.extend_from_slice(&ssl_payload);

        let mut payload = Vec::with_capacity(12 + tlv.len());
        payload.extend_from_slice(&src_ip);
        payload.extend_from_slice(&[198, 51, 100, 1]);
        payload.extend_from_slice(&src_port.to_be_bytes());
        payload.extend_from_slice(&443u16.to_be_bytes());
        payload.extend_from_slice(&tlv);

        let mut out = Vec::with_capacity(16 + payload.len());
        out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
        out.push(0x21);
        out.push(0x11);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&payload);
        out
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_server_proxy_protocol_ssl_sub_tlvs_end_to_end() {
        use pingora::protocols::GetSocketDigest;
        use std::os::unix::io::AsRawFd;
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};

        let toml = TEST_TOML
            .replace("proxy_protocol = false", "proxy_protocol = true");
        let mut server = new_server_from(&toml, None);
        if server.proxy_protocol_tlvs.is_none() {
            server.proxy_protocol_tlvs =
                Some(Arc::new(ProxyProtocolTlvStore::default()));
        }
        let store = server.proxy_protocol_tlvs.clone().unwrap();

        let pp2 = build_pp2_ssl_header(
            [192, 0, 2, 50],
            51234,
            &[
                (pingap_core::PP2_SUBTYPE_SSL_VERSION, b"TLSv1.3"),
                (pingap_core::PP2_SUBTYPE_SSL_CN, b"mtls-client.example"),
                (
                    pingap_core::PP2_SUBTYPE_SSL_CIPHER,
                    b"TLS_AES_256_GCM_SHA384",
                ),
            ],
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&pp2).await.unwrap();
        client
            .write_all(
                b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\nX-PP-TLS-Ver: TLSv1.0\r\nX-PP-TLS-CN: spoofed.invalid\r\nX-PP-TLS-Cipher: RC4\r\n\r\n",
            )
            .await
            .unwrap();

        let (sock, _) = listener.accept().await.unwrap();
        let mut l4 = pingora::protocols::l4::stream::Stream::from(sock);
        l4.set_socket_digest(pingora::protocols::SocketDigest::from_raw_fd(
            l4.as_raw_fd(),
        ));

        let tlvs = crate::proxy_protocol::accept_with_tlvs(
            &mut l4,
            crate::proxy_protocol::TIMEOUTS,
            |ip| ip.is_loopback(),
        )
        .await
        .unwrap()
        .unwrap();
        let digest = l4.get_socket_digest().unwrap();
        store.insert(&digest, tlvs);

        let mut session = Session::new_h1(Box::new(l4));
        session.read_request().await.unwrap();

        let mut ctx = Ctx::default();
        assert_eq!(
            true,
            server
                .early_request_filter(&mut session, &mut ctx)
                .await
                .is_ok()
        );
        assert_eq!(Some("192.0.2.50"), ctx.conn.remote_addr.as_deref());

        let location = Arc::new(
            Location::new(
                "pp-ssl-loc",
                &pingap_config::LocationConf {
                    proxy_set_headers: Some(vec![
                        "x-pp-tls-ver:$proxy_protocol_tls_version".to_string(),
                        "x-pp-tls-cn:$proxy_protocol_tls_cn".to_string(),
                        "x-pp-tls-cipher:$proxy_protocol_tls_cipher"
                            .to_string(),
                    ]),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        ctx.upstream.location_instance = Some(location.clone());

        let mut upstream_req = session.req_header().clone();
        server
            .upstream_request_filter(&mut session, &mut upstream_req, &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            "TLSv1.3",
            upstream_req
                .headers
                .get("x-pp-tls-ver")
                .unwrap()
                .to_str()
                .unwrap()
        );
        assert_eq!(
            "mtls-client.example",
            upstream_req
                .headers
                .get("x-pp-tls-cn")
                .unwrap()
                .to_str()
                .unwrap()
        );
        assert_eq!(
            "TLS_AES_256_GCM_SHA384",
            upstream_req
                .headers
                .get("x-pp-tls-cipher")
                .unwrap()
                .to_str()
                .unwrap()
        );

        let persisted =
            server.persist_connection_context(&session, &ctx).unwrap();
        let mut reused_ctx = Ctx::default();
        server.on_connection_reuse(&mut session, &mut reused_ctx, persisted);
        reused_ctx.upstream.location_instance = Some(location);
        let mut upstream_req2 = session.req_header().clone();
        server
            .upstream_request_filter(
                &mut session,
                &mut upstream_req2,
                &mut reused_ctx,
            )
            .await
            .unwrap();
        assert_eq!(
            "mtls-client.example",
            upstream_req2
                .headers
                .get("x-pp-tls-cn")
                .unwrap()
                .to_str()
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_should_retry_upstream_status() {
        let toml = TEST_TOML.replace(
            "upstream = \"charts\"",
            "upstream = \"charts\"\nretry_status_codes = \"502,503\"\nmax_retries = 2",
        );
        let server = new_server_from(&toml, None);
        let loc = server.location_provider.get("lo").unwrap();

        let make_session = async |raw: &str| {
            let mock_io = Builder::new().read(raw.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            session
        };

        let make_ctx = |loc: Arc<Location>,
                        retries: u8,
                        max_retries: Option<u8>,
                        window: Option<Duration>| Ctx {
            upstream: UpstreamInfo {
                location_instance: Some(loc),
                retries,
                max_retries,
                max_retry_window: window,
                ..Default::default()
            },
            ..Default::default()
        };

        // Idempotent methods match configured codes within budget; others do not.
        for method in ["GET", "HEAD", "PUT", "DELETE"] {
            let session = make_session(&format!(
                "{method} /x HTTP/1.1\r\nHost: a\r\n\r\n"
            ))
            .await;
            let ctx = make_ctx(loc.clone(), 0, Some(2), None);
            assert!(
                should_retry_upstream_status(
                    &session,
                    &ctx,
                    StatusCode::BAD_GATEWAY
                ),
                "{method} 502"
            );
            assert!(
                should_retry_upstream_status(
                    &session,
                    &ctx,
                    StatusCode::SERVICE_UNAVAILABLE
                ),
                "{method} 503"
            );
            assert!(
                !should_retry_upstream_status(
                    &session,
                    &ctx,
                    StatusCode::INTERNAL_SERVER_ERROR
                ),
                "{method} 500"
            );
        }

        // POST is non-idempotent and never retried by status.
        let post_session = make_session(
            "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let ctx = make_ctx(loc.clone(), 0, Some(2), None);
        assert!(!should_retry_upstream_status(
            &post_session,
            &ctx,
            StatusCode::SERVICE_UNAVAILABLE
        ));

        // Budget exhaustion: `max_retries = None` defaults to 1, `Some(0)` disables,
        // `Some(2)` permits retries 0 and 1 and stops at 2.
        let get_session =
            make_session("GET /x HTTP/1.1\r\nHost: a\r\n\r\n").await;
        assert!(should_retry_upstream_status(
            &get_session,
            &make_ctx(loc.clone(), 0, None, None),
            StatusCode::SERVICE_UNAVAILABLE
        ));
        assert!(!should_retry_upstream_status(
            &get_session,
            &make_ctx(loc.clone(), 1, None, None),
            StatusCode::SERVICE_UNAVAILABLE
        ));
        assert!(!should_retry_upstream_status(
            &get_session,
            &make_ctx(loc.clone(), 0, Some(0), None),
            StatusCode::SERVICE_UNAVAILABLE
        ));
        assert!(should_retry_upstream_status(
            &get_session,
            &make_ctx(loc.clone(), 1, Some(2), None),
            StatusCode::SERVICE_UNAVAILABLE
        ));
        assert!(!should_retry_upstream_status(
            &get_session,
            &make_ctx(loc.clone(), 2, Some(2), None),
            StatusCode::SERVICE_UNAVAILABLE
        ));

        // Expired retry window stops retries.
        let mut expired_ctx =
            make_ctx(loc.clone(), 0, Some(2), Some(Duration::from_millis(5)));
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!should_retry_upstream_status(
            &get_session,
            &expired_ctx,
            StatusCode::SERVICE_UNAVAILABLE
        ));
        expired_ctx.upstream.max_retry_window = None;

        // Subrequests never retry by status.
        let mut sub_session =
            make_session("GET /x HTTP/1.1\r\nHost: a\r\n\r\n").await;
        sub_session.subrequest_ctx =
            Some(Box::new(pingora::proxy::subrequest::Ctx::builder().build()));
        assert!(!should_retry_upstream_status(
            &sub_session,
            &expired_ctx,
            StatusCode::SERVICE_UNAVAILABLE
        ));

        // Once downstream response headers are written, status retry stops.
        let (mut written_session, _client) =
            new_duplex_session("GET /x HTTP/1.1\r\nHost: a\r\n\r\n").await;
        let hdr = ResponseHeader::build(200, None).unwrap();
        written_session
            .as_mut()
            .write_response_header(Box::new(hdr))
            .await
            .unwrap();
        assert!(!should_retry_upstream_status(
            &written_session,
            &expired_ctx,
            StatusCode::SERVICE_UNAVAILABLE
        ));
    }

    #[tokio::test]
    async fn test_upstream_status_retry_flow_and_no_fallback_spillover() {
        use pingap_core::UpstreamInstance;
        use pingora::upstreams::peer::{HttpPeer, Peer};

        #[derive(Default)]
        struct Recorder {
            responses: std::sync::Mutex<Vec<(String, u16)>>,
            failures: AtomicUsize,
        }
        impl UpstreamInstance for Recorder {
            fn on_transport_failure(&self, _address: &str) {
                self.failures.fetch_add(1, Ordering::Relaxed);
            }
            fn on_response(&self, address: &str, status: StatusCode) {
                self.responses
                    .lock()
                    .unwrap()
                    .push((address.to_string(), status.as_u16()));
            }
            fn completed(&self) -> i32 {
                0
            }
        }
        struct CountRespPlugin(Arc<AtomicUsize>);
        impl Plugin for CountRespPlugin {
            fn handle_upstream_response(
                &self,
                _session: &mut Session,
                _ctx: &mut Ctx,
                _upstream_response: &mut ResponseHeader,
            ) -> pingora::Result<ResponsePluginResult> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(ResponsePluginResult::Unchanged)
            }
        }

        // Two backends in `charts`, plus `fallback_upstream = "diving"`.
        let toml = TEST_TOML
            .replace(
                "addrs = [\"127.0.0.1:5000\"]",
                "addrs = [\"127.0.0.1:5000\", \"127.0.0.1:5002\"]",
            )
            .replace(
                "upstream = \"charts\"",
                "upstream = \"charts\"\nfallback_upstream = \"diving\"\nretry_status_codes = \"502,503\"\nmax_retries = 1",
            );
        let plugin_calls = Arc::new(AtomicUsize::new(0));
        let server = new_server_from(
            &toml,
            Some(Arc::new(CountingPluginProvider {
                plugin: Arc::new(CountRespPlugin(plugin_calls.clone())),
            })),
        );
        let (mut session, _client) = new_duplex_session(
            "GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n",
        )
        .await;
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();

        let peer1 = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        let addr1 = peer1.address().to_string();
        let recorder = Arc::new(Recorder::default());
        ctx.upstream.upstream_instance = Some(recorder.clone());
        ctx.timing.upstream_processing =
            Some(get_start_time(&ctx.timing.created_at));
        ctx.timing.upstream_first_body = ctx.timing.upstream_processing;

        // Attempt 1 returns 503 -> retried, plugin skipped, `on_response` recorded.
        let mut resp503 = ResponseHeader::build(503, None).unwrap();
        let err = server
            .upstream_response_filter(&mut session, &mut resp503, &mut ctx)
            .await
            .unwrap_err();
        assert_eq!(&pingora::ErrorSource::Upstream, err.esource());
        assert_eq!(&pingora::ErrorType::HTTPStatus(503), err.etype());
        assert!(err.retry());
        assert!(ctx.upstream.status_retried);
        assert!(ctx.state.retrying_status);
        assert_eq!(Some(StatusCode::SERVICE_UNAVAILABLE), ctx.upstream.status);
        assert_eq!(None, ctx.state.status);
        assert_eq!(None, ctx.timing.upstream_processing);
        assert_eq!(None, ctx.timing.upstream_first_body);
        assert_eq!(0, plugin_calls.load(Ordering::Relaxed));
        assert_eq!(
            vec![(addr1.clone(), 503)],
            *recorder.responses.lock().unwrap()
        );

        // `error_while_proxy` consumes `retrying_status`, skips `on_transport_failure`,
        // spends 1 budget slot, and remembers `addr1` as failed.
        let err = server.error_while_proxy(
            &peer1,
            &mut session,
            err,
            &mut ctx,
            false,
        );
        assert!(err.retry());
        assert!(!ctx.state.retrying_status);
        assert_eq!(1, ctx.upstream.retries);
        assert_eq!(0, recorder.failures.load(Ordering::Relaxed));
        assert_eq!(vec![addr1.clone()], ctx.upstream.failed_addresses);

        // `upstream_peer` must pick the other `charts` backend, NEVER `diving` fallback.
        let peer2 = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        let addr2 = peer2.address().to_string();
        assert_ne!(addr1, addr2);
        assert_ne!("127.0.0.1:5001", addr2);
        assert!(!ctx.upstream.fallback);
        assert_eq!("charts", &*ctx.upstream.name);

        // Attempt 2 returns 200 -> plugin runs once, final `ctx.state.status` is 200.
        ctx.timing.upstream_processing =
            Some(get_start_time(&ctx.timing.created_at));
        let mut resp200 = ResponseHeader::build(200, None).unwrap();
        server
            .upstream_response_filter(&mut session, &mut resp200, &mut ctx)
            .await
            .unwrap();
        assert_eq!(Some(StatusCode::OK), ctx.state.status);
        assert_eq!(Some(StatusCode::OK), ctx.upstream.status);
        assert_eq!(2, plugin_calls.load(Ordering::Relaxed));

        // Even with a single backend in `charts` + `fallback_upstream = "diving"`,
        // `status_retried` prevents spillover to `diving`!
        let single_toml = TEST_TOML.replace(
            "upstream = \"charts\"",
            "upstream = \"charts\"\nfallback_upstream = \"diving\"\nretry_status_codes = \"503\"",
        );
        let single_server = new_server_from(&single_toml, None);
        let (mut s_single, _c_single) = new_duplex_session(
            "GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n",
        )
        .await;
        let mut ctx_single = Ctx::default();
        single_server
            .early_request_filter(&mut s_single, &mut ctx_single)
            .await
            .unwrap();
        let p1 = single_server
            .upstream_peer(&mut s_single, &mut ctx_single)
            .await
            .unwrap();
        let mut r503 = ResponseHeader::build(503, None).unwrap();
        let e_status = single_server
            .upstream_response_filter(&mut s_single, &mut r503, &mut ctx_single)
            .await
            .unwrap_err();
        let e_status = single_server.error_while_proxy(
            &p1,
            &mut s_single,
            e_status,
            &mut ctx_single,
            false,
        );
        assert!(e_status.retry());
        assert_eq!(1, ctx_single.upstream.retries);
        let p2 = single_server
            .upstream_peer(&mut s_single, &mut ctx_single)
            .await
            .unwrap();
        assert_eq!("127.0.0.1:5000", p2.address().to_string());
        assert!(!ctx_single.upstream.fallback);
        assert_eq!("charts", &*ctx_single.upstream.name);

        // Attempt 2 also returning 503 exhausts default budget (1) and passes 503 through.
        single_server
            .upstream_response_filter(&mut s_single, &mut r503, &mut ctx_single)
            .await
            .unwrap();
        assert_eq!(
            Some(StatusCode::SERVICE_UNAVAILABLE),
            ctx_single.state.status
        );

        // Direct `error_while_proxy` budget check when `retrying_status = true` and exhausted.
        let mut exhausted_ctx = Ctx::default();
        exhausted_ctx.upstream.address = "127.0.0.1:5000".into();
        exhausted_ctx.upstream.retries = 1;
        exhausted_ctx.state.retrying_status = true;
        let mut forced = pingora::Error::explain(
            pingora::ErrorType::HTTPStatus(503),
            "retryable upstream status",
        );
        forced.as_up();
        forced.set_retry(true);
        let peer_dummy = HttpPeer::new("127.0.0.1:5000", false, String::new());
        let out_err = single_server.error_while_proxy(
            &peer_dummy,
            &mut s_single,
            forced,
            &mut exhausted_ctx,
            false,
        );
        assert!(!out_err.retry());
        assert!(!exhausted_ctx.state.retrying_status);
        assert!(exhausted_ctx.upstream.failed_addresses.is_empty());
    }

    #[tokio::test]
    async fn test_min_uses_and_stale_defaults_in_response_cache_filter() {
        let server = new_server();
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut resp = ResponseHeader::build_no_case(200, None).unwrap();
        resp.append_header("Cache-Control", "max-age=60").unwrap();

        // `min_uses_blocked = true` returns `Uncacheable(NoCacheReason::Deferred)`.
        let blocked = server
            .response_cache_filter(
                &session,
                &resp,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        min_uses_blocked: true,
                        stale_if_error: Some(Duration::from_secs(90)),
                        stale_while_revalidate: Some(Duration::from_secs(45)),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(matches!(
            blocked,
            RespCacheable::Uncacheable(NoCacheReason::Deferred)
        ));

        // `min_uses_blocked = false` stores with dynamic `stale_*` defaults when
        // origin omits those directives (for both `Cache-Control` and `default_ttl`).
        let stored_cc = server
            .response_cache_filter(
                &session,
                &resp,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        min_uses_blocked: false,
                        stale_if_error: Some(Duration::from_secs(90)),
                        stale_while_revalidate: Some(Duration::from_secs(45)),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap_meta();
        assert_eq!(45, stored_cc.stale_while_revalidate_sec());
        assert_eq!(90, stored_cc.stale_if_error_sec());

        let bare_resp = ResponseHeader::build_no_case(200, None).unwrap();
        let stored_own = server
            .response_cache_filter(
                &session,
                &bare_resp,
                &mut Ctx {
                    cache: Some(Box::new(CacheInfo {
                        default_ttl: Some(Duration::from_secs(5)),
                        stale_if_error: Some(Duration::from_secs(75)),
                        stale_while_revalidate: Some(Duration::from_secs(25)),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap_meta();
        assert_eq!(25, stored_own.stale_while_revalidate_sec());
        assert_eq!(75, stored_own.stale_if_error_sec());
    }

    #[tokio::test]
    async fn test_should_serve_stale_use_stale_and_non_5xx_interception() {
        use pingap_core::CacheUseStale;
        use pingora::cache::{CacheMeta, HitStatus, MemCache, Storage};

        static MEM_CACHE: LazyLock<MemCache> = LazyLock::new(MemCache::new);

        let server = new_server();
        let (mut session, _client) =
            new_duplex_session("GET /items/1 HTTP/1.1\r\nHost: a.test\r\n\r\n")
                .await;

        let upstream_status = |code: u16| {
            pingora::Error::create(
                pingora::ErrorType::HTTPStatus(code),
                pingora::ErrorSource::Upstream,
                None,
                None,
            )
        };

        // Updating and error mask checks via `Server::should_serve_stale`.
        let mut ctx = Ctx {
            cache: Some(Box::new(CacheInfo {
                use_stale: Some(
                    CacheUseStale::ERROR
                        | CacheUseStale::HTTP_503
                        | CacheUseStale::HTTP_429,
                ),
                ..Default::default()
            })),
            ..Default::default()
        };
        assert!(!server.should_serve_stale(&mut session, &mut ctx, None));
        assert!(server.should_serve_stale(
            &mut session,
            &mut ctx,
            Some(&pingora::Error::new_up(pingora::ErrorType::ConnectRefused))
        ));
        assert!(!server.should_serve_stale(
            &mut session,
            &mut ctx,
            Some(&pingora::Error::new_up(pingora::ErrorType::ReadTimedout))
        ));
        assert!(server.should_serve_stale(
            &mut session,
            &mut ctx,
            Some(&upstream_status(503))
        ));
        assert!(ctx.state.stale_for_status);
        ctx.state.stale_for_status = false;
        assert!(server.should_serve_stale(
            &mut session,
            &mut ctx,
            Some(&upstream_status(429))
        ));
        assert!(ctx.state.stale_for_status);
        assert!(!server.should_serve_stale(
            &mut session,
            &mut ctx,
            Some(&upstream_status(502))
        ));

        // Seed an expired cache entry with `stale_if_error = 60s` so
        // `session.cache.can_serve_stale_error()` is true.
        let key = CacheKey::new("GET:a.test/items/1", "");
        let now = SystemTime::now();
        let fresh_until = now.checked_sub(Duration::from_secs(5)).unwrap();
        let cached_resp = ResponseHeader::build(200, None).unwrap();
        let meta = CacheMeta::new(fresh_until, now, 0, 60, cached_resp);
        let span = pingora::cache::trace::Span::inactive().handle();
        let mut miss = MEM_CACHE
            .get_miss_handler(&key, &meta, &span)
            .await
            .unwrap();
        miss.write_body(Bytes::from_static(b"stale-body"), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();
        let (found_meta, hit_handler) =
            MEM_CACHE.lookup(&key, &span).await.unwrap().unwrap();

        session.cache.enable(&*MEM_CACHE, None, None, None, None);
        session.cache.set_cache_key(key);
        session
            .cache
            .cache_found(found_meta, hit_handler, HitStatus::Expired);
        assert!(session.cache.can_serve_stale_error());

        // `429` allowed by `use_stale` intercepts before plugins and returns
        // non-retryable upstream HTTPStatus(429) error for `handle_stale_if_error`.
        let mut resp429 = ResponseHeader::build(429, None).unwrap();
        let err = server
            .upstream_response_filter(&mut session, &mut resp429, &mut ctx)
            .await
            .unwrap_err();
        assert_eq!(&pingora::ErrorSource::Upstream, err.esource());
        assert_eq!(&pingora::ErrorType::HTTPStatus(429), err.etype());
        assert!(!err.retry());
        assert_eq!(Some(StatusCode::TOO_MANY_REQUESTS), ctx.upstream.status);
        assert_eq!(None, ctx.state.status);

        // `403` NOT in `use_stale` proceeds normally.
        let mut resp403 = ResponseHeader::build(403, None).unwrap();
        server
            .upstream_response_filter(&mut session, &mut resp403, &mut ctx)
            .await
            .unwrap();
        assert_eq!(Some(StatusCode::FORBIDDEN), ctx.state.status);
    }

    #[tokio::test]
    async fn test_status_retry_clears_upstream_status_for_circuit_breaker() {
        use pingap_core::UpstreamInstance;
        use pingora::upstreams::peer::Peer;

        #[derive(Default)]
        struct Recorder {
            responses: std::sync::Mutex<Vec<(String, u16)>>,
            transport_failures: std::sync::Mutex<Vec<String>>,
        }
        impl UpstreamInstance for Recorder {
            fn on_transport_failure(&self, address: &str) {
                self.transport_failures
                    .lock()
                    .unwrap()
                    .push(address.to_string());
            }
            fn on_response(&self, address: &str, status: StatusCode) {
                self.responses
                    .lock()
                    .unwrap()
                    .push((address.to_string(), status.as_u16()));
            }
            fn completed(&self) -> i32 {
                0
            }
        }

        let toml = TEST_TOML
            .replace(
                "addrs = [\"127.0.0.1:5000\"]",
                "addrs = [\"127.0.0.1:5000\", \"127.0.0.1:5002\"]",
            )
            .replace(
                "upstream = \"charts\"",
                "upstream = \"charts\"\nretry_status_codes = \"503\"\nmax_retries = 1",
            );
        let server = new_server_from(&toml, None);

        // (a) Attempt 1 returns 503 (retried) -> attempt 2 hits transport error before headers.
        let (mut session, _client) = new_duplex_session(
            "GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n",
        )
        .await;
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();

        let peer1 = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        let addr1 = peer1.address().to_string();
        let recorder = Arc::new(Recorder::default());
        ctx.upstream.upstream_instance = Some(recorder.clone());

        let mut resp503 = ResponseHeader::build(503, None).unwrap();
        let err1 = server
            .upstream_response_filter(&mut session, &mut resp503, &mut ctx)
            .await
            .unwrap_err();
        assert_eq!(Some(StatusCode::SERVICE_UNAVAILABLE), ctx.upstream.status);

        let err1 = server.error_while_proxy(
            &peer1,
            &mut session,
            err1,
            &mut ctx,
            false,
        );
        assert!(err1.retry());
        assert_eq!(None, ctx.upstream.status);
        assert!(recorder.transport_failures.lock().unwrap().is_empty());

        let peer2 = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        let addr2 = peer2.address().to_string();
        assert_ne!(addr1, addr2);
        ctx.upstream.upstream_instance = Some(recorder.clone());

        let err2 =
            pingora::Error::new(pingora::ErrorType::ReadTimedout).into_up();
        let err2 = server.error_while_proxy(
            &peer2,
            &mut session,
            err2,
            &mut ctx,
            false,
        );
        assert!(!err2.retry());
        assert_eq!(vec![addr2], *recorder.transport_failures.lock().unwrap());
        assert_eq!(vec![(addr1, 503)], *recorder.responses.lock().unwrap());

        // (b) When retry budget denies retrying, `ctx.upstream.status` stays `Some(503)`.
        let (mut session_b, _client_b) = new_duplex_session(
            "GET /vicanso/pingap HTTP/1.1\r\nHost: a\r\n\r\n",
        )
        .await;
        let mut ctx_b = Ctx::default();
        ctx_b.upstream.retries = 1;
        ctx_b.upstream.max_retries = Some(1);
        ctx_b.upstream.status = Some(StatusCode::SERVICE_UNAVAILABLE);
        ctx_b.state.retrying_status = true;
        let mut forced = pingora::Error::explain(
            pingora::ErrorType::HTTPStatus(503),
            "retryable upstream status",
        );
        forced.as_up();
        forced.set_retry(true);
        let err_b = server.error_while_proxy(
            &peer1,
            &mut session_b,
            forced,
            &mut ctx_b,
            false,
        );
        assert!(!err_b.retry());
        assert_eq!(
            Some(StatusCode::SERVICE_UNAVAILABLE),
            ctx_b.upstream.status
        );
    }

    fn make_test_ca_and_crl(
        cn: &str,
        crl_serial: u64,
    ) -> (String, String, String, String) {
        use pingap_certificate::rcgen;
        let mut ca_params =
            rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer =
            rcgen::Issuer::from_ca_cert_pem(&ca_cert.pem(), &ca_key).unwrap();

        let leaf_params =
            rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let t1 = rcgen::date_time_ymd(2026, 1, 1);
        let t2 = rcgen::date_time_ymd(2036, 1, 1);
        let crl = rcgen::CertificateRevocationListParams {
            this_update: t1,
            next_update: t2,
            crl_number: rcgen::SerialNumber::from(crl_serial),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(crl_serial),
                revocation_time: t1,
                reason_code: None,
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap();

        (
            ca_cert.pem(),
            crl.pem().unwrap(),
            leaf_cert.pem(),
            leaf_key.serialize_pem(),
        )
    }

    #[cfg(feature = "openssl")]
    #[tokio::test]
    async fn test_client_auth_per_sni_coalescing_421_guard() {
        use pingap_certificate::parse_certificates;
        use pingap_config::CertificateConf;
        use pingap_core::TlsClientCert;

        struct MapCerts(Arc<DynamicCertificates>);
        impl CertificateProvider for MapCerts {
            fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
                self.get_pair(sni).first().cloned()
            }
            fn get_pair(
                &self,
                sni: &str,
            ) -> pingap_certificate::CertificatePair {
                pingap_certificate::lookup_certificates(&self.0, sni)
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                Arc::clone(&self.0)
            }
            fn store(&self, _data: DynamicCertificates) {}
        }

        let (ca_a, _, cert_a, key_a) = make_test_ca_and_crl("mtls-a.test", 1);
        let (ca_b, _, cert_b, key_b) = make_test_ca_and_crl("mtls-b.test", 2);
        let (_, _, cert_wild, key_wild) =
            make_test_ca_and_crl("*.wild.test", 3);
        let (_, _, cert_pub, key_pub) = make_test_ca_and_crl("public.test", 4);

        let configs = HashMap::from([
            (
                "mtls-a".to_string(),
                CertificateConf {
                    domains: Some("mtls-a.test".to_string()),
                    tls_cert: Some(cert_a),
                    tls_key: Some(key_a),
                    tls_client_ca: Some(ca_a.clone()),
                    tls_client_auth: Some("require".to_string()),
                    ..Default::default()
                },
            ),
            (
                "mtls-b".to_string(),
                CertificateConf {
                    domains: Some("mtls-b.test".to_string()),
                    tls_cert: Some(cert_b),
                    tls_key: Some(key_b),
                    tls_client_ca: Some(ca_b),
                    tls_client_auth: Some("require".to_string()),
                    ..Default::default()
                },
            ),
            (
                "opt".to_string(),
                CertificateConf {
                    domains: Some("opt.test".to_string()),
                    tls_cert: Some(cert_pub.clone()),
                    tls_key: Some(key_pub.clone()),
                    tls_client_ca: Some(ca_a.clone()),
                    tls_client_auth: Some("optional".to_string()),
                    ..Default::default()
                },
            ),
            (
                "wild".to_string(),
                CertificateConf {
                    domains: Some("*.wild.test".to_string()),
                    tls_cert: Some(cert_wild),
                    tls_key: Some(key_wild),
                    tls_client_ca: Some(ca_a),
                    tls_client_auth: Some("require".to_string()),
                    ..Default::default()
                },
            ),
            (
                "public".to_string(),
                CertificateConf {
                    domains: Some("public.test".to_string()),
                    tls_cert: Some(cert_pub.clone()),
                    tls_key: Some(key_pub.clone()),
                    tls_client_auth: Some("none".to_string()),
                    ..Default::default()
                },
            ),
            (
                "default".to_string(),
                CertificateConf {
                    is_default: Some(true),
                    tls_cert: Some(cert_pub),
                    tls_key: Some(key_pub),
                    tls_client_auth: Some("none".to_string()),
                    ..Default::default()
                },
            ),
        ]);
        let (parsed, errors) = parse_certificates(&configs);
        assert_eq!(true, errors.is_empty(), "{errors:?}");
        let p_a = parsed["mtls-a.test"].client_auth_override_id().unwrap();
        let p_opt = parsed["opt.test"].client_auth_override_id().unwrap();
        let p_wild = parsed["*.wild.test"].client_auth_override_id().unwrap();
        assert_eq!(p_a, p_wild);

        let mut server = new_server();
        server.certificate_provider = Arc::new(MapCerts(Arc::new(parsed)));
        server.update_runtime_for_test(|rt| rt.strict_sni = false);

        let dummy_client_cert = Some(Arc::new(TlsClientCert {
            subject: "CN=cli".to_string(),
            serial: "01".to_string(),
            fingerprint: "abcd".to_string(),
        }));

        let run_req =
            async |server: &Server,
                   sni: Option<&str>,
                   host: &str,
                   policy_id: u128,
                   client_cert: Option<Arc<TlsClientCert>>| {
                let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
                let mock_io = Builder::new().read(req.as_bytes()).build();
                let mut session = Session::new_h1(Box::new(mock_io));
                session.read_request().await.unwrap();
                let mut ctx = Ctx::default();
                ctx.conn.tls_version = Some("TLSv1.3".into());
                ctx.conn.tls_server_name = sni.map(Arc::from);
                ctx.conn.tls_client_auth_policy_id = policy_id;
                ctx.conn.tls_client_cert = client_cert;
                server.early_request_filter(&mut session, &mut ctx).await
            };

        // 1. strict_sni = false: public (`0`) -> Host mtls-a.test (`require`) => 421.
        let err = run_req(&server, Some("public.test"), "mtls-a.test", 0, None)
            .await
            .unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());

        // 2. mtls-a.test (CA-A) -> Host mtls-b.test (CA-B) => 421.
        let err = run_req(
            &server,
            Some("mtls-a.test"),
            "mtls-b.test",
            p_a,
            dummy_client_cert.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());

        // 3. opt.test (`optional`, no client cert) -> Host mtls-a.test (`require`) => 421.
        let err =
            run_req(&server, Some("opt.test"), "mtls-a.test", p_opt, None)
                .await
                .unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
        // Even if policy_id matched somehow without a client cert, Require rejects.
        let err = run_req(&server, Some("opt.test"), "mtls-a.test", p_a, None)
            .await
            .unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());

        // 4. Omitted SNI (`None`, `"*"` policy `0`) -> Host mtls-a.test => 421.
        let err = run_req(&server, None, "mtls-a.test", 0, None)
            .await
            .unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());

        // 5. Same wildcard policy across coalesced hosts => allowed.
        assert_eq!(
            true,
            run_req(
                &server,
                Some("a.wild.test"),
                "b.wild.test:8443",
                p_wild,
                dummy_client_cert.clone(),
            )
            .await
            .is_ok()
        );
        assert_eq!(
            true,
            run_req(&server, Some("public.test"), "public.test", 0, None)
                .await
                .is_ok()
        );

        // 6. Keepalive reuse carries `tls_client_auth_policy_id` onto request 2.
        let req1 = "GET / HTTP/1.1\r\nHost: mtls-a.test\r\n\r\n";
        let mut s1 = Session::new_h1(Box::new(
            Builder::new().read(req1.as_bytes()).build(),
        ));
        s1.read_request().await.unwrap();
        let mut ctx1 = Ctx::default();
        ctx1.conn.tls_version = Some("TLSv1.3".into());
        ctx1.conn.tls_client_auth_policy_id = p_a;
        ctx1.conn.tls_client_cert = dummy_client_cert.clone();
        let carried = server.persist_connection_context(&s1, &ctx1).unwrap();

        let req2 = "GET / HTTP/1.1\r\nHost: mtls-b.test\r\n\r\n";
        let mut s2 = Session::new_h1(Box::new(
            Builder::new().read(req2.as_bytes()).build(),
        ));
        s2.read_request().await.unwrap();
        let mut ctx2 = Ctx::default();
        server.on_connection_reuse(&mut s2, &mut ctx2, carried);
        assert_eq!(p_a, ctx2.conn.tls_client_auth_policy_id);
        ctx2.conn.tls_version = Some("TLSv1.3".into());
        ctx2.conn.tls_client_cert = dummy_client_cert;
        let err = server
            .early_request_filter(&mut s2, &mut ctx2)
            .await
            .unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
    }

    #[tokio::test]
    async fn test_listener_client_auth_reload_and_coalescing() {
        struct Cleanup(&'static str);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                SERVER_REGISTRY.write().remove(self.0);
            }
        }
        const SERVER_NAME: &str = "listener-mtls-live-test";
        let _cleanup = Cleanup(SERVER_NAME);

        let dir = tempfile::tempdir().unwrap();
        let (ca_pem, crl1_pem, _, _) =
            make_test_ca_and_crl("listener.test", 10);
        let (_, crl2_pem, _, _) = make_test_ca_and_crl("listener.test", 11);
        let ca_path = dir.path().join("ca.pem");
        let crl_path = dir.path().join("crl.pem");
        std::fs::write(&ca_path, &ca_pem).unwrap();
        std::fs::write(&crl_path, &crl1_pem).unwrap();

        let base_toml = format!(
            r#"
[upstreams.charts]
addrs = ["127.0.0.1:5000"]

[locations.lo]
upstream = "charts"
path = "/"

[servers.{SERVER_NAME}]
addr = "127.0.0.1:0"
locations = ["lo"]
global_certificates = true
tls_client_ca = "{}"
tls_client_crl = "{}"
"#,
            ca_path.display(),
            crl_path.display()
        );
        let base_pingap_conf =
            PingapConfig::new(base_toml.as_bytes(), false).unwrap();
        let server_probe = new_server_from(&base_toml, None);
        let mut live_conf =
            parse_from_conf(base_pingap_conf.clone()).pop().unwrap();
        let server_for_run = Server::new(
            &live_conf,
            AppContext {
                logger: None,
                config_manager: server_probe.config_manager.clone(),
                server_locations_provider: server_probe
                    .server_locations_provider
                    .clone(),
                location_provider: server_probe.location_provider.clone(),
                upstream_provider: server_probe.upstream_provider.clone(),
                plugin_provider: server_probe.plugin_provider.clone(),
                certificate_provider: server_probe.certificate_provider.clone(),
            },
        )
        .unwrap();
        let _services = server_for_run
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();

        let mut server = server_probe;
        server.listener_client_auth = SERVER_REGISTRY
            .read()
            .get(SERVER_NAME)
            .unwrap()
            .tls
            .auth
            .clone();
        let p_initial = server.listener_client_auth.load().policy_id();
        assert_ne!(0, p_initial);
        assert_eq!(true, server.listener_client_auth.load().is_require());

        // 1. Hot-reload runtime from `require` -> `optional`.
        live_conf.tls_client_auth_optional = true;
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &live_conf).unwrap()
        );
        let p_opt = server.listener_client_auth.load().policy_id();
        assert_ne!(p_initial, p_opt);
        assert_eq!(false, server.listener_client_auth.load().is_require());

        // Invalid CA refuses runtime reload without touching live policy.
        let mut bad_conf = live_conf;
        bad_conf.tls_client_ca =
            Some(dir.path().join("missing-ca.pem").to_string_lossy().into());
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &bad_conf).is_err()
        );
        assert_eq!(p_opt, server.listener_client_auth.load().policy_id());

        // 2. File-watch reload picks up CRL update on disk and retries cleanly on transient invalid PEM.
        std::fs::write(&crl_path, "corrupt crl").unwrap();
        let (updated, errors) =
            try_reload_server_tls_files(&base_pingap_conf.servers);
        assert_eq!(true, updated.is_empty());
        assert_eq!(1, errors.len());
        assert_eq!(p_opt, server.listener_client_auth.load().policy_id());

        std::fs::write(&crl_path, &crl2_pem).unwrap();
        let (updated, errors) =
            try_reload_server_tls_files(&base_pingap_conf.servers);
        assert_eq!(vec![SERVER_NAME.to_string()], updated);
        assert_eq!(true, errors.is_empty());
        let p_reloaded = server.listener_client_auth.load().policy_id();
        assert_ne!(p_opt, p_reloaded);

        // Unchanged second pass is a no-op.
        let (updated, errors) =
            try_reload_server_tls_files(&base_pingap_conf.servers);
        assert_eq!(true, updated.is_empty());
        assert_eq!(true, errors.is_empty());

        // 3. Hot-reloaded listener policy enforces 421 even when `strict_sni = false`.
        let req = "GET / HTTP/1.1\r\nHost: inherit.test\r\n\r\n";
        let mut session = Session::new_h1(Box::new(
            Builder::new().read(req.as_bytes()).build(),
        ));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        ctx.conn.tls_version = Some("TLSv1.3".into());
        ctx.conn.tls_client_auth_policy_id = 0;
        let err = server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap_err();
        assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
    }

    #[tokio::test]
    async fn test_slow_outlier_header_latency_ejection_end_to_end() {
        use pingora::apps::ServerApp;
        use pingora::protocols::GetSocketDigest;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn spawn_backend<F, Fut>(handler: F) -> String
        where
            F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
            Fut: std::future::Future<Output = ()> + Send,
        {
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let handler = Arc::new(handler);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let h = handler.clone();
                    tokio::spawn(async move {
                        h(stream).await;
                    });
                }
            });
            addr
        }

        async fn read_http_request_end(stream: &mut tokio::net::TcpStream) {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            let mut body_expected: Option<usize> = None;
            let mut header_end = 0usize;
            loop {
                let n = stream.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if body_expected.is_none()
                    && let Some(pos) =
                        buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = pos + 4;
                    let head = String::from_utf8_lossy(&buf[..pos]);
                    let len = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    body_expected = Some(len);
                }
                if let Some(len) = body_expected
                    && buf.len() >= header_end + len
                {
                    break;
                }
            }
        }

        async fn send_raw_and_read(
            proxy_addr: std::net::SocketAddr,
            raw_req: Vec<u8>,
            slow_second_half: Option<Vec<u8>>,
        ) -> String {
            let mut client =
                tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
            client.write_all(&raw_req).await.unwrap();
            if let Some(rest) = slow_second_half {
                tokio::time::sleep(Duration::from_millis(120)).await;
                client.write_all(&rest).await.unwrap();
            }
            let mut out = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = client.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&tmp[..n]);
            }
            String::from_utf8_lossy(&out).into_owned()
        }

        // 1. Slow response headers (> 80ms) still serve full body to the client,
        //    and trip the consecutive-failure breaker so subsequent requests
        //    route only to the healthy peer.
        let slow_header_hits = Arc::new(AtomicU64::new(0));
        let slow_hits_clone = slow_header_hits.clone();
        let slow_addr = spawn_backend(move |mut stream| {
            let hits = slow_hits_clone.clone();
            async move {
                read_http_request_end(&mut stream).await;
                hits.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(130)).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nslow-head",
                    )
                    .await;
            }
        })
        .await;

        let fast_addr = spawn_backend(move |mut stream| async move {
            read_http_request_end(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nfast-peer",
                )
                .await;
        })
        .await;

        let toml_ejection = format!(
            r#"
[upstreams.pool]
addrs = ["{slow_addr}", "{fast_addr}"]
backend_slow_threshold = "80ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "pool"
path = "/"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#,
        );
        let server = new_server_from(&toml_ejection, None);
        let up = server.upstream_provider.get("pool").unwrap();
        let conf = Arc::new(configuration::ServerConf::default());
        let mut http_logic = http_proxy(&conf, server);
        http_logic.server_options = Some(HttpServerOptions::default());
        let app = Arc::new(http_logic);
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(async move {
            while let Ok((accepted, _)) = listener.accept().await {
                let app = app.clone();
                let rx = rx.clone();
                tokio::spawn(async move {
                    let mut stream = L4Stream::from(accepted);
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        let fd = stream.as_raw_fd();
                        stream.set_socket_digest(
                            pingora::protocols::SocketDigest::from_raw_fd(fd),
                        );
                    }
                    let _ = app.process_new(Box::new(stream), &rx).await;
                });
            }
        });

        let get_req =
            b"GET /test HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
                .to_vec();
        let mut saw_slow_ok = false;
        let mut routed_to_fast_after_open = 0u32;
        for _ in 0..5 {
            let resp =
                send_raw_and_read(proxy_addr, get_req.clone(), None).await;
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
            if resp.ends_with("slow-head") {
                saw_slow_ok = true;
            } else if saw_slow_ok && resp.ends_with("fast-peer") {
                routed_to_fast_after_open += 1;
            }
        }
        assert!(
            saw_slow_ok,
            "slow backend response should still succeed for caller"
        );
        assert!(routed_to_fast_after_open >= 2);
        assert_eq!(1, slow_header_hits.load(Ordering::Relaxed));
        assert_eq!(Some(&1), up.stats().circuit_states.get(&slow_addr));
        let slow_events = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::Slow),
            50,
        );
        assert!(
            slow_events.iter().any(|ev| {
                ev.category.as_deref() == Some("pool")
                    && ev.status == Some(200)
                    && ev.uri.as_deref() == Some("/test")
                    && ev.message.contains(&slow_addr)
                    && ev.message.contains("exceeded threshold 80ms")
            }),
            "expected Slow RecentEvent for {slow_addr}: {slow_events:?}"
        );
        proxy_task.abort();

        // 2. Fast headers + slow streaming body, slow client upload, and
        //    103 Early Hints + fast final 200 OK must NOT trip circuit breaker.
        let stream_addr = spawn_backend(move |mut stream| async move {
            read_http_request_end(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n",
                )
                .await;
            tokio::time::sleep(Duration::from_millis(10)).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nhello \r\n",
                )
                .await;
            tokio::time::sleep(Duration::from_millis(130)).await;
            let _ = stream.write_all(b"6\r\nstream\r\n0\r\n\r\n").await;
        })
        .await;

        let toml_stream = format!(
            r#"
[upstreams.stream_up]
addrs = ["{stream_addr}"]
backend_slow_threshold = "80ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "stream_up"
path = "/"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#,
        );
        let server2 = new_server_from(&toml_stream, None);
        let up2 = server2.upstream_provider.get("stream_up").unwrap();
        let mut http_logic2 = http_proxy(&conf, server2);
        http_logic2.server_options = Some(HttpServerOptions::default());
        let app2 = Arc::new(http_logic2);
        let listener2 =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr2 = listener2.local_addr().unwrap();
        let (_tx2, rx2) = tokio::sync::watch::channel(false);
        let proxy_task2 = tokio::spawn(async move {
            while let Ok((accepted, _)) = listener2.accept().await {
                let app = app2.clone();
                let rx = rx2.clone();
                tokio::spawn(async move {
                    let mut stream = L4Stream::from(accepted);
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        let fd = stream.as_raw_fd();
                        stream.set_socket_digest(
                            pingora::protocols::SocketDigest::from_raw_fd(fd),
                        );
                    }
                    let _ = app.process_new(Box::new(stream), &rx).await;
                });
            }
        });

        // Streaming response with 103 Early Hints and 130ms body gap.
        let resp_stream = send_raw_and_read(proxy_addr2, get_req, None).await;
        assert!(resp_stream.contains("hello "), "{resp_stream}");
        assert!(resp_stream.contains("stream"), "{resp_stream}");
        assert_ne!(Some(&1), up2.stats().circuit_states.get(&stream_addr));
        assert_eq!(
            1,
            up2.stats()
                .backend_stats
                .get(&stream_addr)
                .unwrap()
                .total_requests
        );
        assert_eq!(
            0.0,
            up2.stats()
                .backend_stats
                .get(&stream_addr)
                .unwrap()
                .failure_rate_percent
        );

        // Slow client upload (120ms pause before second chunk of POST body).
        let post_head = b"POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello".to_vec();
        let post_tail = b"world".to_vec();
        let resp_post =
            send_raw_and_read(proxy_addr2, post_head, Some(post_tail)).await;
        assert!(resp_post.contains("hello "), "{resp_post}");
        assert_ne!(Some(&1), up2.stats().circuit_states.get(&stream_addr));
        assert_eq!(
            2,
            up2.stats()
                .backend_stats
                .get(&stream_addr)
                .unwrap()
                .total_requests
        );
        assert_eq!(
            0.0,
            up2.stats()
                .backend_stats
                .get(&stream_addr)
                .unwrap()
                .failure_rate_percent
        );
        let stream_up_slow_events: Vec<_> = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::Slow),
            50,
        )
        .into_iter()
        .filter(|ev| ev.category.as_deref() == Some("stream_up"))
        .collect();
        assert!(
            stream_up_slow_events.is_empty(),
            "streaming body / slow client upload must not emit Slow events: {stream_up_slow_events:?}"
        );
        proxy_task2.abort();
    }

    #[cfg(feature = "tracing")]
    #[tokio::test]
    async fn test_server_otlp_exporter_hot_reload() {
        struct Cleanup(&'static str);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                SERVER_REGISTRY.write().remove(self.0);
                let _ = pingap_otel::remove_server_tracer(self.0);
            }
        }
        const SERVER_NAME: &str = "otlp-live-reload-test";
        let _cleanup = Cleanup(SERVER_NAME);

        let base_toml = format!(
            r#"
[upstreams.charts]
addrs = ["127.0.0.1:5000"]

[locations.lo]
upstream = "charts"
path = "/"

[servers.{SERVER_NAME}]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
        );
        let base_pingap_conf =
            PingapConfig::new(base_toml.as_bytes(), false).unwrap();
        let server_probe = new_server_from(&base_toml, None);
        let mut live_conf =
            parse_from_conf(base_pingap_conf.clone()).pop().unwrap();
        let server_for_run = Server::new(
            &live_conf,
            AppContext {
                logger: None,
                config_manager: server_probe.config_manager.clone(),
                server_locations_provider: server_probe
                    .server_locations_provider
                    .clone(),
                location_provider: server_probe.location_provider.clone(),
                upstream_provider: server_probe.upstream_provider.clone(),
                plugin_provider: server_probe.plugin_provider.clone(),
                certificate_provider: server_probe.certificate_provider.clone(),
            },
        )
        .unwrap();
        let _services = server_for_run
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();

        let mut server = server_probe;
        server.name = SERVER_NAME.to_string();
        server.runtime = SERVER_REGISTRY
            .read()
            .get(SERVER_NAME)
            .unwrap()
            .runtime
            .clone();
        assert_eq!(false, server.runtime.load().enabled_otel);
        assert!(pingap_otel::new_http_proxy_tracer(SERVER_NAME).is_none());

        // 1. Enable otlp_exporter live: runtime flips enabled_otel and initializes span tracer.
        live_conf.otlp_exporter = Some(
            "http://127.0.0.1:4318?protocol=http&sampler=always_on".to_string(),
        );
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &live_conf).unwrap()
        );
        assert_eq!(true, server.runtime.load().enabled_otel);
        assert!(pingap_otel::new_http_proxy_tracer(SERVER_NAME).is_some());

        let req = "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mut session = Session::new_h1(Box::new(
            Builder::new().read(req.as_bytes()).build(),
        ));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            true,
            ctx.features
                .as_ref()
                .and_then(|f| f.otel_tracer.as_ref())
                .is_some()
        );

        // 2. Invalid otlp_exporter query fails without disturbing live tracing.
        live_conf.otlp_exporter =
            Some("http://127.0.0.1:4317?sampler=bogus".to_string());
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &live_conf).is_err()
        );
        assert_eq!(true, server.runtime.load().enabled_otel);
        assert!(pingap_otel::new_http_proxy_tracer(SERVER_NAME).is_some());

        // 3. Update to a different protocol & sampler live.
        live_conf.otlp_exporter = Some(
            "http://127.0.0.1:4317?protocol=grpc&sampler=always_off"
                .to_string(),
        );
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &live_conf).unwrap()
        );
        assert_eq!(true, server.runtime.load().enabled_otel);
        assert!(pingap_otel::new_http_proxy_tracer(SERVER_NAME).is_some());

        // 4. Removing otlp_exporter disables tracing and retires provider.
        live_conf.otlp_exporter = None;
        assert_eq!(
            true,
            try_reload_server_runtime(SERVER_NAME, &live_conf).unwrap()
        );
        assert_eq!(false, server.runtime.load().enabled_otel);
        assert!(pingap_otel::new_http_proxy_tracer(SERVER_NAME).is_none());
    }

    #[tokio::test]
    async fn test_upstream_attempt_hook_retries_post_without_penalizing_backend()
     {
        struct MockCredHook {
            attempt: usize,
            seen_prepare: Arc<parking_lot::Mutex<Vec<String>>>,
            seen_status: Arc<parking_lot::Mutex<Vec<String>>>,
        }
        impl pingap_core::UpstreamAttemptHook for MockCredHook {
            fn prepare_upstream_request(
                &mut self,
                upstream_name: &str,
                upstream_request: &mut RequestHeader,
            ) -> pingora::Result<()> {
                self.seen_prepare.lock().push(upstream_name.to_string());
                self.attempt += 1;
                let value = if self.attempt == 1 {
                    "Bearer k1"
                } else {
                    "Bearer k2"
                };
                let _ = upstream_request.insert_header("authorization", value);
                Ok(())
            }

            fn on_upstream_status(
                &mut self,
                upstream_name: &str,
                status: StatusCode,
            ) -> pingap_core::UpstreamAttemptAction {
                self.seen_status.lock().push(upstream_name.to_string());
                if status == StatusCode::TOO_MANY_REQUESTS && self.attempt == 1
                {
                    pingap_core::UpstreamAttemptAction::RetryWithFreshCredential
                } else {
                    pingap_core::UpstreamAttemptAction::None
                }
            }
        }

        let server = new_server();
        let req = "POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\nContent-Length: 2\r\n\r\n{}";
        let mock_io = Builder::new().read(req.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let seen_prepare = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let seen_status = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let mut ctx = Ctx::default();
        ctx.upstream.name = "openai_primary".into();
        ctx.upstream.address = "127.0.0.1:9000".into();
        ctx.push_upstream_attempt_hook(Box::new(MockCredHook {
            attempt: 0,
            seen_prepare: seen_prepare.clone(),
            seen_status: seen_status.clone(),
        }));

        // Attempt 1 header mutation sets `Bearer k1`.
        let mut up_req1 =
            RequestHeader::build("POST", b"/v1/chat/completions", None)
                .unwrap();
        server
            .upstream_request_filter(&mut session, &mut up_req1, &mut ctx)
            .await
            .unwrap();
        assert_eq!("Bearer k1", up_req1.headers.get("authorization").unwrap());

        // Attempt 1 receives 429 -> hook triggers retryable status error.
        let mut resp429 = ResponseHeader::build(429, None).unwrap();
        let err = server
            .upstream_response_filter(&mut session, &mut resp429, &mut ctx)
            .await
            .unwrap_err();
        assert_eq!(true, ctx.state.retrying_credential);

        // `error_while_proxy` allows retrying POST and does not blame backend IP.
        let peer = HttpPeer::new(("127.0.0.1", 9000), false, String::new());
        let err =
            server.error_while_proxy(&peer, &mut session, err, &mut ctx, false);
        assert_eq!(true, err.retry());
        assert_eq!(1, ctx.upstream.retries);
        assert_eq!(false, ctx.state.retrying_credential);
        assert_eq!(true, ctx.upstream.failed_addresses.is_empty());

        // Attempt 2 header mutation injects `Bearer k2`.
        let mut up_req2 =
            RequestHeader::build("POST", b"/v1/chat/completions", None)
                .unwrap();
        server
            .upstream_request_filter(&mut session, &mut up_req2, &mut ctx)
            .await
            .unwrap();
        assert_eq!("Bearer k2", up_req2.headers.get("authorization").unwrap());

        // Failover / upstream switch passes the new upstream name to hooks.
        ctx.upstream.name = "openai_fallback".into();
        let mut up_req3 =
            RequestHeader::build("POST", b"/v1/chat/completions", None)
                .unwrap();
        server
            .upstream_request_filter(&mut session, &mut up_req3, &mut ctx)
            .await
            .unwrap();
        let mut resp200 = ResponseHeader::build(200, None).unwrap();
        server
            .upstream_response_filter(&mut session, &mut resp200, &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            vec![
                "openai_primary".to_string(),
                "openai_primary".to_string(),
                "openai_fallback".to_string(),
            ],
            *seen_prepare.lock()
        );
        assert_eq!(
            vec!["openai_primary".to_string(), "openai_fallback".to_string(),],
            *seen_status.lock()
        );
    }

    #[tokio::test]
    async fn test_upstream_attempt_hook_receives_upstream_name_across_failover()
    {
        struct ScopedMockHook {
            events: Arc<parking_lot::Mutex<Vec<(String, String)>>>,
        }
        impl pingap_core::UpstreamAttemptHook for ScopedMockHook {
            fn prepare_upstream_request(
                &mut self,
                upstream_name: &str,
                upstream_request: &mut RequestHeader,
            ) -> pingora::Result<()> {
                self.events
                    .lock()
                    .push(("prepare".to_string(), upstream_name.to_string()));
                if upstream_name == "charts" {
                    let _ = upstream_request
                        .insert_header("authorization", "Bearer primary-key");
                }
                Ok(())
            }

            fn on_upstream_status(
                &mut self,
                upstream_name: &str,
                status: StatusCode,
            ) -> pingap_core::UpstreamAttemptAction {
                self.events.lock().push((
                    format!("status:{}", status.as_u16()),
                    upstream_name.to_string(),
                ));
                pingap_core::UpstreamAttemptAction::None
            }
        }

        let server = new_server_from(
            &TEST_TOML.replace(
                "upstream = \"charts\"",
                "upstream = \"charts\"\nfallback_upstream = \"diving\"",
            ),
            None,
        );
        let mock_io = Builder::new()
            .read(
                b"POST /vicanso/pingap HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}",
            )
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        ctx.push_upstream_attempt_hook(Box::new(ScopedMockHook {
            events: events.clone(),
        }));

        // First attempt targets primary upstream `charts`.
        let peer = server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!("charts", &*ctx.upstream.name);
        let mut primary_req =
            RequestHeader::build("POST", b"/vicanso/pingap", None).unwrap();
        server
            .upstream_request_filter(&mut session, &mut primary_req, &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            Some("Bearer primary-key"),
            primary_req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
        );

        // Connect failure triggers fallback to `diving`.
        let retry = server
            .fail_to_connect(
                &mut session,
                &peer,
                &mut ctx,
                pingora::Error::new_up(pingora::ErrorType::ConnectRefused),
            )
            .retry();
        assert_eq!(true, retry);
        let _fallback_peer =
            server.upstream_peer(&mut session, &mut ctx).await.unwrap();
        assert_eq!("diving", &*ctx.upstream.name);

        let mut fallback_req =
            RequestHeader::build("POST", b"/vicanso/pingap", None).unwrap();
        server
            .upstream_request_filter(&mut session, &mut fallback_req, &mut ctx)
            .await
            .unwrap();
        assert_eq!(None, fallback_req.headers.get("authorization"));

        let mut fallback_resp = ResponseHeader::build(429, None).unwrap();
        server
            .upstream_response_filter(
                &mut session,
                &mut fallback_resp,
                &mut ctx,
            )
            .await
            .unwrap();

        assert_eq!(
            vec![
                ("prepare".to_string(), "charts".to_string()),
                ("prepare".to_string(), "diving".to_string()),
                ("status:429".to_string(), "diving".to_string()),
            ],
            *events.lock()
        );
        server.logging(&mut session, None, &mut ctx).await;
    }

    fn next_test_id() -> u64 {
        static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
        TEST_SEQ.fetch_add(1, Ordering::Relaxed)
    }

    type LoopbackTlsCertBundle = (
        String,
        Vec<u8>,
        String,
        String,
        String,
        String,
        Vec<u8>,
        Vec<u8>,
    );

    fn build_server_test_ca_and_leaf(
        ca_cn: &str,
        leaf_domains: &[&str],
        client_serial: u64,
    ) -> LoopbackTlsCertBundle {
        use pingap_certificate::rcgen;

        let mut ca_params =
            rcgen::CertificateParams::new(vec![ca_cn.to_string()]).unwrap();
        let mut ca_dn = rcgen::DistinguishedName::new();
        ca_dn.push(rcgen::DnType::CommonName, ca_cn);
        ca_params.distinguished_name = ca_dn;
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let ca_der = ca_cert.der().to_vec();
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key).unwrap();

        let mut leaf_params = rcgen::CertificateParams::new(
            leaf_domains
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mut leaf_dn = rcgen::DistinguishedName::new();
        leaf_dn.push(
            rcgen::DnType::CommonName,
            leaf_domains.first().copied().unwrap_or("leaf.test"),
        );
        leaf_params.distinguished_name = leaf_dn;
        leaf_params.extended_key_usages =
            vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let mut client_params = rcgen::CertificateParams::new(vec![format!(
            "client-{client_serial}"
        )])
        .unwrap();
        let mut client_dn = rcgen::DistinguishedName::new();
        client_dn
            .push(rcgen::DnType::CommonName, format!("client-{client_serial}"));
        client_params.distinguished_name = client_dn;
        client_params.serial_number =
            Some(rcgen::SerialNumber::from(client_serial));
        client_params.extended_key_usages =
            vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let client_key = rcgen::KeyPair::generate().unwrap();
        let client_cert =
            client_params.signed_by(&client_key, &issuer).unwrap();

        (
            ca_pem,
            ca_der,
            leaf_cert.pem(),
            leaf_key.serialize_pem(),
            client_cert.pem(),
            client_key.serialize_pem(),
            client_cert.der().to_vec(),
            client_key.serialize_der(),
        )
    }

    fn build_multi_route_server(
        toml_data: &str,
        ordered_locations: Vec<String>,
        cert_provider: Option<Arc<dyn CertificateProvider>>,
    ) -> (Server, String, PingapConfig) {
        let pingap_conf = PingapConfig::new(toml_data.as_ref(), false).unwrap();
        let mut locations: AHashMap<String, Arc<Location>> = AHashMap::new();
        for (name, conf) in &pingap_conf.locations {
            locations.insert(
                name.clone(),
                Arc::new(Location::new(name, conf).unwrap()),
            );
        }
        let upstreams: AHashMap<String, Arc<Upstream>> = pingap_conf
            .upstreams
            .iter()
            .map(|(name, conf)| {
                (
                    name.clone(),
                    Arc::new(Upstream::new(name, conf, None).unwrap()),
                )
            })
            .collect();

        struct NoopPlugin;
        impl Plugin for NoopPlugin {}
        struct EmptyPlugins;
        impl PluginProvider for EmptyPlugins {
            fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                Some(Arc::new(NoopPlugin))
            }
        }
        struct MapLocations(AHashMap<String, Arc<Location>>);
        impl LocationProvider for MapLocations {
            fn get(&self, name: &str) -> Option<Arc<Location>> {
                self.0.get(name).cloned()
            }
            fn stats(&self) -> HashMap<String, LocationStats> {
                HashMap::new()
            }
        }
        struct MapUpstreams(AHashMap<String, Arc<Upstream>>);
        impl UpstreamProvider for MapUpstreams {
            fn get(&self, name: &str) -> Option<Arc<Upstream>> {
                self.0.get(name).cloned()
            }
            fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            }
        }
        struct StaticRoutes(Arc<crate::ServerLocationRoute>);
        impl ServerLocationsProvider for StaticRoutes {
            fn get(
                &self,
                _name: &str,
            ) -> Option<Arc<crate::ServerLocationRoute>> {
                Some(self.0.clone())
            }
        }
        struct NoCerts;
        impl CertificateProvider for NoCerts {
            fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
                None
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                Arc::new(AHashMap::new())
            }
            fn store(&self, _data: DynamicCertificates) {}
        }

        let route = Arc::new(crate::ServerLocationRoute::build(
            ordered_locations,
            |name| locations.get(name).cloned(),
        ));
        let confs = parse_from_conf(pingap_conf.clone());
        let server_name = confs[0].name.clone();
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        let server = Server::new(
            &confs[0],
            AppContext {
                logger: None,
                config_manager: Arc::new(
                    new_file_config_manager(&file.path().to_string_lossy())
                        .unwrap(),
                ),
                server_locations_provider: Arc::new(StaticRoutes(route)),
                location_provider: Arc::new(MapLocations(locations)),
                upstream_provider: Arc::new(MapUpstreams(upstreams)),
                plugin_provider: Arc::new(EmptyPlugins),
                certificate_provider: cert_provider
                    .unwrap_or_else(|| Arc::new(NoCerts)),
            },
        )
        .unwrap();
        (server, server_name, pingap_conf)
    }

    async fn spawn_http_test_backend<F, Fut>(handler: F) -> String
    where
        F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let h = handler.clone();
                tokio::spawn(async move {
                    h(stream).await;
                });
            }
        });
        addr
    }

    async fn read_http_head_and_body(
        stream: &mut tokio::net::TcpStream,
    ) -> String {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        let mut body_expected: Option<usize> = None;
        let mut header_end = 0usize;
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if body_expected.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = pos + 4;
                let head = String::from_utf8_lossy(&buf[..pos]);
                let len = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                body_expected = Some(len);
            }
            if let Some(len) = body_expected
                && buf.len() >= header_end + len
            {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn spawn_http_proxy_app(
        server: Server,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use pingora::apps::ServerApp;
        use pingora::protocols::GetSocketDigest;
        use pingora::protocols::l4::stream::Stream as L4Stream;

        let conf = Arc::new(configuration::ServerConf::default());
        let mut http_logic = http_proxy(&conf, server);
        http_logic.server_options = Some(HttpServerOptions::default());
        let app = Arc::new(http_logic);
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            while let Ok((accepted, _)) = listener.accept().await {
                let app = app.clone();
                let rx = rx.clone();
                tokio::spawn(async move {
                    let mut stream = L4Stream::from(accepted);
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        let fd = stream.as_raw_fd();
                        stream.set_socket_digest(
                            pingora::protocols::SocketDigest::from_raw_fd(fd),
                        );
                    }
                    let _ = app.process_new(Box::new(stream), &rx).await;
                });
            }
        });
        (proxy_addr, task)
    }

    #[tokio::test]
    async fn test_loopback_tls_ssl_digest_coalescing_421() {
        use pingap_certificate::parse_certificates;
        use pingap_config::CertificateConf;

        struct Cleanup {
            server_name: String,
            stop: tokio::sync::watch::Sender<bool>,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = self.stop.send(true);
                SERVER_REGISTRY.write().remove(&self.server_name);
            }
        }

        pingap_certificate::install_default_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let (ca_pem, ca_der, leaf_pem, leaf_key, _, _, _, _) =
            build_server_test_ca_and_leaf(
                "Loopback CA",
                &["*.example.com"],
                1001,
            );
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, &ca_pem).unwrap();

        let be_hits = Arc::new(AtomicUsize::new(0));
        let be_hits_srv = be_hits.clone();
        let be_addr = spawn_http_test_backend(move |mut stream| {
            let be_hits_srv = be_hits_srv.clone();
            async move {
                use tokio::io::AsyncWriteExt;
                be_hits_srv.fetch_add(1, Ordering::Relaxed);
                let _ = read_http_head_and_body(&mut stream).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        })
        .await;

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = probe.local_addr().unwrap();
        drop(probe);

        let srv_name = format!("tls-loopback-{}", next_test_id());
        let toml_cfg = format!(
            r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
global_certificates = true
"#
        );

        let (certs, errs) = parse_certificates(&HashMap::from([(
            "wild".to_string(),
            CertificateConf {
                domains: Some("*.example.com".to_string()),
                tls_cert: Some(leaf_pem),
                tls_key: Some(leaf_key),
                is_default: Some(true),
                ..Default::default()
            },
        )]));
        assert!(errs.is_empty(), "{errs:?}");

        struct StaticCerts(Arc<DynamicCertificates>);
        impl CertificateProvider for StaticCerts {
            fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
                self.get_pair(sni).first().cloned()
            }
            fn get_pair(
                &self,
                sni: &str,
            ) -> pingap_certificate::CertificatePair {
                pingap_certificate::lookup_certificates(&self.0, sni)
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                self.0.clone()
            }
            fn store(&self, _data: DynamicCertificates) {}
        }

        let (server, server_name, pingap_conf) = build_multi_route_server(
            &toml_cfg,
            vec!["lo".to_string()],
            Some(Arc::new(StaticCerts(Arc::new(certs)))),
        );
        let mut live_conf = parse_from_conf(pingap_conf).pop().unwrap();
        let mut services = server
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let _cleanup = Cleanup {
            server_name: server_name.clone(),
            stop: stop_tx,
        };
        let srv_task = tokio::spawn(async move {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let notifier = pingora::services::ServiceReadyNotifier::new(tx);
            #[cfg(unix)]
            services.lb.start_service(None, stop_rx, 1, notifier).await;
            #[cfg(not(unix))]
            services.lb.start_service(stop_rx, 1, notifier).await;
        });

        #[cfg(feature = "openssl")]
        {
            use pingora::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};
            use std::io::{ErrorKind, Read, Write};

            let _ = ca_der;
            let srv_name_c = server_name.clone();
            let ca_path_c = ca_path.to_string_lossy().into_owned();
            tokio::task::spawn_blocking(move || {
                let tcp = loop {
                    match std::net::TcpStream::connect_timeout(
                        &proxy_addr,
                        Duration::from_secs(1),
                    ) {
                        Ok(s) => break s,
                        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                            std::thread::sleep(Duration::from_millis(20));
                        },
                        Err(e) => panic!("connect failed: {e}"),
                    }
                };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                let mut connector =
                    SslConnector::builder(SslMethod::tls()).unwrap();
                connector.set_verify(SslVerifyMode::NONE);
                let ssl = connector
                    .build()
                    .configure()
                    .unwrap()
                    .into_ssl("a.example.com")
                    .unwrap();
                let mut tls = ssl.connect(tcp).unwrap();

                let read_frame = |tls: &mut pingora::tls::ssl::SslStream<
                    std::net::TcpStream,
                >|
                 -> String {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 512];
                    let mut content_len: Option<usize> = None;
                    let mut head_end = 0usize;
                    loop {
                        match tls.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if content_len.is_none()
                                    && let Some(pos) =
                                        buf.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    head_end = pos + 4;
                                    let head = String::from_utf8_lossy(&buf[..pos]);
                                    content_len = Some(
                                        head.lines()
                                            .find_map(|l| {
                                                let (k, v) = l.split_once(':')?;
                                                k.eq_ignore_ascii_case("content-length")
                                                    .then(|| v.trim().parse::<usize>().ok())
                                                    .flatten()
                                            })
                                            .unwrap_or(0),
                                    );
                                }
                                if let Some(len) = content_len
                                    && buf.len() >= head_end + len
                                {
                                    break;
                                }
                            },
                        }
                    }
                    String::from_utf8_lossy(&buf).into_owned()
                };

                // First keepalive request succeeds (200 OK).
                tls.write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
                    .unwrap();
                tls.flush().unwrap();
                let r1 = read_frame(&mut tls);
                assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");

                // Enable listener mTLS requirement live; existing connection policy (0)
                // now mismatches expected listener policy -> 421 Misdirected Request.
                live_conf.tls_client_ca = Some(ca_path_c);
                live_conf.tls_client_auth_optional = false;
                assert_eq!(
                    true,
                    try_reload_server_runtime(&srv_name_c, &live_conf).unwrap()
                );

                tls.write_all(
                    b"GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
                tls.flush().unwrap();
                let r2 = read_frame(&mut tls);
                assert!(r2.starts_with("HTTP/1.1 421"), "{r2}");
            })
            .await
            .unwrap();
        }
        #[cfg(feature = "tls-rustls")]
        {
            use pingora::tls::{
                CertificateDer, ClientConfig, RootCertStore, ServerName,
                TlsConnector,
            };
            use std::io::ErrorKind;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let tcp = loop {
                match tokio::net::TcpStream::connect(proxy_addr).await {
                    Ok(s) => break s,
                    Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    },
                    Err(e) => panic!("connect failed: {e}"),
                }
            };
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(ca_der)).unwrap();
            let client_cfg = Arc::new(
                ClientConfig::builder_with_provider(
                    pingap_certificate::default_crypto_provider(),
                )
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
            );
            let connector = TlsConnector::from(client_cfg);
            let mut tls = connector
                .connect(ServerName::try_from("a.example.com").unwrap(), tcp)
                .await
                .unwrap();

            async fn read_tls_http_frame(
                tls: &mut pingora::tls::ClientTlsStream<tokio::net::TcpStream>,
            ) -> String {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                let mut content_len: Option<usize> = None;
                let mut head_end = 0usize;
                loop {
                    match tokio::time::timeout(
                        Duration::from_secs(2),
                        tls.read(&mut tmp),
                    )
                    .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if content_len.is_none()
                                && let Some(pos) = buf
                                    .windows(4)
                                    .position(|w| w == b"\r\n\r\n")
                            {
                                head_end = pos + 4;
                                let head = String::from_utf8_lossy(&buf[..pos]);
                                content_len = Some(
                                    head.lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            k.eq_ignore_ascii_case(
                                                "content-length",
                                            )
                                            .then(|| {
                                                v.trim().parse::<usize>().ok()
                                            })
                                            .flatten()
                                        })
                                        .unwrap_or(0),
                                );
                            }
                            if let Some(len) = content_len
                                && buf.len() >= head_end + len
                            {
                                break;
                            }
                        },
                    }
                }
                String::from_utf8_lossy(&buf).into_owned()
            }

            tls.write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
                .await
                .unwrap();
            tls.flush().await.unwrap();
            let r1 = read_tls_http_frame(&mut tls).await;
            assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");

            live_conf.tls_client_ca =
                Some(ca_path.to_string_lossy().into_owned());
            live_conf.tls_client_auth_optional = false;
            assert_eq!(
                true,
                try_reload_server_runtime(&server_name, &live_conf).unwrap()
            );

            tls.write_all(
                b"GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            tls.flush().await.unwrap();
            let r2 = read_tls_http_frame(&mut tls).await;
            assert!(r2.starts_with("HTTP/1.1 421"), "{r2}");
        }

        drop(_cleanup);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    #[cfg(feature = "openssl")]
    #[tokio::test]
    async fn test_openssl_loopback_tls_per_sni_coalescing_and_acme_421() {
        use pingap_certificate::{
            parse_certificates, remove_acme_alpn_cert, set_acme_alpn_cert,
        };
        use pingap_config::CertificateConf;
        use pingora::tls::pkey::PKey;
        use pingora::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};
        use pingora::tls::x509::X509;
        use std::io::{ErrorKind, Read, Write};

        struct Cleanup {
            server_name: String,
            acme_domain: String,
            stop: tokio::sync::watch::Sender<bool>,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = self.stop.send(true);
                SERVER_REGISTRY.write().remove(&self.server_name);
                remove_acme_alpn_cert(&self.acme_domain);
            }
        }

        let (ca_a, _, leaf_a, key_a, client_a, client_a_key, _, _) =
            build_server_test_ca_and_leaf("CA A", &["a.test"], 101);
        let (ca_b, _, leaf_b, key_b, _, _, _, _) =
            build_server_test_ca_and_leaf("CA B", &["b.test"], 102);
        let (_, _, def_leaf, def_key, _, _, _, _) =
            build_server_test_ca_and_leaf("Def CA", &["def.test"], 103);

        let be_hits = Arc::new(AtomicUsize::new(0));
        let be_hits_srv = be_hits.clone();
        let be_addr = spawn_http_test_backend(move |mut stream| {
            let be_hits_srv = be_hits_srv.clone();
            async move {
                use tokio::io::AsyncWriteExt;
                be_hits_srv.fetch_add(1, Ordering::Relaxed);
                let _ = read_http_head_and_body(&mut stream).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        })
        .await;

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = probe.local_addr().unwrap();
        drop(probe);

        let srv_name = format!("tls-sni-421-{}", next_test_id());
        let acme_domain = format!("acme-421-{}.test", next_test_id());
        let toml_cfg = format!(
            r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
global_certificates = true
"#
        );

        let (certs, errs) = parse_certificates(&HashMap::from([
            (
                "a".to_string(),
                CertificateConf {
                    domains: Some("a.test".to_string()),
                    tls_cert: Some(leaf_a),
                    tls_key: Some(key_a),
                    tls_client_ca: Some(ca_a),
                    tls_client_auth: Some("require".to_string()),
                    ..Default::default()
                },
            ),
            (
                "b".to_string(),
                CertificateConf {
                    domains: Some("b.test".to_string()),
                    tls_cert: Some(leaf_b),
                    tls_key: Some(key_b),
                    tls_client_ca: Some(ca_b),
                    tls_client_auth: Some("require".to_string()),
                    ..Default::default()
                },
            ),
            (
                "def".to_string(),
                CertificateConf {
                    is_default: Some(true),
                    tls_cert: Some(def_leaf.clone()),
                    tls_key: Some(def_key.clone()),
                    ..Default::default()
                },
            ),
        ]));
        assert!(errs.is_empty(), "{errs:?}");

        struct StaticCerts(Arc<DynamicCertificates>);
        impl CertificateProvider for StaticCerts {
            fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
                self.get_pair(sni).first().cloned()
            }
            fn get_pair(
                &self,
                sni: &str,
            ) -> pingap_certificate::CertificatePair {
                pingap_certificate::lookup_certificates(&self.0, sni)
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                self.0.clone()
            }
            fn store(&self, _data: DynamicCertificates) {}
            fn has_client_auth_overrides(&self) -> bool {
                self.0.values().any(|c| c.client_auth.is_some())
            }
        }

        set_acme_alpn_cert(
            &acme_domain,
            def_leaf.as_bytes(),
            def_key.as_bytes(),
        )
        .unwrap();
        let certs_arc = Arc::new(certs);
        let cert_provider: Arc<dyn CertificateProvider> =
            Arc::new(StaticCerts(Arc::clone(&certs_arc)));
        let (guard_srv, _, _) = build_multi_route_server(
            &toml_cfg,
            vec!["lo".to_string()],
            Some(Arc::clone(&cert_provider)),
        );
        let (server, server_name, _) = build_multi_route_server(
            &toml_cfg,
            vec!["lo".to_string()],
            Some(Arc::clone(&cert_provider)),
        );
        let mut services = server
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let _cleanup = Cleanup {
            server_name,
            acme_domain: acme_domain.clone(),
            stop: stop_tx,
        };
        let srv_task = tokio::spawn(async move {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let notifier = pingora::services::ServiceReadyNotifier::new(tx);
            #[cfg(unix)]
            services.lb.start_service(None, stop_rx, 1, notifier).await;
            #[cfg(not(unix))]
            services.lb.start_service(stop_rx, 1, notifier).await;
        });

        let acme_domain_loop = acme_domain.clone();
        tokio::task::spawn_blocking(move || {
            let read_frame = |tls: &mut pingora::tls::ssl::SslStream<
                std::net::TcpStream,
            >|
             -> String {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                let mut content_len: Option<usize> = None;
                let mut head_end = 0usize;
                loop {
                    match tls.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if content_len.is_none()
                                && let Some(pos) =
                                    buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                head_end = pos + 4;
                                let head = String::from_utf8_lossy(&buf[..pos]);
                                content_len = Some(
                                    head.lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            k.eq_ignore_ascii_case(
                                                "content-length",
                                            )
                                            .then(|| {
                                                v.trim().parse::<usize>().ok()
                                            })
                                            .flatten()
                                        })
                                        .unwrap_or(0),
                                );
                            }
                            if let Some(len) = content_len
                                && buf.len() >= head_end + len
                            {
                                break;
                            }
                        },
                    }
                }
                String::from_utf8_lossy(&buf).into_owned()
            };

            let connect_tcp = || loop {
                match std::net::TcpStream::connect_timeout(
                    &proxy_addr,
                    Duration::from_secs(1),
                ) {
                    Ok(s) => {
                        let _ =
                            s.set_read_timeout(Some(Duration::from_secs(2)));
                        break s;
                    },
                    Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                        std::thread::sleep(Duration::from_millis(20));
                    },
                    Err(e) => panic!("connect failed: {e}"),
                }
            };

            // 1. Handshake as `a.test` with CA-A client cert; coalescing `Host: b.test` -> 421.
            let mut b1 = SslConnector::builder(SslMethod::tls()).unwrap();
            b1.set_verify(SslVerifyMode::NONE);
            let x509 = X509::from_pem(client_a.as_bytes()).unwrap();
            let pkey =
                PKey::private_key_from_pem(client_a_key.as_bytes()).unwrap();
            b1.set_certificate(&x509).unwrap();
            b1.set_private_key(&pkey).unwrap();
            let ssl1 =
                b1.build().configure().unwrap().into_ssl("a.test").unwrap();
            let mut tls1 = ssl1.connect(connect_tcp()).unwrap();

            tls1.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
                .unwrap();
            tls1.flush().unwrap();
            let ok = read_frame(&mut tls1);
            assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");

            tls1.write_all(
                b"GET / HTTP/1.1\r\nHost: b.test\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            tls1.flush().unwrap();
            let misdirected = read_frame(&mut tls1);
            assert!(misdirected.starts_with("HTTP/1.1 421"), "{misdirected}");

            // 2. ALPN `acme-tls/1` completes TLS handshake on the ticketless ACME context
            //    and closes immediately via Pingora's custom ALPN session handler without
            //    forwarding HTTP application traffic to upstream backends.
            let mut b2 = SslConnector::builder(SslMethod::tls()).unwrap();
            b2.set_verify(SslVerifyMode::NONE);
            let mut ssl2 = b2
                .build()
                .configure()
                .unwrap()
                .into_ssl(&acme_domain_loop)
                .unwrap();
            ssl2.set_alpn_protos(b"\x0aacme-tls/1").unwrap();
            let mut tls2 = ssl2.connect(connect_tcp()).unwrap();
            assert_eq!(
                Some(b"acme-tls/1".as_slice()),
                tls2.ssl().selected_alpn_protocol()
            );
            let _ = tls2.write_all(
                format!(
                    "GET / HTTP/1.1\r\nHost: {acme_domain_loop}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            );
            let _ = tls2.flush();
            let acme_resp = read_frame(&mut tls2);
            assert!(acme_resp.is_empty(), "{acme_resp}");
        })
        .await
        .unwrap();
        assert_eq!(1, be_hits.load(Ordering::Relaxed));

        // Defense-in-depth HTTP guard: if an `acme-tls/1` TLS stream ever enters
        // `early_request_filter` -> `check_client_auth_coalescing`, it fails with 421.
        {
            use pingap_certificate::{GlobalCertificate, TlsSettingParams};
            use pingora::protocols::l4::stream::Stream as L4Stream;
            use pingora::protocols::tls::server::handshake_with_callback;
            use pingora::tls::ssl::{
                SslAcceptor, SslConnector, SslMethod, SslVerifyMode,
            };

            let global_cert =
                GlobalCertificate::new(Arc::clone(&cert_provider));
            let mut tls_settings = global_cert
                .new_tls_settings(&TlsSettingParams {
                    server_name: "acme-guard".to_string(),
                    ..Default::default()
                })
                .unwrap();
            let acceptor = std::mem::replace(
                &mut *tls_settings,
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap(),
            )
            .build();
            let acme_listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let acme_addr = acme_listener.local_addr().unwrap();
            let acme_host = acme_domain.clone();
            let cli_task = tokio::task::spawn_blocking(move || {
                let tcp = std::net::TcpStream::connect(acme_addr).unwrap();
                let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
                b.set_verify(SslVerifyMode::NONE);
                let mut ssl = b
                    .build()
                    .configure()
                    .unwrap()
                    .into_ssl(&acme_host)
                    .unwrap();
                ssl.set_alpn_protos(b"\x0aacme-tls/1").unwrap();
                let mut tls = ssl.connect(tcp).unwrap();
                tls.write_all(
                    format!("GET / HTTP/1.1\r\nHost: {acme_host}\r\n\r\n")
                        .as_bytes(),
                )
                .unwrap();
                tls.flush().unwrap();
                tls
            });
            let (sock, _) = acme_listener.accept().await.unwrap();
            let tls_stream = handshake_with_callback(
                &acceptor,
                L4Stream::from(sock),
                &global_cert,
            )
            .await
            .unwrap();
            let mut session = Session::new_h1(Box::new(tls_stream));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::new();
            ctx.conn.tls_version = Some("TLSv1.3".into());
            let err = guard_srv
                .check_client_auth_coalescing(&session, &ctx)
                .unwrap_err();
            assert_eq!(pingora::ErrorType::HTTPStatus(421), *err.etype());
            drop(session);
            let _ = cli_task.await;
        }

        drop(_cleanup);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    #[tokio::test]
    async fn test_proxy_http_match_methods_end_to_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let methods_addr = spawn_http_test_backend(|mut stream| async move {
            let mut head = Vec::new();
            let mut tmp = [0u8; 512];
            while let Ok(n) = stream.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&tmp[..n]);
                if head.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let is_head = head.starts_with(b"HEAD ");
            let body = if is_head { b"".as_slice() } else { b"matched-methods".as_slice() };
            let resp = "HTTP/1.1 200 OK\r\nX-Route: methods\r\nContent-Length: 15\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
            if !body.is_empty() {
                let _ = stream.write_all(body).await;
            }
        })
        .await;

        let fallback_addr = spawn_http_test_backend(|mut stream| async move {
            let _ = read_http_head_and_body(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nX-Route: fallback\r\nContent-Length: 22\r\nConnection: close\r\n\r\nfallback-unconditional",
                )
                .await;
        })
        .await;

        let toml_cfg = format!(
            r#"
[upstreams.u_methods]
addrs = ["{methods_addr}"]

[upstreams.u_fallback]
addrs = ["{fallback_addr}"]

[locations.loc_methods]
upstream = "u_methods"
path = "/api"
match_methods = ["options", "Head"]

[locations.loc_only_get]
upstream = "u_methods"
path = "/only-get"
match_methods = ["get"]

[locations.loc_fallback]
upstream = "u_fallback"
path = "/api"

[servers.web]
addr = "127.0.0.1:0"
locations = ["loc_methods", "loc_only_get", "loc_fallback"]
"#
        );

        let (server, _, _) = build_multi_route_server(
            &toml_cfg,
            vec![
                "loc_methods".to_string(),
                "loc_only_get".to_string(),
                "loc_fallback".to_string(),
            ],
            None,
        );
        let (proxy_addr, proxy_task) = spawn_http_proxy_app(server).await;

        let send_http = async |raw: &[u8]| -> String {
            let mut client =
                tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
            client.write_all(raw).await.unwrap();
            let mut out = Vec::new();
            let mut tmp = [0u8; 1024];
            while let Ok(n) = client.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&tmp[..n]);
            }
            String::from_utf8_lossy(&out).into_owned()
        };

        let opts = send_http(
            b"OPTIONS /api HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(opts.starts_with("HTTP/1.1 200 OK"), "{opts}");
        assert!(
            opts.contains("X-Route: methods")
                || opts.contains("x-route: methods"),
            "{opts}"
        );
        assert!(opts.ends_with("matched-methods"), "{opts}");

        let head = send_http(
            b"HEAD /api HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        assert!(
            head.contains("X-Route: methods")
                || head.contains("x-route: methods"),
            "{head}"
        );

        // Non-matching method falls through to unconditional route on `/api`.
        let post_api = send_http(
            b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(post_api.starts_with("HTTP/1.1 200 OK"), "{post_api}");
        assert!(post_api.ends_with("fallback-unconditional"), "{post_api}");

        let get_only = send_http(
            b"GET /only-get HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(get_only.starts_with("HTTP/1.1 200 OK"), "{get_only}");

        // Method mismatch with no unconditional fallback produces 404, never 405.
        let post_only = send_http(
            b"POST /only-get HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(post_only.starts_with("HTTP/1.1 404"), "{post_only}");

        proxy_task.abort();
    }

    #[tokio::test]
    async fn test_should_retry_credential_respects_truncated_retry_buffer() {
        struct CooldownHook {
            cooldowns: Arc<AtomicU64>,
        }
        impl pingap_core::UpstreamAttemptHook for CooldownHook {
            fn prepare_upstream_request(
                &mut self,
                _upstream_name: &str,
                _upstream_request: &mut RequestHeader,
            ) -> pingora::Result<()> {
                Ok(())
            }
            fn on_upstream_status(
                &mut self,
                _upstream_name: &str,
                status: StatusCode,
            ) -> pingap_core::UpstreamAttemptAction {
                if status == StatusCode::TOO_MANY_REQUESTS {
                    self.cooldowns.fetch_add(1, Ordering::Relaxed);
                    pingap_core::UpstreamAttemptAction::RetryWithFreshCredential
                } else {
                    pingap_core::UpstreamAttemptAction::None
                }
            }
        }

        let build_post_session = |body_len: usize| async move {
            let mut req = format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\nContent-Length: {body_len}\r\n\r\n"
            )
            .into_bytes();
            req.resize(req.len() + body_len, b'a');
            let (mut client, server_side) = tokio::io::duplex(body_len + 1024);
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = client.write_all(&req).await;
                let _ = client.shutdown().await;
            });
            let mut session = Session::new_h1(Box::new(server_side));
            session.read_request().await.unwrap();
            session.as_mut().enable_retry_buffering();
            while session.read_request_body().await.unwrap().is_some() {}
            session
        };

        let server = new_server();
        let cooldowns = Arc::new(AtomicU64::new(0));

        // 1. Body exceeding Pingora's 64 KiB retry buffer truncates -> cooldown recorded,
        //    no retry attempted.
        let mut truncated_session = build_post_session(64 * 1024 + 1).await;
        assert_eq!(true, truncated_session.as_ref().retry_buffer_truncated());
        let mut ctx = Ctx::default();
        ctx.upstream.address = "127.0.0.1:9000".into();
        ctx.push_upstream_attempt_hook(Box::new(CooldownHook {
            cooldowns: cooldowns.clone(),
        }));
        let mut resp_429 = ResponseHeader::build(429, None).unwrap();
        let res = server
            .upstream_response_filter(
                &mut truncated_session,
                &mut resp_429,
                &mut ctx,
            )
            .await;
        assert!(res.is_ok(), "truncated POST body must not be replayed");
        assert_eq!(1, cooldowns.load(Ordering::Relaxed));
        assert_eq!(false, ctx.state.retrying_credential);
        assert_eq!(0, ctx.upstream.retries);

        // 2. Body fitting inside the 64 KiB retry buffer records cooldown AND retries.
        let mut complete_session = build_post_session(64 * 1024).await;
        assert_eq!(false, complete_session.as_ref().retry_buffer_truncated());
        let mut ctx2 = Ctx::default();
        ctx2.upstream.address = "127.0.0.1:9000".into();
        ctx2.push_upstream_attempt_hook(Box::new(CooldownHook {
            cooldowns: cooldowns.clone(),
        }));
        let mut resp_429_2 = ResponseHeader::build(429, None).unwrap();
        let err = server
            .upstream_response_filter(
                &mut complete_session,
                &mut resp_429_2,
                &mut ctx2,
            )
            .await
            .unwrap_err();
        assert_eq!(true, err.retry());
        assert_eq!(2, cooldowns.load(Ordering::Relaxed));
        assert_eq!(true, ctx2.state.retrying_credential);
    }

    #[tokio::test]
    async fn test_slow_outlier_edge_cases_and_recovery_via_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // (a) Fast 103 Early Hints followed by slow 200 OK triggers slow ejection.
        let id = next_test_id();
        let early_slow_addr = spawn_http_test_backend(|mut stream| async move {
            read_http_head_and_body(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n",
                )
                .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nlate-ok",
                )
                .await;
        })
        .await;
        let toml_early = format!(
            r#"
[upstreams.early_up]
addrs = ["{early_slow_addr}"]
backend_slow_threshold = "60ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "early_up"
path = "/"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
        );
        let srv_early = new_server_from(&toml_early, None);
        let up_early = srv_early.upstream_provider.get("early_up").unwrap();
        let (addr_early, task_early) = spawn_http_proxy_app(srv_early).await;
        let mut c1 = tokio::net::TcpStream::connect(addr_early).await.unwrap();
        let path_early = format!("/early-slow-{id}");
        c1.write_all(
            format!(
                "GET {path_early} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp1 = Vec::new();
        c1.read_to_end(&mut resp1).await.unwrap();
        let resp1 = String::from_utf8_lossy(&resp1);
        assert!(resp1.contains("200 OK"), "{resp1}");
        assert!(resp1.contains("late-ok"), "{resp1}");
        assert_eq!(
            Some(&1),
            up_early.stats().circuit_states.get(&early_slow_addr)
        );
        assert!(
            pingap_core::recent_events(
                Some(pingap_core::RecentEventKind::Slow),
                50,
            )
            .iter()
            .any(|ev| ev.uri.as_deref() == Some(path_early.as_str()))
        );
        task_early.abort();

        // (b) Upgraded WebSocket tunnel duration after 101 Switching Protocols does NOT trigger slow outlier ejection.
        let ws_addr = spawn_http_test_backend(|mut stream| async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            while let Ok(n) = stream.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                )
                .await;
            let mut frame = [0u8; 2];
            if stream.read_exact(&mut frame).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = stream.write_all(&frame).await;
            }
        })
        .await;
        let toml_ws = format!(
            r#"
[upstreams.ws_up]
addrs = ["{ws_addr}"]
backend_slow_threshold = "60ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "ws_up"
path = "/"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
        );
        let srv_ws = new_server_from(&toml_ws, None);
        let up_ws = srv_ws.upstream_provider.get("ws_up").unwrap();
        let (addr_ws, task_ws) = spawn_http_proxy_app(srv_ws).await;
        let mut c2 = tokio::net::TcpStream::connect(addr_ws).await.unwrap();
        let path_ws = format!("/ws-{id}");
        c2.write_all(
            format!(
                "GET {path_ws} HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut head_ws = Vec::new();
        let mut tmp = [0u8; 256];
        loop {
            let n = c2.read(&mut tmp).await.unwrap();
            assert_ne!(0, n);
            head_ws.extend_from_slice(&tmp[..n]);
            if head_ws.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        assert!(
            String::from_utf8_lossy(&head_ws).starts_with("HTTP/1.1 101"),
            "{:?}",
            String::from_utf8_lossy(&head_ws)
        );
        c2.write_all(b"hi").await.unwrap();
        let mut echo = Vec::new();
        c2.read_to_end(&mut echo).await.unwrap();
        assert_eq!(b"hi", &echo[..]);
        assert_ne!(Some(&1), up_ws.stats().circuit_states.get(&ws_addr));
        assert_eq!(
            false,
            pingap_core::recent_events(
                Some(pingap_core::RecentEventKind::Slow),
                50,
            )
            .iter()
            .any(|ev| ev.uri.as_deref() == Some(path_ws.as_str()))
        );
        task_ws.abort();

        // (c) Upstream retry resets `header_wait_started_at` per attempt so Attempt 1 latency
        //     never penalizes a fast Attempt 2 backend.
        let slow_drop_addr = spawn_http_test_backend(|mut stream| async move {
            read_http_head_and_body(&mut stream).await;
            tokio::time::sleep(Duration::from_millis(90)).await;
            drop(stream);
        })
        .await;
        let fast_retry_addr = spawn_http_test_backend(|mut stream| async move {
            read_http_head_and_body(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfast-ok",
                )
                .await;
        })
        .await;
        let toml_retry = format!(
            r#"
[upstreams.retry_up]
algo = "round_robin"
addrs = ["{slow_drop_addr}", "{fast_retry_addr}"]
backend_slow_threshold = "50ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "retry_up"
path = "/"
max_retries = 2

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
        );
        let srv_retry = new_server_from(&toml_retry, None);
        let up_retry = srv_retry.upstream_provider.get("retry_up").unwrap();

        // Direct unit check on `error_while_proxy` clearing `header_wait_started_at`.
        let peer_drop = HttpPeer::new(&slow_drop_addr, false, String::new());
        let mock_io = Builder::new()
            .read(b"GET /reset-timer HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut s_unit = Session::new_h1(Box::new(mock_io));
        s_unit.read_request().await.unwrap();
        let mut ctx_unit = Ctx::default();
        ctx_unit.upstream.address = slow_drop_addr.clone().into();
        ctx_unit.upstream.upstream_instance = Some(up_retry.clone());
        ctx_unit.upstream.header_wait_started_at =
            Some(Instant::now() - Duration::from_millis(120));
        let mut err_retry =
            pingora::Error::new_up(pingora::ErrorType::ReadError);
        err_retry.retry = pingora::RetryType::Decided(true);
        let returned_err = srv_retry.error_while_proxy(
            &peer_drop,
            &mut s_unit,
            err_retry,
            &mut ctx_unit,
            false,
        );
        assert_eq!(true, returned_err.retry());
        assert_eq!(true, ctx_unit.upstream.header_wait_started_at.is_none());

        let (addr_retry, task_retry) = spawn_http_proxy_app(srv_retry).await;
        let mut c3 = tokio::net::TcpStream::connect(addr_retry).await.unwrap();
        let path_retry = format!("/retry-reset-{id}");
        c3.write_all(
            format!(
                "GET {path_retry} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp3 = Vec::new();
        c3.read_to_end(&mut resp3).await.unwrap();
        let resp3 = String::from_utf8_lossy(&resp3);
        assert!(resp3.ends_with("fast-ok"), "{resp3}");
        assert_ne!(
            Some(&1),
            up_retry.stats().circuit_states.get(&fast_retry_addr)
        );
        assert_eq!(
            false,
            pingap_core::recent_events(
                Some(pingap_core::RecentEventKind::Slow),
                50,
            )
            .iter()
            .any(|ev| ev.uri.as_deref() == Some(path_retry.as_str()))
        );
        task_retry.abort();

        // (d) Open -> HalfOpen -> Closed recovery driven through live `Server`.
        let hits = Arc::new(AtomicU64::new(0));
        let delay_ms = Arc::new(AtomicU64::new(90));
        let hits_c = hits.clone();
        let delay_c = delay_ms.clone();
        let rec_addr = spawn_http_test_backend(move |mut stream| {
            let hits = hits_c.clone();
            let delay = delay_c.clone();
            async move {
                read_http_head_and_body(&mut stream).await;
                hits.fetch_add(1, Ordering::Relaxed);
                let ms = delay.load(Ordering::Relaxed);
                if ms > 0 {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        })
        .await;
        let toml_rec = format!(
            r#"
[upstreams.rec_up]
addrs = ["{rec_addr}"]
backend_slow_threshold = "50ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "90ms"
circuit_break_half_open_consecutive_success_threshold = 2

[locations.lo]
upstream = "rec_up"
path = "/"
max_retries = 0

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
        );
        let srv_rec = new_server_from(&toml_rec, None);
        let up_rec = srv_rec.upstream_provider.get("rec_up").unwrap();
        let (addr_rec, task_rec) = spawn_http_proxy_app(srv_rec).await;

        let req_once = async || -> String {
            let mut client =
                tokio::net::TcpStream::connect(addr_rec).await.unwrap();
            client
                .write_all(b"GET /rec HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        };

        // Closed -> Open on slow 200.
        assert!(req_once().await.ends_with("ok"));
        assert_eq!(Some(&1), up_rec.stats().circuit_states.get(&rec_addr));

        // While Open, request is rejected with 503 without dialing backend.
        let rejected = req_once().await;
        assert!(rejected.starts_with("HTTP/1.1 503"), "{rejected}");
        assert_eq!(1, hits.load(Ordering::Relaxed));

        // After open duration, first fast probe moves Open(1) -> HalfOpen(2).
        delay_ms.store(0, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(110)).await;
        assert!(req_once().await.ends_with("ok"));
        assert_eq!(Some(&2), up_rec.stats().circuit_states.get(&rec_addr));

        // Second consecutive fast probe moves HalfOpen(2) -> Closed(0).
        assert!(req_once().await.ends_with("ok"));
        assert_eq!(Some(&0), up_rec.stats().circuit_states.get(&rec_addr));
        task_rec.abort();
    }

    #[tokio::test]
    async fn test_slow_outlier_502_records_both_slow_and_5xx_rings() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let id = next_test_id();
        let addr_502 = spawn_http_test_backend(|mut stream| async move {
            read_http_head_and_body(&mut stream).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
                )
                .await;
        })
        .await;

        let toml_502 = format!(
            r#"
[upstreams.slow_502_up]
addrs = ["{addr_502}"]
backend_slow_threshold = "60ms"
circuit_break_max_consecutive_failures = 1
circuit_break_open_duration = "30s"

[locations.lo]
upstream = "slow_502_up"
path = "/"
max_retries = 0

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
        );
        let srv = new_server_from(&toml_502, None);
        let (proxy_addr, proxy_task) = spawn_http_proxy_app(srv).await;

        let path = format!("/slow-502-dual-{id}");
        let mut client =
            tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                format!(
                    "GET {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        let resp = String::from_utf8_lossy(&out);
        assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");

        assert!(
            pingap_core::recent_events(
                Some(pingap_core::RecentEventKind::Slow),
                50,
            )
            .iter()
            .any(|ev| ev.uri.as_deref() == Some(path.as_str())
                && ev.status == Some(502)
                && ev.category.as_deref() == Some("slow_502_up")),
            "expected Slow recent event for {path}"
        );
        assert!(
            pingap_core::recent_events(
                Some(pingap_core::RecentEventKind::Status5xx),
                50,
            )
            .iter()
            .any(|ev| ev.uri.as_deref() == Some(path.as_str())
                && ev.status == Some(502)),
            "expected Status5xx recent event for {path}"
        );
        proxy_task.abort();
    }

    #[cfg(feature = "tracing")]
    #[tokio::test]
    async fn test_live_server_otlp_exporter_request_trace_lifecycle() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct Cleanup(String, tokio::sync::watch::Sender<bool>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = self.1.send(true);
                SERVER_REGISTRY.write().remove(&self.0);
                let _ = pingap_otel::remove_server_tracer(&self.0);
            }
        }

        let be_addr = spawn_http_test_backend(|mut stream| async move {
            let _ = read_http_head_and_body(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
        })
        .await;

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = probe.local_addr().unwrap();
        drop(probe);

        let srv_name = format!("otel-e2e-{}", next_test_id());
        let toml_cfg = format!(
            r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
"#
        );
        let (server, server_name, pingap_conf) =
            build_multi_route_server(&toml_cfg, vec!["lo".to_string()], None);
        let runtime_handle = server.runtime.clone();
        let mut live_conf = parse_from_conf(pingap_conf).pop().unwrap();
        let mut services = server
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let _cleanup = Cleanup(server_name.clone(), stop_tx);
        let srv_task = tokio::spawn(async move {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let notifier = pingora::services::ServiceReadyNotifier::new(tx);
            #[cfg(unix)]
            services.lb.start_service(None, stop_rx, 1, notifier).await;
            #[cfg(not(unix))]
            services.lb.start_service(stop_rx, 1, notifier).await;
        });

        // Wait until the live server starts accepting requests.
        let send_ok = async || -> String {
            let mut client = loop {
                match tokio::net::TcpStream::connect(proxy_addr).await {
                    Ok(s) => break s,
                    Err(e)
                        if e.kind()
                            == std::io::ErrorKind::ConnectionRefused =>
                    {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    },
                    Err(e) => panic!("connect failed: {e}"),
                }
            };
            client
                .write_all(b"GET /otel-live HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        };

        assert!(send_ok().await.ends_with("ok"));
        assert_eq!(false, runtime_handle.load().enabled_otel);

        // Enable otlp_exporter live -> requests run full traced lifecycle cleanly.
        live_conf.otlp_exporter = Some(
            "http://127.0.0.1:4318?protocol=http&sampler=always_on".to_string(),
        );
        assert_eq!(
            true,
            try_reload_server_runtime(&server_name, &live_conf).unwrap()
        );
        assert_eq!(true, runtime_handle.load().enabled_otel);
        assert!(pingap_otel::new_http_proxy_tracer(&server_name).is_some());
        assert!(send_ok().await.ends_with("ok"));

        // Disable otlp_exporter live -> reverts cleanly without disrupting traffic.
        live_conf.otlp_exporter = None;
        assert_eq!(
            true,
            try_reload_server_runtime(&server_name, &live_conf).unwrap()
        );
        assert_eq!(false, runtime_handle.load().enabled_otel);
        assert!(pingap_otel::new_http_proxy_tracer(&server_name).is_none());
        assert!(send_ok().await.ends_with("ok"));

        drop(_cleanup);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    #[tokio::test]
    async fn test_live_server_modules_grpc_web_hot_reload() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct Cleanup(String, tokio::sync::watch::Sender<bool>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = self.1.send(true);
                SERVER_REGISTRY.write().remove(&self.0);
            }
        }

        let seen_ct = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let seen_ct_srv = seen_ct.clone();
        let be_addr = spawn_http_test_backend(move |mut stream| {
            let seen_ct_srv = seen_ct_srv.clone();
            async move {
                let req = read_http_head_and_body(&mut stream).await;
                let ct = req
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-type")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();
                seen_ct_srv.lock().push(ct);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc+proto\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        })
        .await;

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = probe.local_addr().unwrap();
        drop(probe);

        let srv_name = format!("grpc-web-reload-{}", next_test_id());
        let toml_cfg = format!(
            r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"
grpc_web = true

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
"#
        );
        let (server, server_name, pingap_conf) =
            build_multi_route_server(&toml_cfg, vec!["lo".to_string()], None);
        let runtime_handle = server.runtime.clone();
        let mut live_conf = parse_from_conf(pingap_conf).pop().unwrap();
        let mut services = server
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let _cleanup = Cleanup(server_name.clone(), stop_tx);
        let srv_task = tokio::spawn(async move {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let notifier = pingora::services::ServiceReadyNotifier::new(tx);
            #[cfg(unix)]
            services.lb.start_service(None, stop_rx, 1, notifier).await;
            #[cfg(not(unix))]
            services.lb.start_service(stop_rx, 1, notifier).await;
        });

        let send_grpc_web = async || -> String {
            let mut client = loop {
                match tokio::net::TcpStream::connect(proxy_addr).await {
                    Ok(s) => break s,
                    Err(e)
                        if e.kind()
                            == std::io::ErrorKind::ConnectionRefused =>
                    {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    },
                    Err(e) => panic!("connect failed: {e}"),
                }
            };
            client
                .write_all(
                    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/grpc-web+proto\r\nContent-Length: 5\r\nConnection: close\r\n\r\n\0\0\0\0\0",
                )
                .await
                .unwrap();
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        };

        // Initially modules is None -> 500 error.
        assert_eq!(false, runtime_handle.load().enabled_grpc_web);
        let resp = send_grpc_web().await;
        assert_eq!(true, resp.starts_with("HTTP/1.1 500"), "{resp}");
        assert_eq!(0, seen_ct.lock().len());

        // Hot-reload modules = ["grpc-web"] -> bridge activates.
        live_conf.modules = Some(vec!["grpc-web".to_string()]);
        assert_eq!(
            true,
            try_reload_server_runtime(&server_name, &live_conf).unwrap()
        );
        assert_eq!(true, runtime_handle.load().enabled_grpc_web);
        let resp = send_grpc_web().await;
        assert_eq!(true, resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert_eq!(vec!["application/grpc+proto".to_string()], *seen_ct.lock());

        // Hot-reload modules = None -> returns 500 again.
        live_conf.modules = None;
        assert_eq!(
            true,
            try_reload_server_runtime(&server_name, &live_conf).unwrap()
        );
        assert_eq!(false, runtime_handle.load().enabled_grpc_web);
        let resp = send_grpc_web().await;
        assert_eq!(true, resp.starts_with("HTTP/1.1 500"), "{resp}");

        drop(_cleanup);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    #[test]
    fn test_prometheus_metrics_hot_reload_helpers() {
        assert_eq!(false, is_prometheus_push_metrics(None));
        assert_eq!(false, is_prometheus_push_metrics(Some("")));
        assert_eq!(false, is_prometheus_push_metrics(Some("/metrics")));
        assert_eq!(
            true,
            is_prometheus_push_metrics(Some(
                "http://127.0.0.1:9091/metrics/job/pingap"
            ))
        );
        assert_eq!(
            true,
            is_prometheus_push_metrics(Some("  https://prom.test/push  "))
        );

        let metrics = Some("/metrics".to_string());
        let alt = Some("/_prom".to_string());
        let push_a =
            Some("http://127.0.0.1:9091/metrics/job/pingap".to_string());
        let push_b =
            Some("http://127.0.0.1:9092/metrics/job/pingap".to_string());

        assert_eq!(
            true,
            can_hot_reload_server_prometheus_metrics(None, metrics.as_ref())
        );
        assert_eq!(
            true,
            can_hot_reload_server_prometheus_metrics(
                metrics.as_ref(),
                alt.as_ref()
            )
        );
        assert_eq!(
            true,
            can_hot_reload_server_prometheus_metrics(alt.as_ref(), None)
        );
        assert_eq!(
            true,
            can_hot_reload_server_prometheus_metrics(None, push_a.as_ref())
        );
        assert_eq!(
            true,
            can_hot_reload_server_prometheus_metrics(
                metrics.as_ref(),
                push_a.as_ref()
            )
        );
        assert_eq!(
            true,
            can_hot_reload_server_prometheus_metrics(
                push_a.as_ref(),
                push_b.as_ref()
            )
        );
        assert_eq!(
            true,
            can_hot_reload_server_prometheus_metrics(
                push_b.as_ref(),
                alt.as_ref()
            )
        );
        assert_eq!(
            true,
            can_hot_reload_server_prometheus_metrics(push_a.as_ref(), None)
        );
        assert_eq!(
            true,
            can_hot_reload_server_prometheus_metrics(
                push_a.as_ref(),
                push_a.as_ref()
            )
        );
    }

    #[cfg(feature = "tracing")]
    #[tokio::test]
    async fn test_live_server_prometheus_pull_hot_reload() {
        use pingora::services::background::BackgroundService;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct Cleanup(String, tokio::sync::watch::Sender<bool>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = self.1.send(true);
                SERVER_REGISTRY.write().remove(&self.0);
            }
        }

        let spawn_push_capture = || async {
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_bg = hits.clone();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let _ = read_http_head_and_body(&mut stream).await;
                    hits_bg.fetch_add(1, Ordering::Relaxed);
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            });
            (addr, hits, task)
        };

        let be_addr = spawn_http_test_backend(|mut stream| async move {
            let _ = read_http_head_and_body(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nbackend",
                )
                .await;
        })
        .await;
        let (push_a_addr, push_a_hits, push_a_task) =
            spawn_push_capture().await;
        let (push_b_addr, push_b_hits, push_b_task) =
            spawn_push_capture().await;

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = probe.local_addr().unwrap();
        drop(probe);

        let srv_name = format!("prom-pull-reload-{}", next_test_id());
        let toml_cfg = format!(
            r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
"#
        );
        let (server, server_name, pingap_conf) =
            build_multi_route_server(&toml_cfg, vec!["lo".to_string()], None);
        let prom_handle = server.prometheus.clone();
        let push_svc = server.prometheus_push_service();
        let mut live_conf = parse_from_conf(pingap_conf).pop().unwrap();
        let mut services = server
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let push_stop_rx = stop_rx.clone();
        let _cleanup = Cleanup(server_name.clone(), stop_tx);
        let srv_task = tokio::spawn(async move {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let notifier = pingora::services::ServiceReadyNotifier::new(tx);
            #[cfg(unix)]
            services.lb.start_service(None, stop_rx, 1, notifier).await;
            #[cfg(not(unix))]
            services.lb.start_service(stop_rx, 1, notifier).await;
        });
        let push_task = tokio::spawn(async move {
            push_svc.start(push_stop_rx).await;
        });

        let send_get = async |path: &str| -> String {
            let mut client = loop {
                match tokio::net::TcpStream::connect(proxy_addr).await {
                    Ok(s) => break s,
                    Err(e)
                        if e.kind()
                            == std::io::ErrorKind::ConnectionRefused =>
                    {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    },
                    Err(e) => panic!("connect failed: {e}"),
                }
            };
            client
                .write_all(
                    format!(
                        "GET {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        };

        // Initially disabled: `/metrics` proxies to backend and OnceLock is empty.
        assert_eq!(true, prom_handle.get().is_none());
        let resp = send_get("/metrics").await;
        assert_eq!(true, resp.ends_with("backend"), "{resp}");
        assert_eq!(0, push_a_hits.load(Ordering::Relaxed));

        // Enable pull metrics on `/metrics`.
        live_conf.prometheus_metrics = Some("/metrics".to_string());
        assert_eq!(
            true,
            try_reload_server_runtime(&server_name, &live_conf).unwrap()
        );
        assert_eq!(true, prom_handle.get().is_some());
        assert_eq!(true, send_get("/").await.ends_with("backend"));
        let scrape = send_get("/metrics").await;
        assert_eq!(
            true,
            scrape.contains("pingap_http_requests_total"),
            "{scrape}"
        );
        assert_eq!(0, push_a_hits.load(Ordering::Relaxed));

        // Transition pull -> push target A (30s interval wakes immediately via Notify).
        live_conf.prometheus_metrics = Some(format!(
            "http://{push_a_addr}/metrics/job/pingap?interval=30s"
        ));
        assert_eq!(
            true,
            try_reload_server_runtime(&server_name, &live_conf).unwrap()
        );
        assert_eq!(true, send_get("/metrics").await.ends_with("backend"));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while push_a_hits.load(Ordering::Relaxed) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for first push to target A"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Retarget push A -> push B cleanly.
        live_conf.prometheus_metrics = Some(format!(
            "http://{push_b_addr}/metrics/job/pingap?interval=30s"
        ));
        assert_eq!(
            true,
            try_reload_server_runtime(&server_name, &live_conf).unwrap()
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while push_b_hits.load(Ordering::Relaxed) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for push to retargeted endpoint B"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let b_hits_before_pull = push_b_hits.load(Ordering::Relaxed);

        // Transition push B -> pull `/_prom`.
        live_conf.prometheus_metrics = Some("/_prom".to_string());
        assert_eq!(
            true,
            try_reload_server_runtime(&server_name, &live_conf).unwrap()
        );
        let scrape = send_get("/_prom").await;
        assert_eq!(
            true,
            scrape.contains("pingap_http_requests_total"),
            "{scrape}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(b_hits_before_pull, push_b_hits.load(Ordering::Relaxed));

        // Disable metrics `/_prom` -> None.
        live_conf.prometheus_metrics = None;
        assert_eq!(
            true,
            try_reload_server_runtime(&server_name, &live_conf).unwrap()
        );
        assert_eq!(true, send_get("/_prom").await.ends_with("backend"));

        // Invalid push URL must still be rejected cleanly without breaking runtime.
        live_conf.prometheus_metrics =
            Some("ftp://bad.push/metrics".to_string());
        assert_eq!(
            true,
            try_reload_server_runtime(&server_name, &live_conf).is_err()
        );
        assert_eq!(true, send_get("/_prom").await.ends_with("backend"));

        drop(_cleanup);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), push_task).await;
        push_a_task.abort();
        push_b_task.abort();
    }

    #[cfg(feature = "tracing")]
    #[tokio::test]
    async fn test_prometheus_mid_request_toggle_keeps_gauge_balanced() {
        let server = new_server();
        let _ = server
            .prometheus
            .set(Arc::new(new_prometheus("mid-toggle").unwrap()));

        let in_flight = || {
            let metrics = server.prometheus.get().unwrap().metrics().unwrap();
            String::from_utf8_lossy(&metrics)
                .lines()
                .find(|line| {
                    line.starts_with("pingap_http_requests_current")
                        && line.contains("location=\"\"")
                })
                .and_then(|line| line.rsplit(' ').next().map(str::to_string))
                .unwrap_or_else(|| "0".to_string())
        };

        // Case 1: Start request while disabled, enable before logging -> gauge stays 0.
        server.update_runtime_for_test(|rt| rt.prometheus_pull_path = None);
        let req = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let mock_io = Builder::new().read(req).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(false, ctx.state.counted_in_prometheus);
        assert_eq!("0", in_flight());
        server.update_runtime_for_test(|rt| {
            rt.prometheus_pull_path = Some("/metrics".to_string());
        });
        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!("0", in_flight());

        // Case 2: Start request while enabled, disable before logging -> gauge returns to 0.
        let mock_io = Builder::new().read(req).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        server
            .early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(true, ctx.state.counted_in_prometheus);
        assert_eq!("1", in_flight());
        server.update_runtime_for_test(|rt| rt.prometheus_pull_path = None);
        server.logging(&mut session, None, &mut ctx).await;
        assert_eq!("0", in_flight());
    }

    #[tokio::test]
    async fn test_ja4_hot_reload_allocates_tls_store_and_clears_reused_conn() {
        use pingap_core::Ja4Fingerprint;
        use pingap_core::ja4::testing::spec_example_body;

        // A TLS server (`global_certificates = true`) allocates `Ja4Store`
        // even when `ja4` starts as `false`, whereas a plain HTTP server does not.
        let tls_toml = r#"
[upstreams.up]
addrs = ["127.0.0.1:9999"]
[locations.lo]
upstream = "up"
path = "/"
[servers.tls]
addr = "127.0.0.1:0"
locations = ["lo"]
global_certificates = true
ja4 = false
"#;
        let tls_server = new_server_from(tls_toml, None);
        assert_eq!(true, tls_server.ja4.is_some());
        assert_eq!(false, tls_server.runtime.load().enabled_ja4);

        let plain_server = new_server();
        assert_eq!(false, plain_server.ja4.is_some());

        // Toggling `enabled_ja4` true -> false clears `ctx.conn.ja4` on a
        // reused HTTP/1 keep-alive connection.
        tls_server.update_runtime_for_test(|rt| rt.enabled_ja4 = true);
        let fp = Arc::new(
            Ja4Fingerprint::from_client_hello(&spec_example_body())
                .expect("spec example"),
        );
        let req = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let mock_io = Builder::new().read(req).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut ctx = Ctx::new();
        ctx.conn.ja4 = Some(fp.clone());
        let carried = tls_server
            .persist_connection_context(&session, &ctx)
            .expect("carried state");

        let mut reused_enabled = Ctx::new();
        tls_server.on_connection_reuse(
            &mut session,
            &mut reused_enabled,
            carried,
        );
        tls_server.initialize_context(&mut session, &mut reused_enabled);
        assert_eq!(
            Some(fp.ja4()),
            reused_enabled.conn.ja4.as_deref().map(|f| f.ja4())
        );

        let carried = tls_server
            .persist_connection_context(&session, &reused_enabled)
            .expect("carried state");
        tls_server.update_runtime_for_test(|rt| rt.enabled_ja4 = false);
        let mut reused_disabled = Ctx::new();
        tls_server.on_connection_reuse(
            &mut session,
            &mut reused_disabled,
            carried,
        );
        tls_server.initialize_context(&mut session, &mut reused_disabled);
        assert_eq!(true, reused_disabled.conn.ja4.is_none());
    }

    #[cfg(feature = "openssl")]
    #[tokio::test]
    async fn test_openssl_loopback_ja4_hot_reload_on_tls_listener() {
        use pingap_certificate::{
            CertificateProvider, DynamicCertificates, TlsCertificate,
            parse_certificates,
        };
        use pingap_config::CertificateConf;
        use pingora::tls::ssl::{SslConnector, SslMethod, SslVerifyMode};
        use std::io::{ErrorKind, Read, Write};
        use std::sync::Mutex;

        struct Cleanup {
            server_name: String,
            stop: tokio::sync::watch::Sender<bool>,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = self.stop.send(true);
                SERVER_REGISTRY.write().remove(&self.server_name);
            }
        }

        let (_, _, leaf_pem, leaf_key, _, _, _, _) =
            build_server_test_ca_and_leaf("JA4 CA", &["*.ja4.test"], 104);

        let seen_ja4: Arc<Mutex<Vec<Option<String>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let seen_ja4_srv = seen_ja4.clone();
        let be_addr = spawn_http_test_backend(move |mut stream| {
            let seen_ja4_srv = seen_ja4_srv.clone();
            async move {
                use tokio::io::AsyncWriteExt;
                loop {
                    let req_text = read_http_head_and_body(&mut stream).await;
                    if req_text.is_empty() {
                        break;
                    }
                    let header_val = req_text.lines().find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("x-ja4")
                            .then(|| v.trim().to_string())
                    });
                    seen_ja4_srv.lock().unwrap().push(header_val);
                    if stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                        )
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        })
        .await;

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = probe.local_addr().unwrap();
        drop(probe);

        let srv_name = format!("tls-ja4-reload-{}", next_test_id());
        let toml_cfg = format!(
            r#"
[upstreams.up]
addrs = ["{be_addr}"]

[locations.lo]
upstream = "up"
path = "/"
proxy_set_headers = ["X-Ja4: $ja4"]

[servers.{srv_name}]
addr = "{proxy_addr}"
locations = ["lo"]
global_certificates = true
ja4 = false
"#
        );

        let (certs, errs) = parse_certificates(&HashMap::from([(
            "wild".to_string(),
            CertificateConf {
                domains: Some("*.ja4.test".to_string()),
                tls_cert: Some(leaf_pem),
                tls_key: Some(leaf_key),
                is_default: Some(true),
                ..Default::default()
            },
        )]));
        assert!(errs.is_empty(), "{errs:?}");

        struct StaticCerts(Arc<DynamicCertificates>);
        impl CertificateProvider for StaticCerts {
            fn get(&self, sni: &str) -> Option<Arc<TlsCertificate>> {
                self.get_pair(sni).first().cloned()
            }
            fn get_pair(
                &self,
                sni: &str,
            ) -> pingap_certificate::CertificatePair {
                pingap_certificate::lookup_certificates(&self.0, sni)
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                self.0.clone()
            }
            fn store(&self, _data: DynamicCertificates) {}
        }

        let (server, server_name, pingap_conf) = build_multi_route_server(
            &toml_cfg,
            vec!["lo".to_string()],
            Some(Arc::new(StaticCerts(Arc::new(certs)))),
        );
        let mut live_conf = parse_from_conf(pingap_conf).pop().unwrap();
        let mut services = server
            .run(Arc::new(configuration::ServerConf::default()))
            .unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let _cleanup = Cleanup {
            server_name: server_name.clone(),
            stop: stop_tx,
        };
        let srv_task = tokio::spawn(async move {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let notifier = pingora::services::ServiceReadyNotifier::new(tx);
            #[cfg(unix)]
            services.lb.start_service(None, stop_rx, 1, notifier).await;
            #[cfg(not(unix))]
            services.lb.start_service(stop_rx, 1, notifier).await;
        });

        let srv_name_c = server_name.clone();
        tokio::task::spawn_blocking(move || {
            let connect_tls = || {
                let tcp = loop {
                    match std::net::TcpStream::connect_timeout(
                        &proxy_addr,
                        Duration::from_secs(1),
                    ) {
                        Ok(s) => break s,
                        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                            std::thread::sleep(Duration::from_millis(20));
                        },
                        Err(e) => panic!("connect failed: {e}"),
                    }
                };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                let mut connector =
                    SslConnector::builder(SslMethod::tls()).unwrap();
                connector.set_verify(SslVerifyMode::NONE);
                let ssl = connector
                    .build()
                    .configure()
                    .unwrap()
                    .into_ssl("a.ja4.test")
                    .unwrap();
                ssl.connect(tcp).unwrap()
            };

            let read_frame = |tls: &mut pingora::tls::ssl::SslStream<
                std::net::TcpStream,
            >|
             -> String {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                let mut content_len: Option<usize> = None;
                let mut head_end = 0usize;
                loop {
                    match tls.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if content_len.is_none()
                                && let Some(pos) =
                                    buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                head_end = pos + 4;
                                let head = String::from_utf8_lossy(&buf[..pos]);
                                content_len = Some(
                                    head.lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            k.eq_ignore_ascii_case(
                                                "content-length",
                                            )
                                            .then(|| {
                                                v.trim().parse::<usize>().ok()
                                            })
                                            .flatten()
                                        })
                                        .unwrap_or(0),
                                );
                            }
                            if let Some(len) = content_len
                                && buf.len() >= head_end + len
                            {
                                break;
                            }
                        },
                    }
                }
                String::from_utf8_lossy(&buf).into_owned()
            };

            // Connection 1 with `ja4 = false`: no fingerprint forwarded.
            let mut tls1 = connect_tls();
            tls1.write_all(
                b"GET / HTTP/1.1\r\nHost: a.ja4.test\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            tls1.flush().unwrap();
            let r1 = read_frame(&mut tls1);
            assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");

            // Enable `ja4 = true` live.
            live_conf.ja4 = true;
            assert_eq!(
                true,
                try_reload_server_runtime(&srv_name_c, &live_conf).unwrap()
            );

            // New TLS connection picks up JA4 fingerprint on first request.
            let mut tls2 = connect_tls();
            tls2.write_all(b"GET / HTTP/1.1\r\nHost: a.ja4.test\r\n\r\n")
                .unwrap();
            tls2.flush().unwrap();
            let r2 = read_frame(&mut tls2);
            assert!(r2.starts_with("HTTP/1.1 200 OK"), "{r2}");

            // Disable `ja4 = false` live; reused keep-alive connection clears `$ja4`.
            live_conf.ja4 = false;
            assert_eq!(
                true,
                try_reload_server_runtime(&srv_name_c, &live_conf).unwrap()
            );
            tls2.write_all(
                b"GET / HTTP/1.1\r\nHost: a.ja4.test\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            tls2.flush().unwrap();
            let r3 = read_frame(&mut tls2);
            assert!(r3.starts_with("HTTP/1.1 200 OK"), "{r3}");
        })
        .await
        .unwrap();

        let recorded = seen_ja4.lock().unwrap().clone();
        assert_eq!(3, recorded.len(), "{recorded:?}");
        assert_eq!(Some("$ja4"), recorded[0].as_deref());
        assert_eq!(
            true,
            recorded[1].as_deref().is_some_and(|v| v.starts_with('t'))
        );
        assert_eq!(Some("$ja4"), recorded[2].as_deref());

        drop(_cleanup);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    fn new_multi_server_with_plugin(
        toml_data: &str,
        plugin_provider: Option<Arc<dyn PluginProvider>>,
    ) -> Server {
        let pingap_conf = PingapConfig::new(toml_data.as_ref(), false).unwrap();
        let locations: AHashMap<String, Arc<Location>> = pingap_conf
            .locations
            .iter()
            .map(|(name, conf)| {
                (name.clone(), Arc::new(Location::new(name, conf).unwrap()))
            })
            .collect();
        let upstreams: AHashMap<String, Arc<Upstream>> = pingap_conf
            .upstreams
            .iter()
            .map(|(name, conf)| {
                (
                    name.clone(),
                    Arc::new(Upstream::new(name, conf, None).unwrap()),
                )
            })
            .collect();

        struct NoopPlugin;
        impl Plugin for NoopPlugin {}
        struct TmpPluginLoader;
        impl PluginProvider for TmpPluginLoader {
            fn get(&self, _name: &str) -> Option<Arc<dyn Plugin>> {
                Some(Arc::new(NoopPlugin))
            }
        }
        struct MapLocationLoader(AHashMap<String, Arc<Location>>);
        impl LocationProvider for MapLocationLoader {
            fn get(&self, name: &str) -> Option<Arc<Location>> {
                self.0.get(name).cloned()
            }
            fn stats(&self) -> HashMap<String, LocationStats> {
                HashMap::new()
            }
        }
        struct MapUpstreamLoader(AHashMap<String, Arc<Upstream>>);
        impl UpstreamProvider for MapUpstreamLoader {
            fn get(&self, name: &str) -> Option<Arc<Upstream>> {
                self.0.get(name).cloned()
            }
            fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            }
        }
        struct MapServerLocationsLoader(Arc<crate::ServerLocationRoute>);
        impl ServerLocationsProvider for MapServerLocationsLoader {
            fn get(
                &self,
                _name: &str,
            ) -> Option<Arc<crate::ServerLocationRoute>> {
                Some(self.0.clone())
            }
        }
        struct EmptyCertLoader;
        impl CertificateProvider for EmptyCertLoader {
            fn get(&self, _sni: &str) -> Option<Arc<TlsCertificate>> {
                None
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                Arc::new(AHashMap::new())
            }
            fn store(&self, _data: DynamicCertificates) {}
        }

        let confs = parse_from_conf(pingap_conf);
        let route = Arc::new(crate::ServerLocationRoute::build(
            confs[0].locations.clone(),
            |name| locations.get(name).cloned(),
        ));
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        Server::new(
            &confs[0],
            AppContext {
                logger: None,
                config_manager: Arc::new(
                    new_file_config_manager(&file.path().to_string_lossy())
                        .unwrap(),
                ),
                server_locations_provider: Arc::new(MapServerLocationsLoader(
                    route,
                )),
                location_provider: Arc::new(MapLocationLoader(locations)),
                upstream_provider: Arc::new(MapUpstreamLoader(upstreams)),
                plugin_provider: plugin_provider
                    .unwrap_or_else(|| Arc::new(TmpPluginLoader)),
                certificate_provider: Arc::new(EmptyCertLoader),
            },
        )
        .unwrap()
    }

    fn new_multi_server_from(toml_data: &str) -> Server {
        new_multi_server_with_plugin(toml_data, None)
    }

    #[tokio::test]
    async fn test_upstream_host_override_h1_h2_priority_and_failover() {
        let toml = r#"
[upstreams.primary]
addrs = ["127.0.0.1:5000"]
host = "primary.internal"

[upstreams.backup]
addrs = ["127.0.0.1:5001"]
host = "backup.internal:8443"

[upstreams.plain]
addrs = ["127.0.0.1:5002"]

[locations.lo_override]
upstream = "primary"
fallback_upstream = "backup"
path = "/with-host"

[locations.lo_set_wins]
upstream = "primary"
proxy_set_headers = ["Host: location.override.example"]
path = "/loc-wins"

[locations.lo_plain]
upstream = "plain"
path = "/plain"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo_override", "lo_set_wins", "lo_plain"]
"#;
        let server = new_multi_server_from(toml);

        // 1. Primary upstream `host` overrides H1 `Host` header.
        let (mut s1, _c1) = new_duplex_session(
            "GET /with-host HTTP/1.1\r\nHost: client.example.com\r\n\r\n",
        )
        .await;
        let mut ctx1 = Ctx::default();
        server
            .early_request_filter(&mut s1, &mut ctx1)
            .await
            .unwrap();
        let _ = server.upstream_peer(&mut s1, &mut ctx1).await.unwrap();
        let mut req1 = s1.req_header().clone();
        server
            .upstream_request_filter(&mut s1, &mut req1, &mut ctx1)
            .await
            .unwrap();
        assert_eq!(
            Some("primary.internal"),
            req1.headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
        );

        // 2. HTTP/2 / absolute URI authority is updated together with `Host`.
        let mut req_h2 =
            RequestHeader::build("GET", b"/with-host", None).unwrap();
        req_h2.set_version(http::Version::HTTP_2);
        req_h2.set_uri(http::Uri::from_static(
            "https://client.example.com/with-host?x=1",
        ));
        server
            .upstream_request_filter(&mut s1, &mut req_h2, &mut ctx1)
            .await
            .unwrap();
        assert_eq!(
            Some("primary.internal"),
            req_h2
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
        );
        assert_eq!(
            Some("primary.internal"),
            req_h2.uri.authority().map(|a| a.as_str())
        );

        // 3. Switching upstream via fallback or traffic splitting applies the
        //    new target's configured `Host`.
        ctx1.upstream.fallback = true;
        let _ = server.upstream_peer(&mut s1, &mut ctx1).await.unwrap();
        assert_eq!("backup", ctx1.upstream.name.as_ref());
        let mut req_backup = s1.req_header().clone();
        server
            .upstream_request_filter(&mut s1, &mut req_backup, &mut ctx1)
            .await
            .unwrap();
        assert_eq!(
            Some("backup.internal:8443"),
            req_backup
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
        );

        let mut ctx_split = Ctx::default();
        server
            .early_request_filter(&mut s1, &mut ctx_split)
            .await
            .unwrap();
        ctx_split.upstream.name = "plain".into();
        let _ = server.upstream_peer(&mut s1, &mut ctx_split).await.unwrap();
        let mut req_plain = s1.req_header().clone();
        server
            .upstream_request_filter(&mut s1, &mut req_plain, &mut ctx_split)
            .await
            .unwrap();
        assert_eq!(
            Some("client.example.com"),
            req_plain
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
        );

        // 4. Location `proxy_set_headers` `Host` runs after upstream `host` and wins.
        let (mut s2, _c2) = new_duplex_session(
            "GET /loc-wins HTTP/1.1\r\nHost: client.example.com\r\n\r\n",
        )
        .await;
        let mut ctx2 = Ctx::default();
        server
            .early_request_filter(&mut s2, &mut ctx2)
            .await
            .unwrap();
        let _ = server.upstream_peer(&mut s2, &mut ctx2).await.unwrap();
        let mut req2 = s2.req_header().clone();
        server
            .upstream_request_filter(&mut s2, &mut req2, &mut ctx2)
            .await
            .unwrap();
        assert_eq!(
            Some("location.override.example"),
            req2.headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
        );
    }

    #[tokio::test]
    async fn test_retry_non_idempotent_buffered_vs_truncated_and_default() {
        use pingora::upstreams::peer::HttpPeer;
        use pingora::{Error, ErrorType, RetryType};

        let base_toml = r#"
[upstreams.charts]
addrs = ["127.0.0.1:5000", "127.0.0.1:5001"]

[locations.lo]
upstream = "charts"
path = "/"
max_retries = 1
retry_status_codes = "503"

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#;
        // Default (`retry_non_idempotent` unset): POST is NOT retried on 503
        // or on reused stale connections.
        let default_srv = new_server_from(base_toml, None);
        let req_post = b"POST /submit HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nping";
        let mock_default = Builder::new().read(req_post).build();
        let mut s_default = Session::new_h1(Box::new(mock_default));
        s_default.read_request().await.unwrap();
        let mut ctx_default = Ctx::default();
        default_srv
            .early_request_filter(&mut s_default, &mut ctx_default)
            .await
            .unwrap();
        let mut resp503 = ResponseHeader::build(503, None).unwrap();
        default_srv
            .upstream_response_filter(
                &mut s_default,
                &mut resp503,
                &mut ctx_default,
            )
            .await
            .unwrap();
        assert_eq!(false, ctx_default.state.retrying_status);

        let peer = HttpPeer::new("127.0.0.1:5000", false, String::new());
        let mut stale_err = Error::new_up(ErrorType::ConnectionClosed);
        stale_err.retry = RetryType::ReusedOnly;
        let out_default = default_srv.error_while_proxy(
            &peer,
            &mut s_default,
            stale_err,
            &mut ctx_default,
            true,
        );
        assert_eq!(false, out_default.retry());

        // Opt-in `retry_non_idempotent = true` retries buffered POST on 503.
        let opt_in_toml = base_toml.replace(
            "retry_status_codes = \"503\"",
            "retry_status_codes = \"503\"\nretry_non_idempotent = true",
        );
        let opt_srv = new_server_from(&opt_in_toml, None);
        let mock_post = Builder::new().read(req_post).build();
        let mut s_post = Session::new_h1(Box::new(mock_post));
        s_post.read_request().await.unwrap();
        s_post.as_mut().enable_retry_buffering();
        assert_eq!(
            Some(bytes::Bytes::from_static(b"ping")),
            s_post.read_request_body().await.unwrap()
        );
        assert_eq!(false, s_post.as_ref().retry_buffer_truncated());

        let mut ctx_post = Ctx::default();
        opt_srv
            .early_request_filter(&mut s_post, &mut ctx_post)
            .await
            .unwrap();
        let _ = opt_srv
            .upstream_peer(&mut s_post, &mut ctx_post)
            .await
            .unwrap();
        let err_status = opt_srv
            .upstream_response_filter(&mut s_post, &mut resp503, &mut ctx_post)
            .await
            .unwrap_err();
        assert_eq!(true, ctx_post.state.retrying_status);
        let out_post = opt_srv.error_while_proxy(
            &peer,
            &mut s_post,
            err_status,
            &mut ctx_post,
            false,
        );
        assert_eq!(true, out_post.retry());
        assert_eq!(1, ctx_post.upstream.retries);

        // Truncated POST body (> 64 KiB) is NOT retried even with `retry_non_idempotent = true`.
        let big_body = vec![b'x'; 70 * 1024];
        let mut req_big = format!(
            "POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n",
            big_body.len()
        )
        .into_bytes();
        req_big.extend_from_slice(&big_body);
        let mock_big = Builder::new().read(&req_big).build();
        let mut s_big = Session::new_h1(Box::new(mock_big));
        s_big.read_request().await.unwrap();
        s_big.as_mut().enable_retry_buffering();
        while s_big.read_request_body().await.unwrap().is_some() {}
        assert_eq!(true, s_big.as_ref().retry_buffer_truncated());

        let mut ctx_big = Ctx::default();
        opt_srv
            .early_request_filter(&mut s_big, &mut ctx_big)
            .await
            .unwrap();
        let mut resp503_big = ResponseHeader::build(503, None).unwrap();
        opt_srv
            .upstream_response_filter(
                &mut s_big,
                &mut resp503_big,
                &mut ctx_big,
            )
            .await
            .unwrap();
        assert_eq!(false, ctx_big.state.retrying_status);
    }

    #[tokio::test]
    async fn test_fallback_on_status_live_http_and_pre_header_error_failover() {
        use pingora::apps::ServerApp;
        use pingora::protocols::GetSocketDigest;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn spawn_one_shot_http<F, Fut>(handler: F) -> String
        where
            F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
            Fut: std::future::Future<Output = ()> + Send + 'static,
        {
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handler = Arc::new(handler);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let h = handler.clone();
                    tokio::spawn(async move { h(stream).await });
                }
            });
            addr.to_string()
        }

        async fn read_http_req_with_body(
            stream: &mut tokio::net::TcpStream,
        ) -> String {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                let n = stream.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) =
                        buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let head = String::from_utf8_lossy(&buf[..pos]);
                    content_len = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                }
                if let Some(end) = header_end
                    && buf.len() >= end + content_len
                {
                    break;
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        }

        async fn send_http(addr: std::net::SocketAddr, raw: &str) -> String {
            let mut client =
                tokio::net::TcpStream::connect(addr).await.unwrap();
            client.write_all(raw.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        }

        let primary_reqs =
            Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let backup_reqs =
            Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let p_seen = primary_reqs.clone();
        let b_seen = backup_reqs.clone();

        // Primary returns 429 on `/post-429`, returns 503 on `/get-503` and `/no-fallback`,
        // sleeps past `read_timeout` on `/timeout`, and drops immediately on `/drop`.
        let primary_addr = spawn_one_shot_http(move |mut stream| {
            let seen = p_seen.clone();
            async move {
                let req = read_http_req_with_body(&mut stream).await;
                let first_line = req.lines().next().unwrap_or("").to_string();
                seen.lock().push(req.clone());
                if first_line.contains("/drop") {
                    drop(stream);
                    return;
                }
                if first_line.contains("/timeout") {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    return;
                }
                let status = if first_line.contains("/post-429") {
                    "429 Too Many Requests"
                } else {
                    "503 Service Unavailable"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: 7\r\nConnection: close\r\n\r\nprimary"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        })
        .await;

        let backup_fail_mode =
            Arc::new(std::sync::atomic::AtomicBool::new(false));
        let b_fail = backup_fail_mode.clone();
        let backup_addr = spawn_one_shot_http(move |mut stream| {
            let seen = b_seen.clone();
            let fail_mode = b_fail.clone();
            async move {
                let req = read_http_req_with_body(&mut stream).await;
                seen.lock().push(req);
                if fail_mode.load(Ordering::Relaxed) {
                    let _ = stream
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 6\r\nConnection: close\r\n\r\nb-down")
                        .await;
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbackup")
                        .await;
                }
            }
        })
        .await;

        let toml = format!(
            r#"
[upstreams.primary]
addrs = ["{primary_addr}"]
host = "primary.llm.internal"
read_timeout = "80ms"

[upstreams.backup]
addrs = ["{backup_addr}"]
host = "backup.llm.internal"

[locations.lo_opt_in]
upstream = "primary"
fallback_upstream = "backup"
path = "/api/"
max_retries = 0
retry_status_codes = "429,503"
retry_non_idempotent = true
fallback_on_status = true

[locations.lo_default]
upstream = "primary"
fallback_upstream = "backup"
path = "/default"
retry_status_codes = "503"

[servers.proxy]
addr = "127.0.0.1:0"
locations = ["lo_opt_in", "lo_default"]
"#,
        );
        let server = new_multi_server_from(&toml);
        let conf = Arc::new(configuration::ServerConf::default());
        let mut http_logic = http_proxy(&conf, server);
        http_logic.server_options = Some(HttpServerOptions::default());
        let app = Arc::new(http_logic);
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(async move {
            while let Ok((accepted, _)) = listener.accept().await {
                let app = app.clone();
                let rx = rx.clone();
                tokio::spawn(async move {
                    let mut stream = L4Stream::from(accepted);
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        let fd = stream.as_raw_fd();
                        stream.set_socket_digest(
                            pingora::protocols::SocketDigest::from_raw_fd(fd),
                        );
                    }
                    let _ = app.process_new(Box::new(stream), &rx).await;
                });
            }
        });

        // 1. Live POST -> primary gets Host `primary.llm.internal` and returns 429;
        //    proxy fails over once to `backup` with Host `backup.llm.internal` and intact body.
        let r1 = send_http(
            proxy_addr,
            "POST /api/post-429 HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello-world",
        )
        .await;
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");
        assert!(r1.ends_with("backup"), "{r1}");
        assert_eq!(1, primary_reqs.lock().len());
        assert_eq!(1, backup_reqs.lock().len());
        assert!(primary_reqs.lock()[0].contains("primary.llm.internal"));
        assert!(backup_reqs.lock()[0].contains("backup.llm.internal"));
        assert!(backup_reqs.lock()[0].ends_with("hello-world"));

        // 2. Live GET -> 503 on primary fails over to `backup`.
        let r2 = send_http(
            proxy_addr,
            "GET /api/get-503 HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r2.starts_with("HTTP/1.1 200 OK"), "{r2}");
        assert!(r2.ends_with("backup"), "{r2}");

        // 3. Pre-header disconnect & read timeout fail over once to `backup`.
        let r3 = send_http(
            proxy_addr,
            "POST /api/drop HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndrop",
        )
        .await;
        assert!(r3.starts_with("HTTP/1.1 200 OK"), "{r3}");
        let r4 = send_http(
            proxy_addr,
            "GET /api/timeout HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r4.starts_with("HTTP/1.1 200 OK"), "{r4}");

        // 4. Fallback returns 503: tried ONCE, never loops back or falls back twice.
        let p_before = primary_reqs.lock().len();
        let b_before = backup_reqs.lock().len();
        backup_fail_mode.store(true, Ordering::Relaxed);
        let r5 = send_http(
            proxy_addr,
            "GET /api/get-503 HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r5.starts_with("HTTP/1.1 503 Service Unavailable"), "{r5}");
        assert_eq!(p_before + 1, primary_reqs.lock().len());
        assert_eq!(b_before + 1, backup_reqs.lock().len());
        backup_fail_mode.store(false, Ordering::Relaxed);

        // 5. Default location (`fallback_on_status` unset): 503 does NOT fall back.
        let b_before_def = backup_reqs.lock().len();
        let r6 = send_http(
            proxy_addr,
            "GET /default/no-fallback HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r6.starts_with("HTTP/1.1 503 Service Unavailable"), "{r6}");
        assert_eq!(b_before_def, backup_reqs.lock().len());

        proxy_task.abort();
    }

    #[tokio::test]
    async fn test_request_body_override_headers_limit_chunks_and_live_retry() {
        use pingora::apps::ServerApp;
        use pingora::protocols::GetSocketDigest;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Unit test: `upstream_request_filter` sets Content-Length & strips Transfer-Encoding;
        //    `request_body_filter` checks client_body_size_limit on original chunk len,
        //    emits empty intermediate chunks, and emits the override at end_of_stream.
        let toml = TEST_TOML.replace(
            "weight = 1024",
            "weight = 1024\nclient_max_body_size = \"30\"",
        );
        let server = new_server_from(&toml, None);
        let location = server.location_provider.get("lo").unwrap();

        let mock_io = Builder::new()
            .read(b"POST /v1/chat HTTP/1.1\r\nHost: api.example\r\nContent-Length: 20\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut ctx = Ctx::default();
        ctx.upstream.location_instance = Some(location);
        let rewritten = Bytes::from_static(
            br#"{"stream":true,"stream_options":{"include_usage":true}}"#,
        );
        ctx.set_request_body_override(rewritten.clone());

        let mut up_req =
            RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        up_req.insert_header("content-length", "20").unwrap();
        up_req
            .insert_header("transfer-encoding", "chunked")
            .unwrap();
        server
            .upstream_request_filter(&mut session, &mut up_req, &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            Some(rewritten.len().to_string()),
            up_req
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        );
        assert_eq!(
            false,
            up_req.headers.contains_key(http::header::TRANSFER_ENCODING)
        );

        let mut chunk1 = Some(Bytes::from_static(b"0123456789"));
        server
            .request_body_filter(&mut session, &mut chunk1, false, &mut ctx)
            .await
            .unwrap();
        assert_eq!(Some(Bytes::new()), chunk1);
        assert_eq!(10, ctx.state.payload_size);

        let mut chunk2 = Some(Bytes::from_static(b"0123456789"));
        server
            .request_body_filter(&mut session, &mut chunk2, true, &mut ctx)
            .await
            .unwrap();
        assert_eq!(Some(rewritten.clone()), chunk2);
        assert_eq!(20, ctx.state.payload_size);

        // Exceeding `client_max_body_size` (30) against original chunk sizes returns 413.
        let mut chunk_overflow = Some(Bytes::from_static(b"01234567890"));
        let err = server
            .request_body_filter(
                &mut session,
                &mut chunk_overflow,
                true,
                &mut ctx,
            )
            .await
            .unwrap_err();
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(413)),
            "{err}"
        );

        // 2. Live HTTP end-to-end with a Request plugin calling `read_buffered_request_body`
        //    + `set_request_body_override`, retrying across two upstream backends!
        struct RewriteBodyPlugin;
        #[async_trait]
        impl Plugin for RewriteBodyPlugin {
            fn step(&self) -> PluginStep {
                PluginStep::Request
            }
            async fn handle_request(
                &self,
                step: PluginStep,
                session: &mut Session,
                ctx: &mut Ctx,
            ) -> pingora::Result<pingap_core::RequestPluginResult> {
                if step != PluginStep::Request {
                    return Ok(pingap_core::RequestPluginResult::Skipped);
                }
                if let Some(orig) = pingap_core::read_buffered_request_body(
                    session,
                    pingap_core::MAX_BUFFERED_REQUEST_BODY,
                )
                .await?
                {
                    let mut out = orig.to_vec();
                    out.extend_from_slice(b"{\"extra\":true}");
                    ctx.set_request_body_override(Bytes::from(out));
                }
                Ok(pingap_core::RequestPluginResult::Continue)
            }
        }

        let captured = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let spawn_upstream = |fail: bool| {
            let cap = captured.clone();
            async move {
                let listener =
                    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tokio::spawn(async move {
                    while let Ok((mut s, _)) = listener.accept().await {
                        let cap = cap.clone();
                        tokio::spawn(async move {
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 4096];
                            let mut end = None;
                            let mut cl = 0usize;
                            loop {
                                let n = s.read(&mut tmp).await.unwrap();
                                if n == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&tmp[..n]);
                                if end.is_none()
                                    && let Some(pos) = buf
                                        .windows(4)
                                        .position(|w| w == b"\r\n\r\n")
                                {
                                    end = Some(pos + 4);
                                    cl = String::from_utf8_lossy(&buf[..pos])
                                        .lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            k.eq_ignore_ascii_case(
                                                "content-length",
                                            )
                                            .then(|| v.trim().parse().ok())
                                            .flatten()
                                        })
                                        .unwrap_or(0);
                                }
                                if let Some(e) = end
                                    && buf.len() >= e + cl
                                {
                                    break;
                                }
                            }
                            cap.lock().push(
                                String::from_utf8_lossy(&buf).into_owned(),
                            );
                            let resp = if fail {
                                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                            } else {
                                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            };
                            let _ = s.write_all(resp.as_bytes()).await;
                        });
                    }
                });
                addr.to_string()
            }
        };

        let primary_addr = spawn_upstream(true).await;
        let backup_addr = spawn_upstream(false).await;
        let toml_live = format!(
            r#"
[upstreams.primary]
addrs = ["{primary_addr}"]

[upstreams.backup]
addrs = ["{backup_addr}"]

[locations.lo]
upstream = "primary"
fallback_upstream = "backup"
path = "/"
max_retries = 0
retry_status_codes = "503"
retry_non_idempotent = true
fallback_on_status = true
plugins = ["rewrite"]

[servers.proxy]
addr = "127.0.0.1:0"
locations = ["lo"]
"#
        );

        struct SinglePlugin(Arc<dyn Plugin>);
        impl PluginProvider for SinglePlugin {
            fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
                (name == "rewrite").then(|| self.0.clone())
            }
        }
        let server_live = new_multi_server_with_plugin(
            &toml_live,
            Some(Arc::new(SinglePlugin(Arc::new(RewriteBodyPlugin)))),
        );
        let conf = Arc::new(configuration::ServerConf::default());
        let mut http_logic = http_proxy(&conf, server_live);
        http_logic.server_options = Some(HttpServerOptions::default());
        let app = Arc::new(http_logic);
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(async move {
            while let Ok((accepted, _)) = listener.accept().await {
                let app = app.clone();
                let rx = rx.clone();
                tokio::spawn(async move {
                    let mut stream = L4Stream::from(accepted);
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        let fd = stream.as_raw_fd();
                        stream.set_socket_digest(
                            pingora::protocols::SocketDigest::from_raw_fd(fd),
                        );
                    }
                    let _ = app.process_new(Box::new(stream), &rx).await;
                });
            }
        });

        let mut client =
            tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let raw_req = "POST /v1/chat HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody";
        client.write_all(raw_req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        let resp_str = String::from_utf8_lossy(&out);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"), "{resp_str}");
        assert!(resp_str.ends_with("ok"), "{resp_str}");

        let seen = captured.lock();
        assert_eq!(2, seen.len());
        for req in seen.iter() {
            assert!(
                req.to_ascii_lowercase().contains("content-length: 18"),
                "{req}"
            );
            assert!(req.ends_with("body{\"extra\":true}"), "{req}");
        }

        proxy_task.abort();
    }

    #[tokio::test]
    async fn test_prepare_upstream_body_attempt_hook_resets_across_attempts() {
        struct ModelRewriteHook;
        impl pingap_core::UpstreamAttemptHook for ModelRewriteHook {
            fn prepare_upstream_request(
                &mut self,
                _upstream_name: &str,
                _upstream_request: &mut RequestHeader,
            ) -> pingora::Result<()> {
                Ok(())
            }

            fn prepare_upstream_body(
                &mut self,
                upstream_name: &str,
                current_body: Option<&[u8]>,
            ) -> Option<Bytes> {
                if upstream_name != "backup" {
                    return None;
                }
                let src = current_body.unwrap_or_default();
                let replaced = std::str::from_utf8(src)
                    .ok()?
                    .replace("primary-model", "backup-model");
                Some(Bytes::from(replaced))
            }
        }

        let server = new_server_from(TEST_TOML, None);
        let mock_io = Builder::new()
            .read(b"POST /v1/chat HTTP/1.1\r\nHost: api.example\r\nContent-Length: 25\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let mut ctx = Ctx::default();
        let base_override =
            Bytes::from_static(br#"{"model":"primary-model","stream":true}"#);
        ctx.set_request_body_override(base_override.clone());
        ctx.push_upstream_attempt_hook(Box::new(ModelRewriteHook));

        // Attempt 1: primary uses the base override unchanged.
        ctx.upstream.name = "primary".into();
        let mut req1 = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        server
            .upstream_request_filter(&mut session, &mut req1, &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            Some(base_override.len().to_string()),
            req1.headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        );
        let mut body1 = Some(Bytes::from_static(b"{}"));
        server
            .request_body_filter(&mut session, &mut body1, true, &mut ctx)
            .await
            .unwrap();
        assert_eq!(Some(base_override.clone()), body1);

        // Attempt 2: backup gets per-attempt rewritten body and Content-Length.
        ctx.upstream.name = "backup".into();
        let mut req2 = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        server
            .upstream_request_filter(&mut session, &mut req2, &mut ctx)
            .await
            .unwrap();
        let expected_backup =
            Bytes::from_static(br#"{"model":"backup-model","stream":true}"#);
        assert_eq!(
            Some(expected_backup.len().to_string()),
            req2.headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        );
        let mut body2 = Some(Bytes::from_static(b"{}"));
        server
            .request_body_filter(&mut session, &mut body2, true, &mut ctx)
            .await
            .unwrap();
        assert_eq!(Some(expected_backup), body2);

        // Attempt 3: switching back to primary resets per-attempt override to base.
        ctx.upstream.name = "primary".into();
        let mut req3 = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        server
            .upstream_request_filter(&mut session, &mut req3, &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            Some(base_override.len().to_string()),
            req3.headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        );
        let mut body3 = Some(Bytes::from_static(b"{}"));
        server
            .request_body_filter(&mut session, &mut body3, true, &mut ctx)
            .await
            .unwrap();
        assert_eq!(Some(base_override), body3);
    }

    #[tokio::test]
    async fn test_fallback_retries_window_non_matching_drop_and_h2_host_sync() {
        use pingora::apps::ServerApp;
        use pingora::protocols::GetSocketDigest;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn read_req(stream: &mut tokio::net::TcpStream) -> String {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut cl = 0usize;
            loop {
                let n = stream.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) =
                        buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    cl = String::from_utf8_lossy(&buf[..pos])
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                }
                if let Some(end) = header_end
                    && buf.len() >= end + cl
                {
                    break;
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        }

        async fn send_raw(addr: std::net::SocketAddr, raw: &str) -> String {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.write_all(raw.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            let _ = c.read_to_end(&mut out).await;
            String::from_utf8_lossy(&out).into_owned()
        }

        let primary_reqs =
            Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let backup_reqs =
            Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let p_seen = primary_reqs.clone();
        let b_seen = backup_reqs.clone();

        let p_listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_addr = p_listener.local_addr().unwrap();
        let p_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = p_listener.accept().await {
                let seen = p_seen.clone();
                tokio::spawn(async move {
                    let req = read_req(&mut s).await;
                    let line1 = req.lines().next().unwrap_or("").to_string();
                    seen.lock().push(req);
                    if line1.contains("/mid-drop") {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npartial",
                            )
                            .await;
                        let _ = s.flush().await;
                        drop(s);
                        return;
                    }
                    let resp = if line1.contains("/bad400") {
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\n400"
                    } else if line1.contains("/err500") {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\n500"
                    } else {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\n503"
                    };
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let spawn_503 = |seen: Arc<parking_lot::Mutex<Vec<String>>>| async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let h = tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let seen = seen.clone();
                    tokio::spawn(async move {
                        let req = read_req(&mut s).await;
                        seen.lock().push(req);
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\n503",
                            )
                            .await;
                    });
                }
            });
            (addr, h)
        };
        let (p2_addr, p2_task) = spawn_503(primary_reqs.clone()).await;
        let (p3_addr, p3_task) = spawn_503(primary_reqs.clone()).await;

        let b_listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b_addr = b_listener.local_addr().unwrap();
        let b_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = b_listener.accept().await {
                let seen = b_seen.clone();
                tokio::spawn(async move {
                    let req = read_req(&mut s).await;
                    seen.lock().push(req);
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbackup",
                        )
                        .await;
                });
            }
        });

        let dead_l =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_l.local_addr().unwrap();
        drop(dead_l);

        let toml = format!(
            r#"
[upstreams.primary]
addrs = ["{p_addr}"]

[upstreams.primary_multi]
addrs = ["{p_addr}", "{p2_addr}", "{p3_addr}"]

[upstreams.dead_primary]
addrs = ["{dead_addr}"]

[upstreams.backup]
addrs = ["{b_addr}"]

[locations.lo_retry]
upstream = "primary_multi"
fallback_upstream = "backup"
path = "/retry/"
max_retries = 2
retry_status_codes = "502,503"
retry_non_idempotent = true
fallback_on_status = true

[locations.lo_dead_post]
upstream = "dead_primary"
fallback_upstream = "backup"
path = "/dead-post/"
retry_status_codes = "503"
fallback_on_status = true

[locations.lo_live_post_no_retry]
upstream = "primary"
fallback_upstream = "backup"
path = "/live-post/"
retry_status_codes = "503"
fallback_on_status = true

[servers.proxy]
addr = "127.0.0.1:0"
locations = ["lo_retry", "lo_dead_post", "lo_live_post_no_retry"]
"#,
        );
        let server = new_multi_server_from(&toml);
        let conf = Arc::new(configuration::ServerConf::default());
        let mut http_logic = http_proxy(&conf, server);
        http_logic.server_options = Some(HttpServerOptions::default());
        let app = Arc::new(http_logic);
        let p_listen =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = p_listen.local_addr().unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(async move {
            while let Ok((accepted, _)) = p_listen.accept().await {
                let app = app.clone();
                let rx = rx.clone();
                tokio::spawn(async move {
                    let mut stream = L4Stream::from(accepted);
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        let fd = stream.as_raw_fd();
                        stream.set_socket_digest(
                            pingora::protocols::SocketDigest::from_raw_fd(fd),
                        );
                    }
                    let _ = app.process_new(Box::new(stream), &rx).await;
                });
            }
        });

        // 1. max_retries=2 exhausts all 3 primary attempts before failing over once to backup.
        let r_retry = send_raw(
            proxy_addr,
            "POST /retry/go HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 11\r\nConnection: close\r\n\r\npayload-123",
        )
        .await;
        assert!(r_retry.starts_with("HTTP/1.1 200 OK"), "{r_retry}");
        assert!(r_retry.ends_with("backup"), "{r_retry}");
        assert_eq!(3, primary_reqs.lock().len());
        assert_eq!(1, backup_reqs.lock().len());
        assert!(backup_reqs.lock()[0].ends_with("payload-123"));

        // 2. Non-matching 400/500 and mid-body drop after response headers never fall back.
        let b_before = backup_reqs.lock().len();
        let r400 = send_raw(
            proxy_addr,
            "GET /retry/bad400 HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r400.starts_with("HTTP/1.1 400"), "{r400}");
        let r500 = send_raw(
            proxy_addr,
            "GET /retry/err500 HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r500.starts_with("HTTP/1.1 500"), "{r500}");
        let rdrop = send_raw(
            proxy_addr,
            "GET /retry/mid-drop HTTP/1.1\r\nHost: edge.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(rdrop.contains("partial"), "{rdrop}");
        assert_eq!(b_before, backup_reqs.lock().len());

        // 3. POST with retry_non_idempotent=false: pre-connect fail_to_connect falls back,
        //    whereas post-send 503 does NOT replay POST to fallback.
        let r_dead_post = send_raw(
            proxy_addr,
            "POST /dead-post/ok HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndead",
        )
        .await;
        assert!(r_dead_post.starts_with("HTTP/1.1 200 OK"), "{r_dead_post}");
        assert_eq!(b_before + 1, backup_reqs.lock().len());

        let r_live_post = send_raw(
            proxy_addr,
            "POST /live-post/no HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlive",
        )
        .await;
        assert!(
            r_live_post.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{r_live_post}"
        );
        assert_eq!(b_before + 1, backup_reqs.lock().len());

        proxy_task.abort();
        p_task.abort();
        p2_task.abort();
        p3_task.abort();
        b_task.abort();

        // 4. max_retry_window expiry & pre-header InvalidH2 / H2Error fallback unit checks.
        let unit_toml = r#"
[upstreams.primary]
addrs = ["127.0.0.1:5000"]
host = "up.internal"

[upstreams.backup]
addrs = ["127.0.0.1:5001"]

[locations.lo]
upstream = "primary"
fallback_upstream = "backup"
path = "/"
max_retries = 1
max_retry_window = "10ms"
retry_status_codes = "503"
fallback_on_status = true
proxy_set_headers = ["Host: forced.internal"]

[servers.test]
addr = "127.0.0.1:0"
locations = ["lo"]
"#;
        let srv = new_server_from(unit_toml, None);
        let mock_io = Builder::new()
            .read(b"GET /v1 HTTP/1.1\r\nHost: edge.test\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        srv.early_request_filter(&mut session, &mut ctx)
            .await
            .unwrap();
        let _ = srv.upstream_peer(&mut session, &mut ctx).await.unwrap();

        // Expired retry window blocks retry, status fallback, and error fallback.
        ctx.timing.created_at =
            std::time::Instant::now() - Duration::from_secs(2);
        assert_eq!(
            false,
            should_retry_upstream_status(
                &session,
                &ctx,
                http::StatusCode::SERVICE_UNAVAILABLE
            )
        );
        assert_eq!(
            false,
            should_fallback_on_status(
                &session,
                &ctx,
                http::StatusCode::SERVICE_UNAVAILABLE
            )
        );
        let read_err = pingora::Error::new_up(pingora::ErrorType::ReadError);
        assert_eq!(
            false,
            should_fallback_in_error_while_proxy(
                &read_err, &session, &ctx, false, false
            )
        );

        let no_fb_toml = unit_toml
            .replace("fallback_on_status = true", "fallback_on_status = false");
        let srv_no_fb = new_server_from(&no_fb_toml, None);
        let mut ctx_no_fb = Ctx::default();
        let mock_no_fb = Builder::new()
            .read(b"GET /v1 HTTP/1.1\r\nHost: edge.test\r\n\r\n")
            .build();
        let mut s_no_fb = Session::new_h1(Box::new(mock_no_fb));
        s_no_fb.read_request().await.unwrap();
        srv_no_fb
            .early_request_filter(&mut s_no_fb, &mut ctx_no_fb)
            .await
            .unwrap();
        let _ = srv_no_fb
            .upstream_peer(&mut s_no_fb, &mut ctx_no_fb)
            .await
            .unwrap();

        // Within retry window: non-retryable pre-header InvalidH2 / H2Error trigger fallback.
        ctx.timing.created_at = std::time::Instant::now();
        for err_type in
            [pingora::ErrorType::InvalidH2, pingora::ErrorType::H2Error]
        {
            let h2_err = pingora::Error::new_up(err_type);
            assert_eq!(false, h2_err.retry());
            assert_eq!(
                true,
                should_fallback_in_error_while_proxy(
                    &h2_err, &session, &ctx, false, false
                )
            );
            assert_eq!(
                false,
                should_fallback_in_error_while_proxy(
                    &h2_err, &session, &ctx, true, false
                )
            );
            // With `retrying_status = true`: allowed only when location sets `fallback_on_status = true`.
            assert_eq!(
                true,
                should_fallback_in_error_while_proxy(
                    &h2_err, &session, &ctx, false, true
                )
            );
            assert_eq!(
                false,
                should_fallback_in_error_while_proxy(
                    &h2_err, &s_no_fb, &ctx_no_fb, false, true
                )
            );
        }

        // 5. H2 upstream.host + location proxy_set_headers Host keeps URI authority in sync.
        let mut h2_req = RequestHeader::build("GET", b"/v1", None).unwrap();
        h2_req.set_version(http::Version::HTTP_2);
        h2_req.set_uri(http::Uri::from_static("https://edge.test/v1"));
        srv.upstream_request_filter(&mut session, &mut h2_req, &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            Some("forced.internal"),
            h2_req.uri.authority().map(|a| a.as_str())
        );
        assert_eq!(
            Some("forced.internal"),
            h2_req
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
        );
    }

    #[tokio::test]
    async fn test_proxy_multi_plugin_ai_pipeline_accept_encoding_strip_and_failover()
     {
        use async_trait::async_trait;
        use bytes::Bytes;
        use pingora::apps::ServerApp;
        use pingora::protocols::GetSocketDigest;
        use pingora::protocols::l4::stream::Stream as L4Stream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct AcceptEncodingStripHook;
        impl pingap_core::UpstreamAttemptHook for AcceptEncodingStripHook {
            fn prepare_upstream_request(
                &mut self,
                _upstream_name: &str,
                upstream_request: &mut RequestHeader,
            ) -> pingora::Result<()> {
                upstream_request.remove_header(&http::header::ACCEPT_ENCODING);
                Ok(())
            }
        }
        struct ScopedCredHook;
        impl pingap_core::UpstreamAttemptHook for ScopedCredHook {
            fn prepare_upstream_request(
                &mut self,
                upstream_name: &str,
                upstream_request: &mut RequestHeader,
            ) -> pingora::Result<()> {
                let key = if upstream_name == "primary" {
                    "Bearer k-primary"
                } else {
                    "Bearer k-backup"
                };
                upstream_request.insert_header(http::header::AUTHORIZATION, key)
            }
        }
        struct RouterAttemptHook;
        impl pingap_core::UpstreamAttemptHook for RouterAttemptHook {
            fn prepare_upstream_request(
                &mut self,
                _upstream_name: &str,
                _upstream_request: &mut RequestHeader,
            ) -> pingora::Result<()> {
                Ok(())
            }
            fn prepare_upstream_body(
                &mut self,
                upstream_name: &str,
                current_body: Option<&[u8]>,
            ) -> Option<Bytes> {
                (upstream_name == "backup" && current_body.is_some())
                    .then(|| Bytes::from_static(br#"{"model":"backup-m"}"#))
            }
        }

        struct GatewayMockPlugin {
            down_ae_seen: Arc<parking_lot::Mutex<Option<String>>>,
        }
        #[async_trait]
        impl Plugin for GatewayMockPlugin {
            fn config_key(&self) -> std::borrow::Cow<'_, str> {
                std::borrow::Cow::Borrowed("gateway_mock")
            }
            async fn handle_request(
                &self,
                _step: PluginStep,
                session: &mut Session,
                ctx: &mut Ctx,
            ) -> pingora::Result<RequestPluginResult> {
                *self.down_ae_seen.lock() = session
                    .req_header()
                    .headers
                    .get(http::header::ACCEPT_ENCODING)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                ctx.set_request_body_override(Bytes::from_static(
                    br#"{"model":"primary-m"}"#,
                ));
                let feats = ctx.features.get_or_insert_default();
                let hooks =
                    feats.upstream_attempt_hooks.get_or_insert_with(Vec::new);
                hooks.push(Box::new(RouterAttemptHook));
                hooks.push(Box::new(AcceptEncodingStripHook));
                hooks.push(Box::new(ScopedCredHook));
                Ok(RequestPluginResult::Continue)
            }
        }
        struct OnePlugin(Arc<dyn Plugin>);
        impl PluginProvider for OnePlugin {
            fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
                (name == "gw").then(|| self.0.clone())
            }
        }

        let spawn_cap = |fail_429: bool| {
            let cap = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
            let cap_c = cap.clone();
            async move {
                let l =
                    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = l.local_addr().unwrap();
                let h = tokio::spawn(async move {
                    while let Ok((mut s, _)) = l.accept().await {
                        let cap_c = cap_c.clone();
                        tokio::spawn(async move {
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 4096];
                            let mut end = None;
                            let mut cl = 0usize;
                            loop {
                                let n = s.read(&mut tmp).await.unwrap_or(0);
                                if n == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&tmp[..n]);
                                if end.is_none()
                                    && let Some(pos) = buf
                                        .windows(4)
                                        .position(|w| w == b"\r\n\r\n")
                                {
                                    end = Some(pos + 4);
                                    cl = String::from_utf8_lossy(&buf[..pos])
                                        .lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            k.eq_ignore_ascii_case(
                                                "content-length",
                                            )
                                            .then(|| v.trim().parse().ok())
                                            .flatten()
                                        })
                                        .unwrap_or(0);
                                }
                                if let Some(e) = end
                                    && buf.len() >= e + cl
                                {
                                    break;
                                }
                            }
                            cap_c.lock().push(
                                String::from_utf8_lossy(&buf).into_owned(),
                            );
                            let resp = if fail_429 {
                                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow"
                            } else {
                                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            };
                            let _ = s.write_all(resp.as_bytes()).await;
                        });
                    }
                });
                (addr.to_string(), cap, h)
            }
        };

        let (p_addr, p_cap, p_h) = spawn_cap(true).await;
        let (b_addr, b_cap, b_h) = spawn_cap(false).await;
        let toml = format!(
            r#"
[upstreams.primary]
addrs = ["{p_addr}"]

[upstreams.backup]
addrs = ["{b_addr}"]

[locations.lo]
upstream = "primary"
fallback_upstream = "backup"
path = "/"
max_retries = 0
retry_status_codes = "429"
retry_non_idempotent = true
fallback_on_status = true
plugins = ["gw"]

[servers.proxy]
addr = "127.0.0.1:0"
locations = ["lo"]
"#,
        );
        let down_ae = Arc::new(parking_lot::Mutex::new(None));
        let server = new_multi_server_with_plugin(
            &toml,
            Some(Arc::new(OnePlugin(Arc::new(GatewayMockPlugin {
                down_ae_seen: down_ae.clone(),
            })))),
        );
        let conf = Arc::new(configuration::ServerConf::default());
        let mut http_logic = http_proxy(&conf, server);
        http_logic.server_options = Some(HttpServerOptions::default());
        let app = Arc::new(http_logic);
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let proxy_task = tokio::spawn(async move {
            while let Ok((accepted, _)) = listener.accept().await {
                let app = app.clone();
                let rx = rx.clone();
                tokio::spawn(async move {
                    let mut stream = L4Stream::from(accepted);
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        let fd = stream.as_raw_fd();
                        stream.set_socket_digest(
                            pingora::protocols::SocketDigest::from_raw_fd(fd),
                        );
                    }
                    let _ = app.process_new(Box::new(stream), &rx).await;
                });
            }
        });

        let mut client =
            tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                b"POST /v1/chat HTTP/1.1\r\nHost: edge.test\r\nAccept-Encoding: gzip\r\nContent-Length: 4\r\nConnection: close\r\n\r\norig",
            )
            .await
            .unwrap();
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out).await;
        let out_str = String::from_utf8_lossy(&out);
        assert!(out_str.starts_with("HTTP/1.1 200 OK"), "{out_str}");
        assert!(out_str.ends_with("ok"), "{out_str}");
        assert_eq!(Some("gzip".to_string()), *down_ae.lock());

        let p_req = &p_cap.lock()[0];
        assert_eq!(
            false,
            p_req.to_ascii_lowercase().contains("accept-encoding:")
        );
        assert!(p_req.contains("Bearer k-primary"), "{p_req}");
        assert!(p_req.ends_with(r#"{"model":"primary-m"}"#), "{p_req}");

        let b_req = &b_cap.lock()[0];
        assert_eq!(
            false,
            b_req.to_ascii_lowercase().contains("accept-encoding:")
        );
        assert!(b_req.contains("Bearer k-backup"), "{b_req}");
        assert!(b_req.ends_with(r#"{"model":"backup-m"}"#), "{b_req}");

        proxy_task.abort();
        p_h.abort();
        b_h.abort();
    }

    #[tokio::test]
    async fn test_serve_admin_skips_send_for_status_900_plus() {
        use async_trait::async_trait;
        use bytes::Bytes;

        struct StreamingAdminPlugin {
            streamed: bool,
        }

        #[async_trait]
        impl Plugin for StreamingAdminPlugin {
            fn config_key(&self) -> std::borrow::Cow<'_, str> {
                std::borrow::Cow::Borrowed("admin-test")
            }

            async fn handle_request(
                &self,
                _step: PluginStep,
                session: &mut Session,
                ctx: &mut Ctx,
            ) -> pingora::Result<RequestPluginResult> {
                if self.streamed {
                    let header = ResponseHeader::build(200, None).unwrap();
                    session
                        .write_response_header(Box::new(header), false)
                        .await?;
                    session
                        .write_response_body(
                            Some(Bytes::from_static(b"data: ok\n\n")),
                            true,
                        )
                        .await?;
                    session.finish_body().await?;
                    ctx.state.status = Some(StatusCode::OK);
                    return Ok(RequestPluginResult::Respond(
                        pingap_core::HttpResponse {
                            status: StatusCode::from_u16(999).unwrap(),
                            ..Default::default()
                        },
                    ));
                }
                Ok(RequestPluginResult::Respond(
                    pingap_core::HttpResponse::builder(StatusCode::OK)
                        .body("normal")
                        .finish(),
                ))
            }
        }

        struct AdminProvider(Arc<dyn Plugin>);
        impl PluginProvider for AdminProvider {
            fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
                (name == "pingap:admin").then(|| self.0.clone())
            }
        }

        // 1. Streaming plugin returning status 999 skips resp.send and keeps ctx.state.status.
        let srv_stream = new_multi_server_with_plugin(
            TEST_TOML,
            Some(Arc::new(AdminProvider(Arc::new(StreamingAdminPlugin {
                streamed: true,
            })))),
        );
        let (mut session, client) =
            new_duplex_session("GET /api/debug/requests/stream HTTP/1.1\r\nHost: admin.test\r\n\r\n")
                .await;
        let mut ctx = Ctx::default();
        assert_eq!(
            true,
            srv_stream
                .serve_admin(&mut session, &mut ctx)
                .await
                .unwrap()
        );
        drop(session);
        assert_eq!(Some(StatusCode::OK), ctx.state.status);
        let raw = read_response(client).await;
        assert!(raw.starts_with("HTTP/1.1 200 OK"), "{raw}");
        assert!(raw.contains("data: ok\n\n"), "{raw}");
        assert_eq!(false, raw.contains("999"), "{raw}");

        // 2. Normal response (< 900) sends and updates ctx.state.status as before.
        let srv_normal = new_multi_server_with_plugin(
            TEST_TOML,
            Some(Arc::new(AdminProvider(Arc::new(StreamingAdminPlugin {
                streamed: false,
            })))),
        );
        let (mut session, client) = new_duplex_session(
            "GET /api/basic HTTP/1.1\r\nHost: admin.test\r\n\r\n",
        )
        .await;
        let mut ctx = Ctx::default();
        assert_eq!(
            true,
            srv_normal
                .serve_admin(&mut session, &mut ctx)
                .await
                .unwrap()
        );
        drop(session);
        assert_eq!(Some(StatusCode::OK), ctx.state.status);
        let raw = read_response(client).await;
        assert!(raw.starts_with("HTTP/1.1 200 OK"), "{raw}");
        assert!(raw.ends_with("normal"), "{raw}");
    }
}
