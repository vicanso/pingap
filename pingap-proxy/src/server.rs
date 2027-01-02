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

mod error;
mod listener;
mod plugins;
mod routing;
mod runtime;
mod telemetry;

#[cfg(feature = "tracing")]
use super::tracing::{
    finish_otel_upstream_span, initialize_telemetry, inject_telemetry_headers,
    inject_trace_context, set_otel_request_attrs,
};
use super::{
    ActiveAccessLogger, LOG_TARGET, ListenerRegistry, ServerConf,
    set_append_proxy_headers,
};
use crate::ServerLocationsProvider;
use crate::cache::cache_variance;
use crate::ja4::Ja4Store;
use crate::proxy_protocol::ProxyProtocolTlvStore;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use error::{classify_proxy_error, client_error_message};
use http::StatusCode;
use pingap_certificate::{CertificateProvider, ListenerClientAuth};
use pingap_config::ConfigManager;
use pingap_core::HTTP_HEADER_NAME_X_REQUEST_ID;
use pingap_core::PluginProvider;
use pingap_core::new_internal_error;
use pingap_core::{
    CompressionStat, Ctx, PluginStep, UpstreamStatusOutcome,
    is_interim_response,
};
// pingap's own, which finishes the brotli streams pingora's leaves
// unfinished (pingap_core::compression).
use pingap_core::{ResponseCompression, ResponseCompressionBuilder};
use pingap_location::LocationProvider;
use pingap_performance::end_request;
#[cfg(feature = "tracing")]
use pingap_performance::{Prometheus, PrometheusPushHandle, new_prometheus};
use pingap_upstream::UpstreamProvider;
use pingora::cache::key::{CacheHashKey, HashBinary};
use pingora::cache::storage::HitHandler;
use pingora::cache::{
    CacheKey, CacheMeta, ForcedFreshness, NoCacheReason, RespCacheable,
};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::listeners::TcpSocketOptions;
use pingora::modules::http::HttpModules;
use pingora::modules::http::grpc_web::GrpcWeb;
use pingora::protocols::Digest;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use plugins::cached_body_ends_unsaid;
use routing::{
    CachedServerRoute, KEEPALIVE_ZST_TYPE_IDS, KeepaliveReuse,
    KeepaliveReuseState, ProxyPeerResolver, box_keepalive_reuse,
    close_unreusable_proxy_protocol_upstream, has_routable_target,
};
use scopeguard::defer;
use snafu::Snafu;
use std::any::Any;
use std::sync::Arc;
#[cfg(feature = "tracing")]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use telemetry::{record_request_telemetry, record_slow_recent_event};
use tokio::sync::mpsc::Sender;
use tracing::{debug, error, info};

pub use error::error_response_header;
pub use listener::ServerServices;
pub use runtime::{
    PreparedServerRuntime, can_hot_reload_server_access_log,
    can_hot_reload_server_prometheus_metrics, is_prometheus_push_metrics,
};
pub(crate) use runtime::{
    ServerReloadEntry, ServerRuntime, commit_server_entry,
};

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Common error, category: {category}, {message}"))]
    Common { category: String, message: String },
}
type Result<T, E = Error> = std::result::Result<T, E>;

#[inline]
fn attempt_request_facts(
    session: &Session,
) -> pingap_core::AttemptRequestFacts {
    let mut facts = pingap_core::AttemptRequestFacts::from(session);
    if crate::slice::slice_spec(session).is_some() {
        facts.is_subrequest = false;
    }
    facts
}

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
    pub(crate) config_manager: Arc<ConfigManager>,

    // live swappable access logger
    access_logger: Arc<ArcSwap<ActiveAccessLogger>>,

    // instance-owned registry for live reloads
    listeners: ListenerRegistry,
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
    pub listeners: ListenerRegistry,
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
        let listener_client_auth = conf
            .client_auth_conf()
            .build_listener()
            .map_err(|e| Error::Common {
                category: "tls".to_string(),
                message: e.to_string(),
            })?;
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
            listeners: ctx.listeners,
        };
        Ok(s)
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
            let host = pingap_core::get_request_host(session.req_header())
                .unwrap_or_default();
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
            if let Some(spec) = crate::slice::slice_spec(session).cloned()
                && crate::slice::register_subrequest_attempt_hooks(
                    &spec, session, ctx,
                )
                .await?
            {
                return Ok(false);
            }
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
        let mut resolver = ProxyPeerResolver {
            upstreams: self.upstream_provider.as_ref(),
            session,
        };
        ctx.attempt_mut()
            .select_peer(&mut resolver)
            .await
            .map(Box::new)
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
            || !ctx.conn.tls_handshake_state.is_empty()
        {
            return Some(Box::new(KeepaliveReuseState {
                ja4: ctx.conn.ja4.clone(),
                proxy_protocol_tlvs: ctx.conn.proxy_protocol_tlvs.clone(),
                tls_handshake_state: ctx.conn.tls_handshake_state,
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
                ctx.conn.tls_handshake_state = state.tls_handshake_state;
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
    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        e: Box<pingora::Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<pingora::Error> {
        ctx.attempt_mut().on_proxy_error(
            peer,
            attempt_request_facts(&*session),
            e,
            client_reused,
        )
    }

    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        e: Box<pingora::Error>,
    ) -> Box<pingora::Error> {
        ctx.attempt_mut().on_connect_failure(e)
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
        ctx.attempt_mut().prepare_request_with(
            upstream_response,
            |ctx, upstream_req| {
                set_append_proxy_headers(session, ctx, upstream_req);
                close_unreusable_proxy_protocol_upstream(
                    session,
                    upstream_req,
                    ctx,
                );
                // A cache that makes its key of a part of the query asks the
                // upstream with that part, so that what is stored under a key
                // can not depend on a parameter the key leaves out.
                if let Some(cache) = &ctx.cache
                    && !cache.ask_with_key_query(upstream_req)
                {
                    return Err(new_internal_error(
                        400,
                        "the query of the request can not be sent to the upstream",
                    ));
                }
                if let Some(spec) = crate::slice::slice_spec(session) {
                    crate::slice::apply_upstream_request_headers(
                        spec,
                        upstream_req,
                    );
                }
                Ok(())
            },
        )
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
        ctx.attempt_mut().filter_request_body(
            body,
            end_of_stream,
            session.was_upgraded(),
        )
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
        // is asked with the same. `settle_and_build_cache_key` selects the
        // plain-`GET` slice key when `ctx.cache.slice_slot` is set.
        let method = session.req_header().method.as_str();
        let key = ctx.settle_and_build_cache_key(method, session.req_header());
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
        let mode = match crate::slice::slice_spec(session) {
            Some(spec) => crate::cache::ResponseCacheMode::SliceSegment {
                expected_start: spec.slice_start,
                slice_size: spec.slice_cfg.slice_size,
            },
            None => crate::cache::ResponseCacheMode::FullResponse,
        };
        let req_has_authorization = session
            .req_header()
            .headers
            .contains_key(http::header::AUTHORIZATION);
        Ok(crate::cache::evaluate_response_cacheability(
            mode,
            req_has_authorization,
            resp,
            ctx.cache.as_deref(),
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
            spec.record_header_snapshot(upstream_response, session, ctx);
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
        if ctx.state.enable_server_timing {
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
        let header_latency = match ctx.attempt_mut().evaluate_status(
            attempt_request_facts(&*session),
            upstream_response.status,
        ) {
            UpstreamStatusOutcome::Interim => return Ok(()),
            UpstreamStatusOutcome::Abort {
                header_latency,
                error,
            } => {
                record_slow_recent_event(
                    &self.name,
                    session,
                    upstream_response.status,
                    header_latency,
                    ctx,
                );
                return Err(error);
            },
            UpstreamStatusOutcome::Accept { header_latency } => header_latency,
        };
        record_slow_recent_event(
            &self.name,
            session,
            upstream_response.status,
            header_latency,
            ctx,
        );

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
        ctx: &mut Self::CTX,
    ) -> pingora::proxy::RangeType {
        if let Some(spec) = crate::slice::slice_spec(session).cloned() {
            return crate::slice::slice_range_header_filter(
                &spec, session, resp, ctx,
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
        if ctx.state.internal_subrequest
            || crate::slice::slice_spec(session).is_some()
        {
            return FailToProxy {
                error_code: classify_proxy_error(e).0,
                can_reuse_downstream: false,
            };
        }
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
mod compression_tripwire_tests {
    use super::*;
    use pretty_assertions::assert_eq;

    /// The compression module of the server is the type the compression
    /// plugin looks up: to a lookup of another type it is not there, and
    /// compression is off without a word.
    #[test]
    fn test_downstream_compression_module_is_the_plugins() {
        let server = tests::new_server();
        let mut modules = HttpModules::new();
        server.init_downstream_modules(&mut modules);
        let ctx = modules.build_ctx();
        assert_eq!(true, ctx.get::<ResponseCompression>().is_some());
    }
}

#[cfg(test)]
mod tests;
