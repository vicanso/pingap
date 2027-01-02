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

use super::Error;
use crate::backend_circuit_state::{
    BackendCircuitStates, CircuitBreakerConfig,
};
use crate::backend_stats::{BackendStats, WindowStats};
use crate::first_round::{FirstRound, FirstRoundHealthCheck};
use crate::hash_strategy::HashStrategy;
use crate::peer_tracer::UpstreamPeerTracer;
use crate::reload::{
    BackendEnabler, BackendGate, GatedHealthCheck, HealthProbeSpec,
    SharedHealthCheck,
};
use crate::slow_start::{SlowStart, SlowStartHealthCheck};
use crate::tls::{ca_group_key, new_ca, new_client_cert};
use crate::transparent_dns::{host_name, resolve_host};
use crate::{LOG_TARGET, UpstreamProvider, Upstreams};
use ahash::AHashMap;
use arc_swap::{ArcSwap, ArcSwapOption};
use bytesize::ByteSize;
use derive_more::Debug;
use futures_util::FutureExt;
use http::StatusCode;
use pingap_config::{Hashable, UpstreamConf};
use pingap_core::UpstreamInstance;
use pingap_core::{
    AddrStr, NotificationSender, ProxyProtocolConnectOptions,
    ProxyProtocolConnector, ProxyProtocolVersion, downstream_will_reuse,
    new_proxy_protocol_header, new_tcp_keepalive,
};
use pingap_discovery::{
    Discovery, StaticDiscovery, TRANSPARENT_DISCOVERY, is_consul_discovery,
    is_dns_discovery, is_docker_discovery, is_http_discovery,
    is_kubernetes_discovery, is_srv_discovery, is_static_discovery,
    new_consul_discover_backends, new_dns_discover_backends,
    new_docker_discover_backends, new_http_discover_backends,
    new_kubernetes_discover_backends, new_srv_discover_backends,
    resolve_static_backends,
};
use pingap_health::{
    HealthCheckPeer, HealthCheckSchema, new_health_check_with_peer,
};
use pingora::lb::health_check::{HealthCheck, HealthObserveCallback};
use pingora::lb::selection::{
    BackendIter, BackendSelection, Consistent, RoundRobin,
};
use pingora::lb::{Backend, Backends, HealthRegistry, LoadBalancer};
use pingora::protocols::ALPN;
use pingora::protocols::l4::ext::TcpKeepalive;
use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
use pingora::protocols::tls::CaType;
use pingora::proxy::Session;
use pingora::upstreams::peer::{
    H1UpgradePolicy, HttpPeer, HttpUpstreamRequestPolicy, Tracer,
};
use pingora::utils::tls::CertKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasher, DefaultHasher, Hash, Hasher, RandomState};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tracing::{debug, error};

mod selection;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_reload;
#[cfg(test)]
mod tests_selection;

pub use crate::health_task::{
    BackendObserveNotification, new_upstream_health_check_task,
};
pub(crate) use selection::{
    BackendAddressCache, InflightCounts, SelectionLb, set_backends_enable,
};
use selection::{
    CONSISTENT_SELECT_STEPS_PER_BACKEND, P2cTable, sticky_cookie_name,
};
pub use selection::{PeerAttempt, TcpPeer};

type Result<T, E = Error> = std::result::Result<T, E>;

const DEFAULT_MAX_H2_STREAMS: usize = 100;

fn parse_backend_addr(address: &str) -> Option<BackendAddr> {
    if let Ok(inet) = address.parse::<SocketAddr>() {
        return Some(BackendAddr::Inet(inet));
    }
    #[cfg(unix)]
    {
        let path = address.strip_prefix("unix:").unwrap_or(address);
        if let Ok(unix) = std::os::unix::net::SocketAddr::from_pathname(path) {
            return Some(BackendAddr::Unix(unix));
        }
    }
    None
}

#[derive(Debug)]
/// Represents a group of backend servers and their configuration for load balancing and connection management
pub struct Upstream {
    /// Unique identifier for this upstream group
    pub name: Arc<str>,

    /// Preformatted OpenTelemetry span name (`upstream.<name>`)
    pub span_name: Box<str>,

    /// Hash key used to detect configuration changes
    #[debug(skip)]
    current_key: ArcSwap<String>,

    /// Policy hash key (excludes `addrs` and `remark`, normalizes discovery)
    pub(crate) policy_key: String,

    /// Raw configured addresses as written in `UpstreamConf::addrs`
    #[debug(skip)]
    configured_addrs: ArcSwap<Vec<String>>,

    /// Whether this upstream uses static service discovery
    pub(crate) is_static_discovery: bool,

    /// Whether an explicit `health_check` URL was configured
    pub(crate) explicit_health_check: bool,

    /// Live-updatable static service discovery handle (when static)
    #[debug(skip)]
    pub(crate) static_discovery: Option<StaticDiscovery>,

    /// Reload health gate tracking unverified newly added or unready backends
    #[debug(skip)]
    pub(crate) gate: Arc<BackendGate>,

    /// Underlying active health check before Pingora/FirstRound/SlowStart/Gate wrapping
    #[debug(skip)]
    pub(crate) raw_hc: Option<Arc<dyn HealthCheck + Send + Sync>>,

    /// Normalized probe spec used to decide rebuild health continuity
    pub(crate) health_probe_spec: HealthProbeSpec,

    /// Whether active health checks run concurrently across backends
    pub(crate) parallel_health_check: bool,

    /// Serializes concurrent Endpoint Refresh updates on this upstream
    #[debug(skip)]
    pub(crate) update_lock: tokio::sync::Mutex<()>,

    /// Whether to use TLS for connections to backend servers
    tls: bool,

    /// Optional pre-validated HTTP `Host` header override sent to backends.
    host_header: Option<http::HeaderValue>,

    /// Matching pre-parsed URI authority for [`Self::host_header`].
    host_authority: Option<http::uri::Authority>,

    /// Server Name Indication value for TLS connections
    /// Special value "$host" means use the request's Host header
    sni: String,

    /// Load balancing strategy implementation:
    /// - RoundRobin: Distributes requests evenly
    /// - Consistent: Uses consistent hashing
    /// - Transparent: Direct passthrough
    #[debug("lb")]
    pub(crate) lb: SelectionLb,

    /// The requests in flight per backend, with `algo = "least_conn"`.
    #[debug(skip)]
    pub(crate) least_conn: Option<InflightCounts>,

    /// The cookie that keeps a client on its backend, with
    /// `algo = "sticky:<cookie>"`.
    sticky: Option<String>,

    /// Whether a request goes to a backend all the same when none of
    /// them is healthy.
    pub(crate) fail_open: bool,

    /// Whose turn it is among backends that are taken unhealthy.
    #[debug(skip)]
    fail_open_next: AtomicUsize,

    /// Maximum time to wait for establishing a connection
    connection_timeout: Option<Duration>,

    /// Maximum time for the entire connection lifecycle
    total_connection_timeout: Option<Duration>,

    /// Maximum time to wait for reading data
    read_timeout: Option<Duration>,

    /// Maximum time a connection can be idle before being closed
    idle_timeout: Option<Duration>,

    /// Maximum time to wait for writing data
    write_timeout: Option<Duration>,

    /// Whether to verify TLS certificates from backend servers
    verify_cert: Option<bool>,

    /// Application Layer Protocol Negotiation settings (H1, H2, H2H1)
    alpn: ALPN,

    /// How request headers are sanitized on the way to this upstream:
    /// pingora's standards-oriented default unless the config opts out.
    request_policy: HttpUpstreamRequestPolicy,

    /// CA bundle that replaces the system trust store when this upstream's
    /// certificate is verified; `None` keeps the system store.
    ca: Option<Arc<CaType>>,

    /// Connection-pool isolation key derived from `ca`; `0` when no CA is set.
    ca_key: u64,

    /// The certificate presented to a backend that asks its clients for
    /// one, with its key; `None` presents none.
    client_cert_key: Option<Arc<CertKey>>,

    /// HTTP/2 per-stream flow-control window advertised to this upstream;
    /// `None` keeps pingora's default.
    h2_stream_window_size: Option<u32>,

    /// HTTP/2 connection-level flow-control window advertised to this
    /// upstream; `None` keeps pingora's default.
    h2_connection_window_size: Option<u32>,

    /// Interval for sending HTTP/2 PING frames on upstream HTTP/2 connections;
    /// `None` keeps pingora's default (disabled).
    h2_ping_interval: Option<Duration>,

    /// Maximum number of concurrent HTTP/2 streams per connection.
    /// When unset, Pingora's default (1) is used.
    max_h2_streams: Option<usize>,

    /// TCP keepalive configuration for maintaining persistent connections
    tcp_keepalive: Option<TcpKeepalive>,

    /// Size of TCP receive buffer in bytes
    tcp_recv_buf: Option<usize>,

    /// Whether to enable TCP Fast Open for reduced connection latency
    tcp_fast_open: Option<bool>,

    /// The PROXY protocol header every connection to a backend starts
    /// with, in this form; `None` sends none.
    send_proxy_protocol: Option<ProxyProtocolVersion>,

    /// A transparent upstream resolves the request's host to IPv4 only,
    /// the same switch static and DNS discovery apply to their addresses.
    ipv4_only: bool,

    /// Tracer for monitoring active connections to this upstream
    pub(crate) peer_tracer: Option<UpstreamPeerTracer>,

    /// Generic tracer interface for connection monitoring
    tracer: Option<Tracer>,

    /// Counter for number of requests currently being processed by this upstream
    processing: AtomicI32,

    /// Backend stats, success and fail count
    #[debug("backend_stats")]
    pub(crate) backend_stats: Option<Arc<BackendStats>>,

    /// Circuit breaker states
    #[debug("circuit_breaker_states")]
    pub(crate) circuit_breaker_states: Option<BackendCircuitStates>,

    /// Set until the first health check round has checked a backend;
    /// during it one failed check is enough to mark a backend unhealthy.
    pub(crate) first_round: Arc<FirstRound>,

    /// Backend slow-start state, present when `slow_start` is configured.
    #[debug("slow_start")]
    pub(crate) slow_start: Option<Arc<SlowStart>>,

    /// Cached `Arc<str>` per backend socket address for zero-allocation lookup.
    #[debug(skip)]
    pub(crate) address_cache: BackendAddressCache,

    /// Cached cumulative-weight table for O(log N) independent P2C sampling.
    #[debug(skip)]
    p2c_table: ArcSwapOption<P2cTable>,

    /// Lock-free SplitMix64 state for P2C second-candidate selection.
    #[debug(skip)]
    p2c_rng: AtomicU64,
}

fn backend_addr_hash(addr: &BackendAddr) -> u64 {
    let mut hasher = DefaultHasher::new();
    addr.hash(&mut hasher);
    hasher.finish()
}

pub(crate) fn build_discovery(
    conf: &UpstreamConf,
    sender: Option<Arc<NotificationSender>>,
) -> Discovery {
    let tls = conf.sni.as_ref().is_some_and(|item| !item.is_empty());
    let mut discovery = Discovery::new(conf.addrs.clone())
        .with_ipv4_only(conf.ipv4_only.unwrap_or_default())
        .with_tls(tls)
        .with_sender(sender);
    if let Some(dns_server) = &conf.dns_server {
        discovery = discovery.with_dns_server(dns_server.clone());
    }
    if let Some(dns_domain) = &conf.dns_domain {
        discovery = discovery.with_domain(dns_domain.clone());
    }
    if let Some(dns_search) = &conf.dns_search {
        discovery = discovery.with_search(dns_search.clone());
    }
    discovery
}

fn new_static_backends(
    discovery: &Discovery,
    initial_enablement: Option<HashMap<u64, bool>>,
) -> Result<(Backends, StaticDiscovery)> {
    let upstreams =
        resolve_static_backends(discovery).map_err(|e| Error::Common {
            category: "static_discovery".to_string(),
            message: e.to_string(),
        })?;
    let live = StaticDiscovery::with_enablement(
        upstreams,
        initial_enablement.unwrap_or_default(),
    );
    let registry = Arc::new(HealthRegistry::with_equivalence(|backend| {
        backend_addr_hash(&backend.addr)
    }));
    let backends =
        Backends::new_with_health_registry(Box::new(live.clone()), registry);
    Ok((backends, live))
}

fn new_backends_with_static(
    discovery_category: &str,
    discovery: &Discovery,
    initial_enablement: Option<HashMap<u64, bool>>,
) -> Result<(Backends, Option<StaticDiscovery>)> {
    let (result, category) = match discovery_category {
        d if is_dns_discovery(d) => {
            (new_dns_discover_backends(discovery), "dns_discovery")
        },
        d if is_srv_discovery(d) => {
            (new_srv_discover_backends(discovery), "srv_discovery")
        },
        d if is_docker_discovery(d) => {
            (new_docker_discover_backends(discovery), "docker_discovery")
        },
        d if is_http_discovery(d) => {
            (new_http_discover_backends(discovery), "http_discovery")
        },
        d if is_consul_discovery(d) => {
            (new_consul_discover_backends(discovery), "consul_discovery")
        },
        d if is_kubernetes_discovery(d) => (
            new_kubernetes_discover_backends(discovery),
            "kubernetes_discovery",
        ),
        _ => {
            let (backends, live) =
                new_static_backends(discovery, initial_enablement)?;
            return Ok((backends, Some(live)));
        },
    };
    let backends = result.map_err(|e| Error::Common {
        category: category.to_string(),
        message: e.to_string(),
    })?;
    Ok((backends, None))
}

// Creates new backend servers based on discovery method (DNS/Docker/Static)
#[cfg(test)]
fn new_backends(
    discovery_category: &str,
    discovery: &Discovery,
) -> Result<Backends> {
    new_backends_with_static(discovery_category, discovery, None)
        .map(|(backends, _)| backends)
}

struct HealthCheckWrapContext {
    first_round: Arc<FirstRound>,
    slow_start: Option<Arc<SlowStart>>,
    seed_initial_warm: bool,
    gate: Arc<BackendGate>,
    enabler: Arc<BackendEnabler>,
    client_cert_key: Option<Arc<CertKey>>,
}

struct BuiltLoadBalancer {
    lb: SelectionLb,
    static_discovery: Option<StaticDiscovery>,
    raw_hc: Option<Arc<dyn HealthCheck + Send + Sync>>,
    parallel_health_check: bool,
}

fn build_wrapped_health_check<S>(
    mut lb: LoadBalancer<S>,
    name: &str,
    conf: &UpstreamConf,
    sender: Option<Arc<NotificationSender>>,
    ctx: &HealthCheckWrapContext,
) -> Result<(LoadBalancer<S>, Arc<dyn HealthCheck + Send + Sync>, bool)>
where
    S: BackendSelection + 'static,
    S::Iter: BackendIter,
{
    let mut update_frequency =
        Some(conf.update_frequency.unwrap_or(Duration::from_secs(60)));
    // Static discovery resolves nothing, so its backends are loaded right
    // here, once, and never refreshed.
    if is_static_discovery(&conf.guess_discovery()) {
        update_frequency = None;
        let static_error = |message: String| Error::Common {
            category: "static_discovery".to_string(),
            message,
        };
        lb.update()
            .now_or_never()
            .ok_or_else(|| {
                static_error("backend update did not complete".to_string())
            })?
            .map_err(|e| static_error(e.to_string()))?;
    }

    let observe: Option<HealthObserveCallback> = sender.map(|sender| {
        Box::new(BackendObserveNotification::new(name.to_string(), sender))
            as HealthObserveCallback
    });

    let (health_check_conf, hc) = new_health_check_with_peer(
        name,
        conf.health_check.as_deref().unwrap_or_default(),
        observe,
        HealthCheckPeer {
            client_cert_key: ctx.client_cert_key.clone(),
            connector: health_check_connector(conf),
        },
    )
    .map_err(|e| Error::Common {
        message: e.to_string(),
        category: "health".to_string(),
    })?;

    let raw_hc: Arc<dyn HealthCheck + Send + Sync> = Arc::from(hc);
    let mut wrapped: Box<dyn HealthCheck + Send + Sync> =
        Box::new(FirstRoundHealthCheck::new(
            Box::new(SharedHealthCheck(raw_hc.clone())),
            ctx.first_round.clone(),
        ));
    if let Some(slow_start) = &ctx.slow_start {
        wrapped = Box::new(SlowStartHealthCheck::new(
            wrapped,
            ctx.first_round.clone(),
            slow_start.clone(),
            ctx.seed_initial_warm,
        ));
    }
    wrapped = Box::new(GatedHealthCheck {
        inner: wrapped,
        gate: ctx.gate.clone(),
        enabler: ctx.enabler.clone(),
    });
    lb.parallel_health_check = health_check_conf.parallel_check;
    let parallel = lb.parallel_health_check;
    lb.set_health_check(wrapped);
    lb.update_frequency = update_frequency;
    lb.health_check_frequency = (health_check_conf.schema
        != HealthCheckSchema::None)
        .then_some(health_check_conf.check_frequency);
    Ok((lb, raw_hc, parallel))
}

fn new_round_robin_lb(
    backends: Backends,
    name: &str,
    conf: &UpstreamConf,
    sender: Option<Arc<NotificationSender>>,
    static_discovery: Option<StaticDiscovery>,
    mut ctx: HealthCheckWrapContext,
) -> Result<BuiltLoadBalancer> {
    let lb = LoadBalancer::<RoundRobin>::from_backends(backends);
    let (lb, raw_hc, parallel_health_check) =
        build_wrapped_health_check(lb, name, conf, sender, &ctx)?;
    let lb = Arc::new(lb);
    ctx.enabler.attach_round_robin(&lb);
    let _ = &mut ctx;
    Ok(BuiltLoadBalancer {
        lb: SelectionLb::RoundRobin(lb),
        static_discovery,
        raw_hc: Some(raw_hc),
        parallel_health_check,
    })
}

struct LoadBalancerBuildParams<'a> {
    first_round: &'a Arc<FirstRound>,
    slow_start: Option<Arc<SlowStart>>,
    seed_initial_warm: bool,
    client_cert_key: Option<Arc<CertKey>>,
    gate: Arc<BackendGate>,
    initial_enablement: Option<HashMap<u64, bool>>,
}

/// Creates a new load balancer instance based on the provided configuration
fn new_load_balancer(
    name: &str,
    conf: &UpstreamConf,
    sender: Option<Arc<NotificationSender>>,
    params: LoadBalancerBuildParams<'_>,
) -> Result<BuiltLoadBalancer> {
    let discovery_category = conf.guess_discovery();
    if discovery_category == TRANSPARENT_DISCOVERY {
        return Ok(BuiltLoadBalancer {
            lb: SelectionLb::Transparent,
            static_discovery: None,
            raw_hc: None,
            parallel_health_check: false,
        });
    }

    if conf.addrs.is_empty() {
        return Err(Error::Common {
            category: "new_upstream".to_string(),
            message: "upstream addrs is empty".to_string(),
        });
    }

    let discovery = build_discovery(conf, sender.clone());
    let (backends, static_discovery) = new_backends_with_static(
        &discovery_category,
        &discovery,
        params.initial_enablement,
    )?;

    let enabler = Arc::new(BackendEnabler::new(static_discovery.clone()));
    let ctx = HealthCheckWrapContext {
        first_round: params.first_round.clone(),
        slow_start: params.slow_start,
        seed_initial_warm: params.seed_initial_warm,
        gate: params.gate,
        enabler,
        client_cert_key: params.client_cert_key,
    };

    let algo = conf.algo.as_deref().unwrap_or("round_robin");
    let invalid = |message: String| Error::Common {
        category: "new_upstream".to_string(),
        message,
    };
    let mut parts = algo.splitn(3, ':');
    match parts.next().unwrap_or_default().trim() {
        algo_name @ ("" | "round_robin" | "least_conn") => {
            if algo_name == "least_conn"
                && parts.next().is_some_and(|rest| !rest.trim().is_empty())
            {
                return Err(invalid(format!(
                    "algo {algo:?} is invalid, least_conn takes no parameter"
                )));
            }
            new_round_robin_lb(
                backends,
                name,
                conf,
                sender,
                static_discovery,
                ctx,
            )
        },
        "sticky" => {
            let cookie = sticky_cookie_name(algo).unwrap_or_default();
            let valid = !cookie.is_empty()
                && cookie.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)
                });
            if !valid {
                return Err(invalid(format!(
                    "algo {algo:?} is invalid, expected sticky:<cookie name>"
                )));
            }
            new_round_robin_lb(
                backends,
                name,
                conf,
                sender,
                static_discovery,
                ctx,
            )
        },
        "hash" => {
            let hash_type = parts.next().unwrap_or_default().trim();
            let hash_key = parts.next().unwrap_or_default();
            let hash = HashStrategy::parse(hash_type, hash_key).ok_or_else(|| {
                invalid(format!(
                    "hash type {hash_type:?} of algo {algo:?} is invalid, expected ip, url, path, header, cookie or query"
                ))
            })?;
            let ctx_consistent = HealthCheckWrapContext {
                slow_start: None,
                ..ctx
            };
            let lb = LoadBalancer::<Consistent>::from_backends(backends);
            let (lb, raw_hc, parallel_health_check) =
                build_wrapped_health_check(
                    lb,
                    name,
                    conf,
                    sender,
                    &ctx_consistent,
                )?;
            let lb = Arc::new(lb);
            ctx_consistent.enabler.attach_consistent(&lb);
            Ok(BuiltLoadBalancer {
                lb: SelectionLb::Consistent { lb, hash },
                static_discovery,
                raw_hc: Some(raw_hc),
                parallel_health_check,
            })
        },
        _ => Err(invalid(format!(
            "algo {algo:?} is invalid, expected round_robin, least_conn, sticky:<cookie> or hash:<type>[:<key>]"
        ))),
    }
}

#[derive(Debug, Clone, Default)]
pub struct UpstreamStats {
    pub processing: i32,
    pub connected: Option<i32>,
    pub backend_stats: HashMap<String, WindowStats>,
    /// Circuit breaker state per backend address: 0 closed, 1 open, 2 half-open.
    pub circuit_states: HashMap<String, u8>,
    /// Time the latest backend refresh spent in service discovery; `None`
    /// before the first refresh and for transparent upstreams.
    pub discovery_duration: Option<Duration>,
    /// Time the latest backend refresh spent rebuilding the selector.
    pub selector_build_duration: Option<Duration>,
}

/// Builds the request-header policy pingora applies to every request sent
/// to this upstream. It starts from pingora's default - strip hop-by-hop
/// headers, strip and police `Connection` nominations, forward WebSocket
/// upgrades only - and flips exactly the fields the upstream config sets.
/// `h1_upgrade` names were validated by `UpstreamConf::validate`, so the
/// fallback arm is never reached with a real config.
fn new_request_policy(conf: &UpstreamConf) -> HttpUpstreamRequestPolicy {
    let mut policy = HttpUpstreamRequestPolicy::default();
    if let Some(value) = conf.strip_hop_by_hop {
        policy.strip_hop_by_hop = value;
    }
    if let Some(value) = conf.strip_connection_nominated {
        policy.strip_connection_nominated = value;
    }
    if let Some(value) = conf.reject_malformed_connection_nominations {
        policy.reject_malformed_connection_nominations = value;
    }
    if let Some(value) = &conf.h1_upgrade {
        policy.h1_upgrade = match value.to_lowercase().as_str() {
            "preserve" => H1UpgradePolicy::Preserve,
            "deny" => H1UpgradePolicy::Deny,
            _ => H1UpgradePolicy::WebSocketOnly,
        };
    }
    policy
}

/// The version of the PROXY protocol header `send_proxy_protocol` asks
/// for. The name was validated by `UpstreamConf::validate`.
fn send_proxy_protocol(conf: &UpstreamConf) -> Option<ProxyProtocolVersion> {
    conf.send_proxy_protocol
        .as_deref()
        .and_then(ProxyProtocolVersion::parse)
}

/// How a health check connects to the backends of an upstream that sends
/// a PROXY protocol header: with a header as well, one that names no
/// client (`LOCAL` in version 2, `UNKNOWN` in version 1). The backend
/// waits for a header on every connection, and takes a check that comes
/// without one for a broken client: it was never healthy.
///
/// The time a check may take to connect is the check's own to keep
/// (`total_connection_timeout`, set from its `connection_timeout`).
fn health_check_connector(
    conf: &UpstreamConf,
) -> Option<pingap_health::HealthCheckConnector> {
    let version = send_proxy_protocol(conf)?;
    Some(Arc::new(ProxyProtocolConnector::new(
        new_proxy_protocol_header(version, None),
        ProxyProtocolConnectOptions::default(),
    )))
}

/// Where the connection of `session` comes from and which address of
/// this proxy it came to. `None` for a session that is on no TCP
/// connection, which no listener of this proxy has.
///
/// The first is the peer of the connection (`$remote_addr`) and never an
/// address from `X-Forwarded-For`: on a listener that reads the PROXY
/// protocol it is the one a trusted balancer named. The second is this
/// listener's own, whatever a header that was read says.
fn client_addresses(session: &Session) -> Option<(SocketAddr, SocketAddr)> {
    let source = session.client_addr()?.as_inet()?;
    let destination = session.server_addr()?.as_inet()?;
    Some((*source, *destination))
}

/// What pingora keeps the connections of an upstream that sends a PROXY
/// protocol header apart by, next to the address and the name: the header
/// itself. A connection says once whose it is, so it is for the requests
/// of that client connection and nobody else's - handed to the next
/// request that came along, the backend took one client for another.
///
/// The number is made with a key of this process. With one that is the
/// same everywhere, whoever chooses the address in a header could look
/// for two that give the same number.
fn proxy_protocol_group_key(ca_key: u64, header: &[u8]) -> u64 {
    static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    KEY.hash_one((ca_key, header))
}

/// Narrows a configured HTTP/2 window to the `u32` pingora takes; the config
/// layer already rejects anything above RFC 9113's 2^31 - 1.
fn h2_window_size(size: Option<ByteSize>) -> Option<u32> {
    size.map(|v| u32::try_from(v.as_u64()).unwrap_or(u32::MAX))
}

/// The peer for `backend`. `HttpPeer::new` only builds an IP peer, and
/// panics on a worker when the address is a unix socket.
fn http_peer_for_backend(
    backend: &Backend,
    tls: bool,
    sni: String,
) -> Option<HttpPeer> {
    #[cfg(unix)]
    if let Some(unix) = backend.addr.as_unix() {
        let Some(path) = unix.as_pathname().and_then(|path| path.to_str())
        else {
            error!(
                target: LOG_TARGET,
                addr = %backend.addr,
                "unix backend has no path"
            );
            return None;
        };
        return match HttpPeer::new_uds(path, tls, sni) {
            Ok(peer) => Some(peer),
            Err(err) => {
                error!(
                    target: LOG_TARGET,
                    path,
                    error = %err,
                    "unix backend has no peer"
                );
                None
            },
        };
    }
    Some(HttpPeer::new(backend, tls, sni))
}

#[derive(Default)]
pub(crate) struct UpstreamBuildOptions {
    pub(crate) seed_initial_warm: bool,
    pub(crate) initial_enablement: Option<HashMap<u64, bool>>,
    pub(crate) gate_override: Option<Arc<BackendGate>>,
    pub(crate) slow_start_override: Option<Arc<SlowStart>>,
    pub(crate) backend_stats_override: Option<Arc<BackendStats>>,
    pub(crate) circuit_breaker_override: Option<BackendCircuitStates>,
    pub(crate) least_conn_override: Option<InflightCounts>,
    pub(crate) peer_tracer_override: Option<UpstreamPeerTracer>,
}

pub(crate) fn parse_failure_status_codes(
    conf: &UpstreamConf,
) -> Result<Vec<u16>> {
    conf.backend_failure_status_code
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|code| !code.is_empty())
        .map(|code| {
            code.parse::<u16>()
                .ok()
                .filter(|code| StatusCode::from_u16(*code).is_ok())
                .ok_or_else(|| Error::Common {
                    category: "new_upstream".to_string(),
                    message: format!(
                        "backend failure status code {code:?} is invalid"
                    ),
                })
        })
        .collect()
}

pub(crate) fn new_circuit_breaker_states(
    conf: &UpstreamConf,
) -> Option<BackendCircuitStates> {
    let max_consecutive = conf
        .circuit_break_max_consecutive_failures
        .unwrap_or_default();
    let max_percent =
        conf.circuit_break_max_failure_percent.unwrap_or_default();
    if max_consecutive == 0 && max_percent == 0 {
        return None;
    }
    Some(BackendCircuitStates::new(CircuitBreakerConfig {
        max_consecutive_failures: max_consecutive,
        max_failure_percent: max_percent as f64,
        min_requests_threshold: conf
            .circuit_break_min_requests_threshold
            .unwrap_or(10),
        half_open_consecutive_success_threshold: conf
            .circuit_break_half_open_consecutive_success_threshold
            .unwrap_or(5),
        open_duration: conf
            .circuit_break_open_duration
            .unwrap_or(Duration::from_secs(10)),
    }))
}

impl Upstream {
    /// Creates a new Upstream instance from the provided configuration
    ///
    /// # Arguments
    /// * `name` - Name identifier for the upstream service
    /// * `conf` - Configuration parameters for the upstream service
    ///
    /// # Returns
    /// * `Result<Self>` - New Upstream instance or error if creation fails
    pub fn new(
        name: &str,
        conf: &UpstreamConf,
        sender: Option<Arc<NotificationSender>>,
    ) -> Result<Self> {
        Self::new_with_options(
            name,
            conf,
            sender,
            UpstreamBuildOptions {
                seed_initial_warm: true,
                ..Default::default()
            },
        )
    }

    pub(crate) fn new_with_options(
        name: &str,
        conf: &UpstreamConf,
        sender: Option<Arc<NotificationSender>>,
        opts: UpstreamBuildOptions,
    ) -> Result<Self> {
        let first_round = Arc::new(FirstRound::new());
        let slow_start = opts.slow_start_override.or_else(|| {
            conf.slow_start
                .filter(|duration| !duration.is_zero())
                .map(|duration| Arc::new(SlowStart::new(duration)))
        });
        let gate = opts.gate_override.unwrap_or_default();
        // Before the checks are made: an `https` one presents it too.
        let client_cert_key = new_client_cert(conf)?;
        let built = new_load_balancer(
            name,
            conf,
            sender,
            LoadBalancerBuildParams {
                first_round: &first_round,
                slow_start: slow_start.clone(),
                seed_initial_warm: opts.seed_initial_warm,
                client_cert_key: client_cert_key.clone(),
                gate: gate.clone(),
                initial_enablement: opts.initial_enablement,
            },
        )?;
        let key = conf.hash_key();
        let policy_key = conf.policy_hash_key();
        let is_static = is_static_discovery(&conf.guess_discovery());
        let explicit_health_check =
            conf.health_check.as_deref().is_some_and(|item| {
                let trimmed = item.trim();
                !trimmed.is_empty()
                    && !trimmed.eq_ignore_ascii_case("none")
                    && !trimmed.eq_ignore_ascii_case("off")
                    && !trimmed.to_ascii_lowercase().starts_with("none://")
            });
        let sni = conf.sni.clone().unwrap_or_default();
        let tls = !sni.is_empty();
        let invalid = |message: String| Error::Common {
            category: "new_upstream".to_string(),
            message,
        };
        let (host_header, host_authority) = if let Some(raw) =
            conf.host.as_deref()
        {
            if raw.trim().is_empty()
                || raw.starts_with('$')
                || raw.contains('@')
            {
                return Err(invalid(format!(
                    "upstream host {raw:?} is invalid"
                )));
            }
            let header = http::HeaderValue::from_str(raw).map_err(|e| {
                invalid(format!("upstream host {raw:?} is invalid: {e}"))
            })?;
            let authority =
                raw.parse::<http::uri::Authority>().map_err(|e| {
                    invalid(format!("upstream host {raw:?} is invalid: {e}"))
                })?;
            if authority.as_str() != raw {
                return Err(invalid(format!(
                    "upstream host {raw:?} is invalid"
                )));
            }
            (Some(header), Some(authority))
        } else {
            (None, None)
        };

        let alpn = match conf.alpn.as_deref().map(str::to_uppercase).as_deref()
        {
            None | Some("") | Some("H1") => ALPN::H1,
            Some("H2") => ALPN::H2,
            Some("H2H1") => ALPN::H2H1,
            Some(other) => {
                return Err(invalid(format!(
                    "alpn {other:?} is invalid, expected h1, h2 or h2h1"
                )));
            },
        };

        let tcp_keepalive = new_tcp_keepalive(
            conf.tcp_idle,
            conf.tcp_interval,
            conf.tcp_probe_count,
            conf.tcp_user_timeout,
        );

        let peer_tracer = if let Some(tracer) = opts.peer_tracer_override {
            Some(tracer)
        } else if conf.enable_tracer.unwrap_or_default() {
            Some(UpstreamPeerTracer::new(name))
        } else {
            None
        };
        let failure_status_codes = parse_failure_status_codes(conf)?;
        let tracer = peer_tracer
            .as_ref()
            .map(|peer_tracer| Tracer(Box::new(peer_tracer.to_owned())));
        let circuit_breaker_states = opts
            .circuit_breaker_override
            .or_else(|| new_circuit_breaker_states(conf));
        let slow_threshold =
            conf.backend_slow_threshold.filter(|d| !d.is_zero());
        let backend_stats = if let Some(stats) = opts.backend_stats_override {
            Some(stats)
        } else if conf.enable_backend_stats.unwrap_or(
            circuit_breaker_states.is_some() || slow_threshold.is_some(),
        ) {
            Some(Arc::new(
                BackendStats::new(
                    conf.backend_stats_interval
                        .unwrap_or_else(|| Duration::from_secs(60)),
                    failure_status_codes,
                )
                .with_slow_threshold(slow_threshold),
            ))
        } else {
            None
        };
        let least_conn = if let Some(counts) = opts.least_conn_override {
            Some(counts)
        } else {
            conf.algo
                .as_deref()
                .and_then(|algo| algo.split(':').next())
                .is_some_and(|name| name.trim() == "least_conn")
                .then(InflightCounts::default)
        };

        let up = Self {
            name: name.into(),
            span_name: format!("upstream.{name}").into_boxed_str(),
            current_key: ArcSwap::from_pointee(key),
            policy_key,
            configured_addrs: ArcSwap::from_pointee(conf.addrs.clone()),
            is_static_discovery: is_static,
            explicit_health_check,
            static_discovery: built.static_discovery,
            gate,
            raw_hc: built.raw_hc,
            health_probe_spec: HealthProbeSpec::from_conf(conf),
            parallel_health_check: built.parallel_health_check,
            update_lock: tokio::sync::Mutex::new(()),
            host_header,
            host_authority,
            tls,
            sni,
            lb: built.lb,
            least_conn,
            sticky: conf
                .algo
                .as_deref()
                .and_then(sticky_cookie_name)
                .map(str::to_string),
            fail_open: conf.fail_open.unwrap_or_default(),
            fail_open_next: AtomicUsize::new(0),
            alpn,
            request_policy: new_request_policy(conf),
            ca: new_ca(conf)?,
            ca_key: ca_group_key(conf),
            client_cert_key,
            h2_stream_window_size: h2_window_size(conf.h2_stream_window_size),
            h2_connection_window_size: h2_window_size(
                conf.h2_connection_window_size,
            ),
            h2_ping_interval: conf.h2_ping_interval.filter(|d| !d.is_zero()),
            max_h2_streams: conf.max_h2_streams,
            connection_timeout: conf.connection_timeout,
            total_connection_timeout: conf.total_connection_timeout,
            read_timeout: conf.read_timeout,
            idle_timeout: conf.idle_timeout.or(Some(Duration::from_secs(60))),
            write_timeout: conf.write_timeout,
            verify_cert: conf.verify_cert,
            tcp_recv_buf: conf.tcp_recv_buf.map(|item| item.as_u64() as usize),
            tcp_keepalive,
            tcp_fast_open: conf.tcp_fast_open,
            send_proxy_protocol: send_proxy_protocol(conf),
            ipv4_only: conf.ipv4_only.unwrap_or_default(),
            peer_tracer,
            tracer,
            processing: AtomicI32::new(0),
            backend_stats,
            circuit_breaker_states,
            first_round,
            slow_start,
            address_cache: BackendAddressCache::default(),
            p2c_table: ArcSwapOption::const_empty(),
            p2c_rng: AtomicU64::new(0x9e37_79b9_7f4a_7c15),
        };
        debug!(
            target: LOG_TARGET,
            name = up.name.as_ref(),
            "new upstream: {up:?}"
        );
        Ok(up)
    }

    /// Returns the configuration hash key currently represented by this upstream.
    pub fn key(&self) -> String {
        self.current_key()
    }

    pub(crate) fn current_key(&self) -> String {
        self.current_key.load().as_ref().clone()
    }

    pub(crate) fn set_current_key(&self, key: String) {
        self.current_key.store(Arc::new(key));
    }

    pub(crate) fn configured_addrs(&self) -> Vec<String> {
        self.configured_addrs.load().as_ref().clone()
    }

    pub(crate) fn set_configured_addrs(&self, addrs: Vec<String>) {
        self.configured_addrs.store(Arc::new(addrs));
    }

    pub(crate) async fn update_lb(&self) -> pingora::Result<()> {
        self.lb.update().await
    }

    pub(crate) fn set_enable_backend(&self, backend: &Backend, enabled: bool) {
        if let Some(discovery) = &self.static_discovery {
            discovery.set_enabled(backend, enabled);
        }
        self.lb.set_enable(backend, enabled);
    }

    /// Prunes departed backends from per-backend runtime state against the
    /// currently discovered backend set.
    pub(crate) fn prune_to_current_backends(&self) {
        let Some(backends) = self.get_backends() else {
            return;
        };
        let current = backends.get_backend();
        self.prune_to_backend_set(&current);
    }

    pub(crate) fn prune_to_backend_set(&self, current: &BTreeSet<Backend>) {
        let live_addrs: HashSet<BackendAddr> =
            current.iter().map(|b| b.addr.clone()).collect();
        let live_strings: HashSet<String> =
            current.iter().map(|b| b.addr.to_string()).collect();
        self.gate.retain_addrs(&live_addrs);
        if let Some(ss) = &self.slow_start {
            ss.retain_addrs(&live_addrs);
        }
        if let Some(cb) = &self.circuit_breaker_states {
            cb.retain_addresses(&live_strings);
        }
        if let Some(stats) = &self.backend_stats {
            stats.retain_addresses(&live_strings);
        }
        if let Some(counts) = &self.least_conn {
            counts.retain_live(&live_addrs);
        }
        self.address_cache.retain_addrs(&live_addrs);
    }

    pub(crate) fn clear_p2c_cache(&self) {
        self.p2c_table.store(None);
    }

    pub(crate) fn known_backend_addrs(&self) -> HashSet<BackendAddr> {
        self.get_backends()
            .map(|backends| {
                backends
                    .get_backend()
                    .iter()
                    .map(|b| b.addr.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn known_addr_strings(&self) -> HashSet<String> {
        let mut addrs: HashSet<String> = self
            .known_backend_addrs()
            .into_iter()
            .map(|addr| addr.to_string())
            .collect();
        if let Some(cb) = &self.circuit_breaker_states {
            addrs.extend(cb.get_all_state_codes().into_keys());
        }
        addrs
    }

    /// Creates and configures a new HTTP peer for handling requests
    ///
    /// # Arguments
    /// * `session` - Current HTTP session containing request details
    /// * `client_ip` - The request's client ip, resolved and written back
    ///   when the hash strategy needs it
    /// * `count_processing` - When `true`, bump the in-flight processing
    ///   counter. Callers that retry via pingora's `upstream_peer` loop must
    ///   pass `true` only on the first attempt: each retry re-enters this
    ///   method, and counting every attempt would permanently inflate the
    ///   gauge (only one matching `completed()` runs at request end).
    ///
    /// # Returns
    /// * `Option<HttpPeer>` - Configured HTTP peer if a healthy backend is
    ///   available (for a transparent upstream: if the request's host
    ///   resolves), None otherwise
    ///
    /// This method:
    /// 1. Selects an appropriate backend using the configured load balancing strategy
    /// 2. Optionally increments the processing counter (once per request — see
    ///    `count_processing`)
    /// 3. Creates and configures an HttpPeer with the connection settings
    #[inline]
    pub async fn new_http_peer(
        &self,
        session: &Session,
        client_ip: &mut Option<AddrStr>,
        count_processing: bool,
    ) -> Option<HttpPeer> {
        self.new_http_peer_for(
            session,
            PeerAttempt {
                client_ip,
                count_processing,
                failed: &[],
                inflight: None,
                sticky_cookie: None,
                location: None,
            },
        )
        .await
    }

    /// [`Self::new_http_peer`] for a request that says what it has been
    /// through: the backends that have failed it are passed over while
    /// there is another, and the request is counted as one in flight on
    /// the backend it gets, where the upstream chooses by that.
    #[inline]
    pub async fn new_http_peer_for(
        &self,
        session: &Session,
        attempt: PeerAttempt<'_>,
    ) -> Option<HttpPeer> {
        let PeerAttempt {
            client_ip,
            count_processing,
            failed,
            inflight,
            sticky_cookie,
            location,
        } = attempt;
        // Before a backend is picked: there is none to pick for a request
        // that has no name to ask it for.
        let sni = match &self.lb {
            SelectionLb::Transparent => String::new(),
            _ => self.sni_for(session)?,
        };
        let mut counted = None;
        let mut cookie = None;
        let mut p = match &self.lb {
            // For round-robin, use empty key since selection is sequential
            SelectionLb::RoundRobin(lb) => {
                let backend = if let Some(counts) = &self.least_conn {
                    let (backend, count) =
                        self.select_least_conn(lb, counts, failed)?;
                    counted = Some(count);
                    backend
                } else if let Some(name) = &self.sticky {
                    let (backend, set) =
                        self.select_sticky(lb, name, session, failed)?;
                    cookie = set;
                    backend
                } else {
                    // One more than there are backends: the first
                    // candidate comes from the weighted list and may show
                    // up again among the following ones, which walk every
                    // backend in turn.
                    self.select_backend(
                        lb,
                        b"",
                        |count| count + 1,
                        failed,
                        false,
                    )?
                };
                http_peer_for_backend(&backend, self.tls, sni)?
            },
            // For consistent hashing, generate hash value from request details
            SelectionLb::Consistent { lb, hash } => {
                let value = hash.get_value(session, client_ip);
                // The candidates are the points that follow the key on the
                // hash ring, and a backend owns many of them: the same few
                // backends come up again and again, so it takes far more
                // steps than backends to have looked at them all.
                let backend = self.select_backend(
                    lb,
                    value.as_bytes(),
                    |count| {
                        (count * CONSISTENT_SELECT_STEPS_PER_BACKEND)
                            .clamp(64, 1024)
                    },
                    failed,
                    true,
                )?;
                http_peer_for_backend(&backend, self.tls, sni)?
            },
            // In transparent mode, use the request's host header
            SelectionLb::Transparent => {
                self.new_transparent_peer(session).await?
            },
        };

        // Count only after a peer was actually produced, and only when the
        // caller says this is the request's first attempt.
        if count_processing {
            self.processing.fetch_add(1, Ordering::Relaxed);
        }
        // On its backend the request is counted for each attempt: the
        // one before is released by what takes its place.
        if let Some(inflight) = inflight {
            *inflight = counted.map(pingap_core::InflightGuard::new);
        }
        // And the cookie of this attempt takes the place of the one of
        // an attempt that failed.
        if let Some(sticky_cookie) = sticky_cookie {
            *sticky_cookie = cookie;
        }
        // Set various timeout values
        p.options.connection_timeout = self.connection_timeout;
        p.options.total_connection_timeout = self.total_connection_timeout;
        p.options.read_timeout = self.read_timeout;
        p.options.idle_timeout = self.idle_timeout;
        p.options.write_timeout = self.write_timeout;
        // Configure TLS certificate verification if specified
        if let Some(verify_cert) = self.verify_cert {
            p.options.verify_cert = verify_cert;
        }
        // Set protocol negotiation settings
        p.options.alpn = self.alpn.clone();
        // Hop-by-hop / Connection / Upgrade handling for this upstream
        p.options.http_upstream_request_policy = self.request_policy;
        // Private CA bundle for verifying this upstream's certificate
        p.options.ca = self.ca.clone();
        p.group_key = self.ca_key;
        // What this side shows of itself, where the backend asks. A part
        // of what pingora keeps connections apart by.
        p.client_cert_key.clone_from(&self.client_cert_key);
        // HTTP/2 flow-control windows and PING keep-alive advertised to this upstream
        p.options.h2_stream_window_size = self.h2_stream_window_size;
        p.options.h2_connection_window_size = self.h2_connection_window_size;
        p.options.h2_ping_interval = self.h2_ping_interval;
        // Default to 100 concurrent HTTP/2 streams per connection instead
        // of Pingora's default of 1 so H2/H2H1 upstreams multiplex out of
        // the box; an explicit `max_h2_streams = 1` restores single-stream.
        p.options.max_h2_streams =
            self.max_h2_streams.unwrap_or(DEFAULT_MAX_H2_STREAMS);
        // Configure TCP-specific options
        p.options.tcp_keepalive.clone_from(&self.tcp_keepalive);
        p.options.tcp_recv_buf = self.tcp_recv_buf;
        if let Some(tcp_fast_open) = self.tcp_fast_open {
            p.options.tcp_fast_open = tcp_fast_open;
        }
        // Set connection tracing if enabled
        p.options.tracer.clone_from(&self.tracer);
        // What the location waits for the upstream, where it says so.
        if let Some(location) = location {
            location.apply_timeouts(&mut p.options);
        }
        // Last: the connector takes the options as they are by now.
        if let Some(version) = self.send_proxy_protocol {
            self.send_proxy_protocol_to(
                &mut p,
                version,
                client_addresses(session),
                downstream_will_reuse(session),
            );
        }
        Some(p)
    }

    /// Has the connection `peer` is for start with a PROXY protocol
    /// header for the client at `addresses`.
    ///
    /// pingora's own connector is replaced by one that writes the header,
    /// and that one is given the address of the backend alone: what the
    /// peer says by now about the socket and about the time to connect
    /// goes with it, and what is set on the peer later does not reach it.
    /// The keepalive, the tracer and the rest pingora applies to the
    /// connection it gets back, whoever made it.
    ///
    /// When `addresses` names a specific client connection and that client
    /// connection will close after this request (`!downstream_reusable`),
    /// `idle_timeout` is set to zero so an upstream connection pinned to a
    /// one-off ephemeral port expires immediately instead of occupying
    /// Pingora's shared keepalive pool.
    fn send_proxy_protocol_to(
        &self,
        peer: &mut HttpPeer,
        version: ProxyProtocolVersion,
        addresses: Option<(SocketAddr, SocketAddr)>,
        downstream_reusable: bool,
    ) {
        let header = new_proxy_protocol_header(version, addresses);
        peer.group_key = proxy_protocol_group_key(self.ca_key, &header);
        if addresses.is_some() && !downstream_reusable {
            peer.options.idle_timeout = Some(Duration::ZERO);
        }
        peer.options.custom_l4 = Some(Arc::new(ProxyProtocolConnector::new(
            header,
            ProxyProtocolConnectOptions {
                connection_timeout: peer.options.connection_timeout,
                tcp_recv_buf: peer.options.tcp_recv_buf,
                tcp_fast_open: peer.options.tcp_fast_open,
            },
        )));
    }

    /// The name a connection for this request asks the backend for: the
    /// configured `sni`, or with `sni = "$host"` the host the client
    /// asked this proxy for.
    ///
    /// `$host` was only read by a transparent upstream. Anywhere else the
    /// text itself was sent as the name, which no backend has a
    /// certificate for.
    ///
    /// `None` when `$host` has no name to give: a request without a
    /// `Host`, or with an address for one. pingora takes a peer without
    /// a name for one whose certificate is not to be checked at all (the
    /// OpenSSL backend), so such a request is refused, as a transparent
    /// upstream refuses one, and not sent on over a connection that
    /// would take any certificate.
    #[inline]
    fn sni_for(&self, session: &Session) -> Option<String> {
        if !self.tls {
            return Some(String::new());
        }
        if self.sni != "$host" {
            return Some(self.sni.clone());
        }
        let host = pingap_core::get_host(session.req_header())?;
        if host.is_empty()
            || host.starts_with('[')
            || host.parse::<std::net::IpAddr>().is_ok()
        {
            return None;
        }
        // In lower case: the name is a part of what connections are kept
        // apart by, and `Example.com` is `example.com`.
        Some(host.to_ascii_lowercase())
    }

    /// The peer of a transparent upstream: the request's `Host`, resolved
    /// here. pingora's `HttpPeer::new` would resolve a name itself, with a
    /// blocking lookup on the worker thread and a panic when it fails -
    /// on a header any client can send. An IP literal needs no lookup; a
    /// name goes through tokio's resolver, and one that does not resolve
    /// is `None`, a 503 for this request.
    async fn new_transparent_peer(
        &self,
        session: &Session,
    ) -> Option<HttpPeer> {
        let req_header = session.req_header();
        // The authority as the client sent it, port included: `:authority`
        // for HTTP/2, the `Host` header for HTTP/1. `get_host` strips the
        // port, which is right for routing but sent `Host: backend:8080`
        // to port 80 here.
        let host = req_header
            .uri
            .authority()
            .map(|authority| authority.as_str())
            .or_else(|| {
                req_header
                    .headers
                    .get(http::header::HOST)
                    .and_then(|value| value.to_str().ok())
            })
            .filter(|host| !host.is_empty())?;
        // use default port for transparent http/https
        let port = if self.tls { 443 } else { 80 };
        let addr = resolve_host(host, port, self.ipv4_only).await?;
        // Set SNI: either use host header ($host) or configured value
        let sni = if self.sni == "$host" {
            host_name(host).to_string()
        } else {
            self.sni.clone()
        };
        Some(HttpPeer::new(addr, self.tls, sni))
    }

    /// Returns the backends of the upstream
    ///
    /// # Returns
    /// * `Option<&Backends>` - The backends of the upstream if available, None otherwise
    #[inline]
    pub fn get_backends(&self) -> Option<&Backends> {
        match &self.lb {
            SelectionLb::RoundRobin(lb) => Some(lb.backends()),
            SelectionLb::Consistent { lb, .. } => Some(lb.backends()),
            SelectionLb::Transparent => None,
        }
    }

    pub async fn run_health_check(&self) -> Result<()> {
        self.lb.update().await.map_err(|e| Error::Common {
            category: "run_health_check".to_string(),
            message: e.to_string(),
        })?;
        self.prune_to_current_backends();
        self.check_backends().await;

        Ok(())
    }

    /// Runs one health check round over the current backends. The first
    /// round that checks a backend is decisive (see [`FirstRound`]): this
    /// is what makes the round run before a new upstream is switched in
    /// keep a dead backend out, whatever `failure` is set to.
    pub(crate) async fn check_backends(&self) {
        self.lb.run_health_check().await;
        self.first_round.finish();
    }
    pub fn is_transparent(&self) -> bool {
        matches!(self.lb, SelectionLb::Transparent)
    }

    /// Number of currently known backends for this upstream.
    pub fn backend_count(&self) -> usize {
        self.get_backends()
            .map_or(0, |backends| backends.get_backend().len())
    }

    pub fn connected(&self) -> Option<i32> {
        self.peer_tracer.as_ref().map(|tracer| tracer.connected())
    }

    pub fn stats(&self) -> UpstreamStats {
        let Some(backends) = self.get_backends() else {
            return UpstreamStats::default();
        };
        let backend_stats = self
            .backend_stats
            .as_ref()
            .map(|backend_stats| backend_stats.get_all_stats(backends))
            .unwrap_or_default();
        // Prefer states for backends that are currently in the pool; fall
        // back to the full circuit map so open breakers still show up after
        // a backend is temporarily removed by health checks.
        let mut circuit_states = self
            .circuit_breaker_states
            .as_ref()
            .map(|states| states.get_all_state_codes())
            .unwrap_or_default();
        if let Some(states) = &self.circuit_breaker_states {
            for backend in backends.get_backend().iter() {
                let addr = backend.addr.to_string();
                circuit_states
                    .entry(addr.clone())
                    .or_insert_with(|| states.get_state_code(&addr));
            }
        }
        let update_timing = self.lb.last_update_timing();
        UpstreamStats {
            processing: self.processing.load(Ordering::Relaxed),
            connected: self
                .peer_tracer
                .as_ref()
                .map(|tracer| tracer.connected()),
            backend_stats,
            circuit_states,
            discovery_duration: update_timing.map(|t| t.discovery_duration),
            selector_build_duration: update_timing.map(|t| t.build_duration),
        }
    }
}

impl UpstreamInstance for Upstream {
    /// Decrements the in-flight processing counter and returns the remaining
    /// count *after* this request has been released.
    ///
    /// # Returns
    /// * `i32` - Concurrent requests still processing on this upstream
    fn completed(&self) -> i32 {
        // `fetch_sub` returns the previous value; subtract 1 for the new one.
        self.processing.fetch_sub(1, Ordering::Relaxed) - 1
    }
    fn sends_proxy_protocol(&self) -> bool {
        self.send_proxy_protocol.is_some()
    }
    fn host_header(&self) -> Option<&http::HeaderValue> {
        self.host_header.as_ref()
    }
    fn host_authority(&self) -> Option<&http::uri::Authority> {
        self.host_authority.as_ref()
    }
    fn span_name(&self) -> &str {
        &self.span_name
    }
    fn on_transport_failure(&self, address: &str) {
        let Some(backend_stats) = &self.backend_stats else {
            return;
        };
        debug!(target: LOG_TARGET, address, "on_transport_failure");
        backend_stats.on_transport_failure(address);
        if let Some(circuit_breaker_states) = &self.circuit_breaker_states {
            circuit_breaker_states.update_state_after_request(
                address,
                true,
                backend_stats,
            );
        }
    }
    fn on_response(&self, address: &str, status: StatusCode) {
        self.on_response_with_latency(address, status, None);
    }
    fn on_response_with_latency(
        &self,
        address: &str,
        status: StatusCode,
        header_latency: Option<Duration>,
    ) {
        let Some(backend_stats) = &self.backend_stats else {
            return;
        };
        debug!(
            target: LOG_TARGET,
            address,
            status = status.to_string(),
            header_latency = ?header_latency,
            "on_response"
        );
        let is_request_failure = backend_stats.on_response_with_latency(
            address,
            status,
            header_latency,
        );
        if let Some(circuit_breaker_states) = &self.circuit_breaker_states {
            let prev_state = self
                .slow_start
                .as_ref()
                .map(|_| circuit_breaker_states.get_state_code(address));
            circuit_breaker_states.update_state_after_request(
                address,
                is_request_failure,
                backend_stats,
            );
            if let (Some(slow_start), Some(prev)) =
                (&self.slow_start, prev_state)
                && prev != 0
                && circuit_breaker_states.get_state_code(address) == 0
                && let Some(addr) = parse_backend_addr(address)
            {
                slow_start.note_recovered(&addr);
            }
        }
    }
    fn slow_threshold(&self) -> Option<Duration> {
        self.backend_stats
            .as_ref()
            .and_then(|stats| stats.slow_threshold())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamHealthyStatus {
    pub healthy: u32,
    pub total: u32,
    pub unhealthy_backends: Vec<String>,
}

pub fn new_ahash_upstreams(
    upstream_configs: &HashMap<String, UpstreamConf>,
    upstream_provider: Arc<dyn UpstreamProvider>,
    sender: Option<Arc<NotificationSender>>,
) -> Result<(Upstreams, Vec<String>)> {
    let mut upstreams = AHashMap::new();
    let mut updated_upstreams = vec![];
    for (name, conf) in upstream_configs.iter() {
        let key = conf.hash_key();
        if let Some(found) = upstream_provider.get(name) {
            // not modified
            if found.current_key() == key {
                upstreams.insert(name.to_string(), found);
                continue;
            }
        }
        let up = Arc::new(Upstream::new(name, conf, sender.clone())?);
        upstreams.insert(name.to_string(), up);
        updated_upstreams.push(name.to_string());
    }
    Ok((upstreams, updated_upstreams))
}
