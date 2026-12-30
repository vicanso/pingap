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
use crate::{LOG_TARGET, UpstreamProvider, Upstreams};
use ahash::AHashMap;
use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use bytesize::ByteSize;
use dashmap::mapref::entry::Entry;
use dashmap::{DashMap, DashSet};
use derive_more::Debug;
use futures_util::FutureExt;
use http::StatusCode;
use pingap_config::{Hashable, UpstreamConf};
use pingap_core::InflightGuard;
use pingap_core::LocationInstance;
use pingap_core::UpstreamInstance;
use pingap_core::{
    AddrStr, BackgroundTask, BackgroundTaskService, Error as ServiceError,
    ProxyProtocolConnectOptions, ProxyProtocolConnector, ProxyProtocolVersion,
    downstream_will_reuse, new_proxy_protocol_header, new_tcp_keepalive,
    now_ms,
};
use pingap_core::{NotificationData, NotificationLevel, NotificationSender};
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
use pingora::lb::health_check::{
    HealthCheck, HealthObserve, HealthObserveCallback,
};
use pingora::lb::selection::{
    BackendIter, BackendSelection, Consistent, RoundRobin,
};
use pingora::lb::{
    Backend, Backends, HealthRegistry, LoadBalancer, UpdateTimings,
};
use pingora::protocols::ALPN;
use pingora::protocols::l4::ext::TcpKeepalive;
use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
use pingora::protocols::tls::CaType;
use pingora::proxy::Session;
#[cfg(feature = "openssl")]
use pingora::tls::x509::X509;
use pingora::upstreams::peer::{
    H1UpgradePolicy, HttpPeer, HttpUpstreamRequestPolicy, Tracer,
};
use pingora::utils::tls::CertKey;
#[cfg(feature = "tls-rustls")]
use pingora::utils::tls::{WrappedX509, parse_x509};
#[cfg(feature = "tls-rustls")]
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasher, DefaultHasher, Hash, Hasher, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tracing::{debug, error};

type Result<T, E = Error> = std::result::Result<T, E>;

const DEFAULT_MAX_H2_STREAMS: usize = 100;

pub struct BackendObserveNotification {
    name: String,
    sender: Arc<NotificationSender>,
}

impl BackendObserveNotification {
    pub fn new(name: String, sender: Arc<NotificationSender>) -> Self {
        Self { name, sender }
    }
}

#[async_trait]
impl HealthObserve for BackendObserveNotification {
    async fn observe(&self, backend: &Backend, healthy: bool) {
        let addr = backend.addr.to_string();
        let template = format!("upstream {}({addr}) becomes ", self.name);
        let info = if healthy {
            (NotificationLevel::Info, format!("{template}healthy"))
        } else {
            (NotificationLevel::Error, format!("{template}unhealthy"))
        };

        self.sender
            .notify(NotificationData {
                category: "backend_status".to_string(),
                level: info.0,
                title: "Upstream backend status changed".to_string(),
                message: info.1,
            })
            .await;
    }
}

// SelectionLb represents different load balancing strategies:
// - RoundRobin: Distributes requests evenly across backends
// - Consistent: Uses consistent hashing to map requests to backends
// - Transparent: Passes requests through without load balancing
/// How many candidates a backend selection looks at before it reads the
/// size of the backend set, see `Upstream::select_backend`.
const FAST_SELECT_STEPS: usize = 4;
/// Candidates per backend that a consistent-hash selection may look at.
const CONSISTENT_SELECT_STEPS_PER_BACKEND: usize = 16;
/// Above this backend count, `least_conn` uses O(1) weighted Power of Two
/// Choices (P2C) on the normal healthy path instead of scanning all backends.
const P2C_BACKEND_THRESHOLD: usize = 32;

const SLOW_START_FULL_BPS: u64 = 10_000;
const SLOW_START_MIN_BPS: u64 = 1_000;
const SLOW_START_RANGE_BPS: u64 = SLOW_START_FULL_BPS - SLOW_START_MIN_BPS;

#[derive(Debug)]
struct SlowStartBackend {
    was_down: AtomicBool,
    /// `0` = warm; non-zero = `offset_ms.max(1)` from `SlowStart::epoch`.
    recovered_at_ms: AtomicU64,
    seq: AtomicU64,
}

impl SlowStartBackend {
    fn warm() -> Self {
        Self {
            was_down: AtomicBool::new(false),
            recovered_at_ms: AtomicU64::new(0),
            seq: AtomicU64::new(0),
        }
    }

    fn down() -> Self {
        Self {
            was_down: AtomicBool::new(true),
            recovered_at_ms: AtomicU64::new(0),
            seq: AtomicU64::new(0),
        }
    }

    fn warming(recovered_at_ms: u64) -> Self {
        Self {
            was_down: AtomicBool::new(false),
            recovered_at_ms: AtomicU64::new(recovered_at_ms),
            seq: AtomicU64::new(0),
        }
    }
}

#[derive(Debug)]
pub(crate) struct SlowStart {
    duration_ms: u64,
    epoch: Instant,
    states: DashMap<BackendAddr, Arc<SlowStartBackend>>,
}

impl SlowStart {
    pub(crate) fn new(duration: Duration) -> Self {
        let duration_ms = u64::try_from(duration.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        Self {
            duration_ms,
            epoch: Instant::now(),
            states: DashMap::new(),
        }
    }

    pub(crate) fn clone_with_duration(
        &self,
        duration: Duration,
        allowed_addrs: &HashSet<BackendAddr>,
    ) -> Self {
        let duration_ms = u64::try_from(duration.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let states = DashMap::new();
        for entry in &self.states {
            if !allowed_addrs.contains(entry.key()) {
                continue;
            }
            let copied = SlowStartBackend {
                was_down: AtomicBool::new(
                    entry.was_down.load(Ordering::Acquire),
                ),
                recovered_at_ms: AtomicU64::new(
                    entry.recovered_at_ms.load(Ordering::Acquire),
                ),
                seq: AtomicU64::new(entry.seq.load(Ordering::Relaxed)),
            };
            states.insert(entry.key().clone(), Arc::new(copied));
        }
        Self {
            duration_ms,
            epoch: self.epoch,
            states,
        }
    }

    pub(crate) fn retain_addrs(&self, live_addrs: &HashSet<BackendAddr>) {
        self.states.retain(|addr, _| live_addrs.contains(addr));
    }

    #[inline]
    fn now_offset_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    #[inline]
    fn ramp_bps_for_state(
        state: &SlowStartBackend,
        duration_ms: u64,
        epoch: &Instant,
    ) -> u64 {
        let recovered_at = state.recovered_at_ms.load(Ordering::Relaxed);
        if recovered_at == 0 {
            return SLOW_START_FULL_BPS;
        }
        let now_ms =
            u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        let elapsed_ms = now_ms.saturating_sub(recovered_at);
        if elapsed_ms >= duration_ms {
            let _ = state.recovered_at_ms.compare_exchange(
                recovered_at,
                0,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            return SLOW_START_FULL_BPS;
        }
        SLOW_START_MIN_BPS
            + (u128::from(SLOW_START_RANGE_BPS) * u128::from(elapsed_ms)
                / u128::from(duration_ms)) as u64
    }

    #[inline]
    fn ramp_bps(&self, addr: &BackendAddr) -> u64 {
        let Some(state) = self.states.get(addr) else {
            return SLOW_START_FULL_BPS;
        };
        Self::ramp_bps_for_state(&state, self.duration_ms, &self.epoch)
    }

    #[inline]
    fn allow_admission(&self, addr: &BackendAddr) -> bool {
        let Some(state) = self.states.get(addr) else {
            return true;
        };
        let bps =
            Self::ramp_bps_for_state(&state, self.duration_ms, &self.epoch);
        if bps >= SLOW_START_FULL_BPS {
            return true;
        }
        let s = state.seq.fetch_add(1, Ordering::Relaxed);
        let cur =
            u128::from(s) * u128::from(bps) / u128::from(SLOW_START_FULL_BPS);
        let next = (u128::from(s) + 1) * u128::from(bps)
            / u128::from(SLOW_START_FULL_BPS);
        next > cur
    }

    pub(crate) fn record_initial_healthy(&self, addr: &BackendAddr) {
        if let Some(state) = self.states.get(addr) {
            state.was_down.store(false, Ordering::Release);
            state.recovered_at_ms.store(0, Ordering::Release);
            return;
        }
        self.states
            .entry(addr.clone())
            .and_modify(|state| {
                state.was_down.store(false, Ordering::Release);
                state.recovered_at_ms.store(0, Ordering::Release);
            })
            .or_insert_with(|| Arc::new(SlowStartBackend::warm()));
    }

    pub(crate) fn mark_down(&self, addr: &BackendAddr) {
        if let Some(state) = self.states.get(addr) {
            state.was_down.store(true, Ordering::Release);
            state.recovered_at_ms.store(0, Ordering::Release);
            return;
        }
        self.states
            .entry(addr.clone())
            .and_modify(|state| {
                state.was_down.store(true, Ordering::Release);
                state.recovered_at_ms.store(0, Ordering::Release);
            })
            .or_insert_with(|| Arc::new(SlowStartBackend::down()));
    }

    fn on_check_pass(&self, addr: &BackendAddr) {
        if let Some(state) = self.states.get(addr) {
            if state.was_down.swap(false, Ordering::AcqRel) {
                state
                    .recovered_at_ms
                    .store(self.now_offset_ms().max(1), Ordering::Release);
            }
            return;
        }
        let start = self.now_offset_ms().max(1);
        match self.states.entry(addr.clone()) {
            Entry::Occupied(entry) => {
                if entry.get().was_down.swap(false, Ordering::AcqRel) {
                    entry.get().recovered_at_ms.store(start, Ordering::Release);
                }
            },
            Entry::Vacant(entry) => {
                entry.insert(Arc::new(SlowStartBackend::warming(start)));
            },
        }
    }

    pub(crate) fn note_recovered(&self, addr: &BackendAddr) {
        let start = self.now_offset_ms().max(1);
        if let Some(state) = self.states.get(addr) {
            state.was_down.store(false, Ordering::Release);
            state.recovered_at_ms.store(start, Ordering::Release);
            return;
        }
        self.states
            .entry(addr.clone())
            .and_modify(|state| {
                state.was_down.store(false, Ordering::Release);
                state.recovered_at_ms.store(start, Ordering::Release);
            })
            .or_insert_with(|| Arc::new(SlowStartBackend::warming(start)));
    }
}

struct SlowStartHealthCheck {
    inner: Box<dyn pingora::lb::health_check::HealthCheck + Send + Sync>,
    first_round: Arc<FirstRound>,
    slow_start: Arc<SlowStart>,
    seed_initial_warm: bool,
}

#[async_trait]
impl pingora::lb::health_check::HealthCheck for SlowStartHealthCheck {
    async fn check(&self, target: &Backend) -> pingora::Result<()> {
        let is_first_round = self.first_round.is_active();
        let result = self.inner.check(target).await;
        match (is_first_round, self.seed_initial_warm, result.is_ok()) {
            (true, true, true) => {
                self.slow_start.record_initial_healthy(&target.addr)
            },
            (true, false, true) | (false, _, true) => {
                self.slow_start.on_check_pass(&target.addr)
            },
            (_, _, false) => self.slow_start.mark_down(&target.addr),
        }
        result
    }

    async fn health_status_change(&self, target: &Backend, healthy: bool) {
        if !healthy {
            self.slow_start.mark_down(&target.addr);
        } else if !self.first_round.is_active() {
            self.slow_start.note_recovered(&target.addr);
        }
        self.inner.health_status_change(target, healthy).await;
    }

    fn backend_summary(&self, target: &Backend) -> String {
        self.inner.backend_summary(target)
    }

    fn health_threshold(&self, success: bool) -> usize {
        self.inner.health_threshold(success)
    }
}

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

#[inline]
fn weighted_load(
    counts: &InflightCounts,
    backend: &Backend,
    slow_start: Option<&SlowStart>,
) -> (u64, u64) {
    let bps =
        slow_start.map_or(SLOW_START_FULL_BPS, |ss| ss.ramp_bps(&backend.addr));
    (
        u64::from(counts.load(backend)),
        (backend.weight.max(1) as u64 * bps).max(1),
    )
}

#[inline]
fn is_less_loaded(a: (u64, u64), b: (u64, u64)) -> bool {
    u128::from(a.0) * u128::from(b.1) < u128::from(b.0) * u128::from(a.1)
}

/// The requests in flight on each backend of an upstream that chooses
/// by them (`algo = "least_conn"`).
#[derive(Default)]
pub(crate) struct InflightCounts {
    counts: DashMap<BackendAddr, Arc<AtomicU32>>,
}

impl InflightCounts {
    pub(crate) fn clone_for_addrs(
        &self,
        allowed: Option<&HashSet<BackendAddr>>,
    ) -> Self {
        let counts = DashMap::new();
        for entry in &self.counts {
            if allowed.is_some_and(|set| !set.contains(entry.key())) {
                continue;
            }
            counts.insert(entry.key().clone(), entry.value().clone());
        }
        Self { counts }
    }

    pub(crate) fn retain_live(&self, live_addrs: &HashSet<BackendAddr>) {
        self.counts.retain(|addr, count| {
            live_addrs.contains(addr) || count.load(Ordering::Relaxed) > 0
        });
    }

    fn load(&self, backend: &Backend) -> u32 {
        self.counts
            .get(&backend.addr)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }

    /// The count of `backend`, to count a request in. What is kept of
    /// backends that are gone is dropped when it has become most of what
    /// is kept.
    fn of(&self, backend: &Backend, set: &BTreeSet<Backend>) -> Arc<AtomicU32> {
        if let Some(count) = self.counts.get(&backend.addr) {
            return count.clone();
        }
        if self.counts.len() > set.len() * 2 + 16 {
            self.counts.retain(|addr, _| {
                set.iter().any(|backend| &backend.addr == addr)
            });
        }
        self.counts.entry(backend.addr.clone()).or_default().clone()
    }
}

const MAX_CACHED_BACKEND_ADDRESSES: usize = 2048;

/// Cached `Arc<str>` representations of backend addresses so per-request peer
/// bookkeeping, access logs, and OpenTelemetry attributes avoid formatting
/// `peer.address().to_string()` on every request.
#[derive(Default)]
pub(crate) struct BackendAddressCache {
    addrs: DashMap<BackendAddr, Arc<str>>,
}

impl BackendAddressCache {
    pub(crate) fn retain_addrs(&self, live_addrs: &HashSet<BackendAddr>) {
        self.addrs.retain(|addr, _| live_addrs.contains(addr));
    }

    #[inline]
    fn of(&self, addr: &BackendAddr) -> Arc<str> {
        if let Some(cached) = self.addrs.get(addr) {
            return cached.clone();
        }
        let formatted: Arc<str> = Arc::from(addr.to_string());
        if self.addrs.len() >= MAX_CACHED_BACKEND_ADDRESSES {
            self.addrs.clear();
        }
        self.addrs.insert(addr.clone(), formatted.clone());
        formatted
    }
}

/// Selected backend target and L4 transport options for a Layer 4 stream
/// connection.
#[derive(Debug)]
pub struct TcpPeer {
    pub addr: BackendAddr,
    pub addr_str: Arc<str>,
    pub connection_timeout: Option<Duration>,
    pub tcp_keepalive: Option<TcpKeepalive>,
    pub tcp_recv_buf: Option<usize>,
    pub tcp_fast_open: Option<bool>,
    pub send_proxy_protocol: Option<ProxyProtocolVersion>,
    #[debug(skip)]
    pub inflight: Option<InflightGuard>,
}

/// What a request has been through before it asks for a backend, and
/// where what the upstream gives it for this attempt is put.
pub struct PeerAttempt<'a> {
    /// The request's client ip, resolved and written back when the hash
    /// strategy needs it.
    pub client_ip: &'a mut Option<AddrStr>,
    /// Whether the request is counted as one the upstream is processing:
    /// `true` on its first attempt only, see [`Upstream::new_http_peer`].
    pub count_processing: bool,
    /// The backends that have failed this request already: another one
    /// is chosen where there is one.
    pub failed: &'a [String],
    /// Takes the request as one in flight on the backend that is chosen,
    /// for an upstream that chooses by that. What was there, of the
    /// attempt before, is released.
    pub inflight: Option<&'a mut Option<InflightGuard>>,
    /// Takes the cookie (`name=value`) that keeps the client on the
    /// backend it is given, for an upstream that does so
    /// (`sticky:<cookie>`): `None` when the client has it already.
    pub sticky_cookie: Option<&'a mut Option<String>>,
    /// The location the request is served by, which may set timeouts of
    /// its own in place of the upstream's.
    ///
    /// They are set here and not on the peer that is handed back: an
    /// upstream that connects in a way of its own (`send_proxy_protocol`)
    /// gives the time to connect to its connector, and pingora does not
    /// read it from the peer again. Set afterwards, the timeout of the
    /// location was not the one such a connection went by.
    pub location: Option<&'a dyn LocationInstance>,
}

/// The name of the cookie of `algo = "sticky:<cookie>"`: all that follows
/// the first colon. `None` for any other algorithm.
fn sticky_cookie_name(algo: &str) -> Option<&str> {
    let (name, cookie) = algo.split_once(':')?;
    (name.trim() == "sticky").then(|| cookie.trim())
}

/// What a `sticky` upstream tells its backends apart by, in the cookie it
/// gives the client: a number made of the address, the same in every
/// process and every version that serves the upstream, and not the
/// address itself.
fn backend_id(backend: &Backend) -> u64 {
    // FNV-1a over the address as it is written, without making a string
    // of it: this is asked of every backend for every request that has
    // the cookie.
    struct Fnv(u64);
    impl std::fmt::Write for Fnv {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            for byte in text.bytes() {
                self.0 ^= u64::from(byte);
                self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
            }
            Ok(())
        }
    }
    let mut hash = Fnv(0xcbf2_9ce4_8422_2325);
    let _ =
        std::fmt::Write::write_fmt(&mut hash, format_args!("{}", backend.addr));
    hash.0
}

pub(crate) fn set_backends_enable(
    backends: &Backends,
    backend: &Backend,
    enabled: bool,
) {
    let mut matched = false;
    for current in backends.get_backend().iter() {
        if current.addr == backend.addr {
            backends.set_enable(current, enabled);
            matched = true;
        }
    }
    if !matched {
        backends.set_enable(backend, enabled);
    }
}

pub(crate) enum SelectionLb {
    RoundRobin(Arc<LoadBalancer<RoundRobin>>),
    Consistent {
        lb: Arc<LoadBalancer<Consistent>>,
        hash: HashStrategy,
    },
    Transparent,
}

impl SelectionLb {
    /// How often the backends are refreshed and how often they are checked.
    /// A zero refresh period means the backends are never refreshed.
    fn get_health_frequency(&self) -> (Duration, Duration) {
        match self {
            SelectionLb::RoundRobin(lb) => (
                lb.update_frequency.unwrap_or_default(),
                lb.health_check_frequency.unwrap_or_default(),
            ),
            SelectionLb::Consistent { lb, .. } => (
                lb.update_frequency.unwrap_or_default(),
                lb.health_check_frequency.unwrap_or_default(),
            ),
            SelectionLb::Transparent => (Duration::ZERO, Duration::ZERO),
        }
    }
    pub(crate) async fn update(&self) -> pingora::Result<()> {
        match self {
            SelectionLb::RoundRobin(lb) => lb.update().await,
            SelectionLb::Consistent { lb, .. } => lb.update().await,
            SelectionLb::Transparent => Ok(()),
        }
    }
    pub(crate) fn set_enable(&self, backend: &Backend, enabled: bool) {
        match self {
            SelectionLb::RoundRobin(lb) => {
                set_backends_enable(lb.backends(), backend, enabled);
            },
            SelectionLb::Consistent { lb, .. } => {
                set_backends_enable(lb.backends(), backend, enabled);
            },
            SelectionLb::Transparent => {},
        }
    }
    /// Timings of the latest backend refresh, `None` until one completed.
    fn last_update_timing(&self) -> Option<UpdateTimings> {
        match self {
            SelectionLb::RoundRobin(lb) => lb.last_update_timing(),
            SelectionLb::Consistent { lb, .. } => lb.last_update_timing(),
            SelectionLb::Transparent => None,
        }
    }
    async fn run_health_check(&self) {
        match self {
            SelectionLb::RoundRobin(lb) => {
                lb.backends()
                    .run_health_check(lb.parallel_health_check)
                    .await
            },
            SelectionLb::Consistent { lb, .. } => {
                lb.backends()
                    .run_health_check(lb.parallel_health_check)
                    .await
            },
            SelectionLb::Transparent => (),
        }
    }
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

/// Cumulative-weight backend table rebuilt only when the discovery `BTreeSet`
/// changes, giving O(log N) independent weighted P2C sampling without advancing
/// Pingora's `RoundRobin` cursor or flattening large weights.
struct P2cTable {
    // Retains the backing `BTreeSet` allocation so a freed address cannot be
    // reused by a later update while `set_ptr` still matches.
    _set: Arc<BTreeSet<Backend>>,
    set_ptr: usize,
    entries: Box<[(u64, Backend)]>,
    total_weight: u64,
}

impl P2cTable {
    fn from_set(set: &Arc<BTreeSet<Backend>>) -> Self {
        let mut entries = Vec::with_capacity(set.len());
        let mut total = 0u64;
        for backend in set.iter() {
            total = total.saturating_add(backend.weight.max(1) as u64);
            entries.push((total, backend.clone()));
        }
        Self {
            _set: Arc::clone(set),
            set_ptr: Arc::as_ptr(set) as usize,
            entries: entries.into_boxed_slice(),
            total_weight: total.max(1),
        }
    }

    #[inline]
    fn sample(&self, rand: u64) -> Option<&Backend> {
        if self.entries.is_empty() {
            return None;
        }
        let target = rand % self.total_weight;
        let idx = self.entries.partition_point(|(cw, _)| *cw <= target);
        self.entries.get(idx).map(|(_, b)| b)
    }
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
    if discovery_category == "static"
        || (!is_dns_discovery(discovery_category)
            && !is_srv_discovery(discovery_category)
            && !is_docker_discovery(discovery_category)
            && !is_http_discovery(discovery_category)
            && !is_consul_discovery(discovery_category)
            && !is_kubernetes_discovery(discovery_category))
    {
        let (backends, live) =
            new_static_backends(discovery, initial_enablement)?;
        return Ok((backends, Some(live)));
    }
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
        _ => unreachable!(),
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
        wrapped = Box::new(SlowStartHealthCheck {
            inner: wrapped,
            first_round: ctx.first_round.clone(),
            slow_start: slow_start.clone(),
            seed_initial_warm: ctx.seed_initial_warm,
        });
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

/// Parses the configured CA bundle (a PEM file path, base64-encoded PEM or
/// raw PEM holding one or more certificates) into the certificate list that
/// pingora installs as the peer's verify store.
#[cfg(feature = "openssl")]
fn new_ca(conf: &UpstreamConf) -> Result<Option<Arc<CaType>>> {
    let Some(value) = &conf.ca else {
        return Ok(None);
    };
    let ca_error = |message: String| Error::Common {
        category: "ca".to_string(),
        message,
    };
    let mut certs = vec![];
    for pem in
        pingap_util::convert_pem(value).map_err(|e| ca_error(e.to_string()))?
    {
        let mut parsed =
            X509::stack_from_pem(&pem).map_err(|e| ca_error(e.to_string()))?;
        certs.append(&mut parsed);
    }
    if certs.is_empty() {
        return Err(ca_error("no certificate found in ca".to_string()));
    }
    Ok(Some(Arc::new(certs.into_boxed_slice())))
}

/// Parses the configured CA bundle (a PEM file path, base64-encoded PEM or
/// raw PEM holding one or more certificates) into the certificate list that
/// pingora installs as the peer's root store.
#[cfg(feature = "tls-rustls")]
fn new_ca(conf: &UpstreamConf) -> Result<Option<Arc<CaType>>> {
    let Some(value) = &conf.ca else {
        return Ok(None);
    };
    let ca_error = |message: String| Error::Common {
        category: "ca".to_string(),
        message,
    };
    let mut certs = vec![];
    for pem in
        pingap_util::convert_pem(value).map_err(|e| ca_error(e.to_string()))?
    {
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let der = cert.map_err(|e| ca_error(e.to_string()))?.to_vec();
            // pingora's wrapper parses eagerly and panics on malformed DER,
            // so check the certificate here first.
            x509_parser::parse_x509_certificate(&der)
                .map_err(|e| ca_error(e.to_string()))?;
            certs.push(WrappedX509::new(der, parse_x509));
        }
    }
    if certs.is_empty() {
        return Err(ca_error("no certificate found in ca".to_string()));
    }
    Ok(Some(Arc::from(certs.into_boxed_slice())))
}

/// Reads `client_cert` and `client_key` (each a PEM file path,
/// base64-encoded PEM or raw PEM) into what pingora presents to a backend
/// that asks for a certificate. The key has to be the certificate's:
/// found here, when the upstream is made, and not by every connection
/// that then fails its handshake.
#[cfg(feature = "openssl")]
fn new_client_cert(conf: &UpstreamConf) -> Result<Option<Arc<CertKey>>> {
    let Some((cert, key)) = client_cert_and_key(conf)? else {
        return Ok(None);
    };
    let mut certs = vec![];
    for pem in cert {
        let mut parsed = X509::stack_from_pem(&pem)
            .map_err(|e| client_cert_error(format!("client_cert: {e}")))?;
        certs.append(&mut parsed);
    }
    let Some(leaf) = certs.first() else {
        return Err(client_cert_error(
            "no certificate found in client_cert".to_string(),
        ));
    };
    let key = key
        .iter()
        .find_map(|pem| {
            pingora::tls::pkey::PKey::private_key_from_pem(pem).ok()
        })
        .ok_or_else(|| {
            client_cert_error("no private key found in client_key".to_string())
        })?;
    if !leaf
        .public_key()
        .is_ok_and(|public_key| public_key.public_eq(&key))
    {
        return Err(client_cert_error(
            "client_key is not the key of client_cert".to_string(),
        ));
    }
    Ok(Some(Arc::new(CertKey::new(certs, key))))
}

/// The same for the rustls backend, which takes both as DER.
#[cfg(feature = "tls-rustls")]
fn new_client_cert(conf: &UpstreamConf) -> Result<Option<Arc<CertKey>>> {
    use pingora::tls::sign::CertifiedKey;
    use pingora::tls::{CryptoProvider, PrivateKeyDer};
    use rustls_pki_types::pem::PemObject;
    let Some((cert, key)) = client_cert_and_key(conf)? else {
        return Ok(None);
    };
    let mut certs = vec![];
    for pem in cert {
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let der = cert
                .map_err(|e| client_cert_error(format!("client_cert: {e}")))?;
            // pingora's wrapper parses eagerly and panics on malformed
            // DER, so check the certificate here first.
            x509_parser::parse_x509_certificate(&der)
                .map_err(|e| client_cert_error(format!("client_cert: {e}")))?;
            certs.push(der);
        }
    }
    if certs.is_empty() {
        return Err(client_cert_error(
            "no certificate found in client_cert".to_string(),
        ));
    }
    let key = key
        .iter()
        .find_map(|pem| PrivateKeyDer::from_pem_slice(pem).ok())
        .ok_or_else(|| {
            client_cert_error("no private key found in client_key".to_string())
        })?;
    // Whether the key is the certificate's, the way rustls finds out
    // when it is handed both.
    pingora::tls::install_default_crypto_provider();
    let provider = CryptoProvider::get_default().ok_or_else(|| {
        client_cert_error("no crypto provider is installed".to_string())
    })?;
    CertifiedKey::from_der(certs.clone(), key.clone_key(), provider).map_err(
        |e| {
            client_cert_error(format!(
                "client_key is not the key of client_cert: {e}"
            ))
        },
    )?;
    Ok(Some(Arc::new(CertKey::new(
        certs.into_iter().map(|cert| cert.to_vec()).collect(),
        key.secret_der().to_vec(),
    ))))
}

fn client_cert_error(message: String) -> Error {
    Error::Common {
        category: "client_cert".to_string(),
        message,
    }
}

/// The PEM blocks of `client_cert` and of `client_key`, `None` when the
/// upstream presents no certificate.
#[allow(clippy::type_complexity)]
fn client_cert_and_key(
    conf: &UpstreamConf,
) -> Result<Option<(Vec<Vec<u8>>, Vec<Vec<u8>>)>> {
    let given = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };
    let (cert, key) = match (given(&conf.client_cert), given(&conf.client_key))
    {
        (None, None) => return Ok(None),
        (Some(cert), Some(key)) => (cert, key),
        _ => {
            return Err(client_cert_error(
                "client_cert and client_key are set together".to_string(),
            ));
        },
    };
    // A certificate is shown in a TLS handshake, and an upstream
    // without `sni` is spoken to in plain text: it would never be shown,
    // to a backend that was meant to see it.
    if conf.sni.as_deref().is_none_or(|sni| sni.trim().is_empty()) {
        return Err(client_cert_error(
            "client_cert needs an upstream that uses TLS (set sni)".to_string(),
        ));
    }
    let read = |name: &str, value: &str| {
        pingap_util::convert_pem(value)
            .map_err(|e| client_cert_error(format!("{name}: {e}")))
    };
    Ok(Some((
        read("client_cert", &cert)?,
        read("client_key", &key)?,
    )))
}

/// Derives the pool-isolation key for a CA bundle. pingora's connection reuse
/// key covers the address, SNI and verify flags but not `ca`, so without this
/// an upstream could ride on a connection that another upstream at the same
/// address verified against a different CA (or that this upstream itself
/// could never have verified).
///
/// The client certificate goes into it too. pingora has it in the reuse
/// key, but by the serial number of the certificate alone, and two CAs
/// that each count from one hand out the same numbers: an upstream could
/// then be given a connection that was opened as somebody else.
fn ca_group_key(conf: &UpstreamConf) -> u64 {
    if conf.ca.is_none() && conf.client_cert.is_none() {
        return 0;
    }
    let mut hasher = DefaultHasher::new();
    conf.ca.hash(&mut hasher);
    conf.client_cert.hash(&mut hasher);
    if let Some(files_hash) = conf.tls_files_hash() {
        files_hash.hash(&mut hasher);
    }
    hasher.finish()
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

/// Splits a `Host` value into name and port: `example.com`,
/// `example.com:8080`, `[::1]` or `[::1]:8080`.
fn split_host_port(host: &str, default_port: u16) -> (&str, u16) {
    let (name, port) = if host.starts_with('[') {
        match host.split_once(']') {
            Some((name, rest)) => (&name[1..], rest.strip_prefix(':')),
            None => (host, None),
        }
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if !name.contains(':') => (name, Some(port)),
            _ => (host, None),
        }
    };
    let port = port
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(default_port);
    (name, port)
}

/// Whether `backend` is one of the addresses in `failed`, which are
/// written as a peer shows its address. A unix socket is that path,
/// without the `unix:` prefix both sides print.
#[inline]
fn has_failed_cached(
    cache: &BackendAddressCache,
    backend: &Backend,
    failed: &[String],
) -> bool {
    if failed.is_empty() {
        return false;
    }
    let addr = cache.of(&backend.addr);
    failed.iter().any(|item| item == addr.as_ref())
}

#[cfg(test)]
fn has_failed(backend: &Backend, failed: &[String]) -> bool {
    has_failed_cached(&BackendAddressCache::default(), backend, failed)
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

/// The host name part of a `Host` value, without a port or brackets.
fn host_name(host: &str) -> &str {
    split_host_port(host, 0).0
}

/// Short TTL for transparent-proxy hostname lookups so concurrent bursts to
/// the same `Host` avoid dispatching `getaddrinfo` onto Tokio's blocking pool
/// on every request while picking up DNS changes within seconds.
const TRANSPARENT_DNS_TTL_MS: u64 = 5_000;
const MAX_TRANSPARENT_DNS_ENTRIES: usize = 4096;
const MAX_DNS_NAME_LEN: usize = 253;

#[derive(Clone, Copy, Default)]
struct CachedHostIp {
    any: Option<(IpAddr, u64)>,
    ipv4: Option<(IpAddr, u64)>,
}

impl CachedHostIp {
    #[inline]
    fn get(&self, ipv4_only: bool, now: u64) -> Option<IpAddr> {
        let (ip, expires_at) = if ipv4_only { self.ipv4? } else { self.any? };
        (now < expires_at).then_some(ip)
    }

    #[inline]
    fn record(&mut self, ip: IpAddr, ipv4_only: bool, expires_at: u64) {
        if ipv4_only {
            self.ipv4 = Some((ip, expires_at));
        } else {
            self.any = Some((ip, expires_at));
            if ip.is_ipv4() {
                self.ipv4 = Some((ip, expires_at));
            }
        }
    }

    #[inline]
    fn is_expired(&self, now: u64) -> bool {
        self.any.is_none_or(|(_, exp)| now >= exp)
            && self.ipv4.is_none_or(|(_, exp)| now >= exp)
    }
}

static TRANSPARENT_DNS_CACHE: LazyLock<DashMap<Box<str>, CachedHostIp>> =
    LazyLock::new(DashMap::new);

#[inline]
fn normalize_dns_cache_key<'a>(
    name: &'a str,
    lower_buf: &'a mut [u8; 256],
) -> Option<&'a str> {
    if name.is_empty() || name.len() > MAX_DNS_NAME_LEN {
        return None;
    }
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some(name);
    }
    let slice = &mut lower_buf[..name.len()];
    slice.copy_from_slice(name.as_bytes());
    slice.make_ascii_lowercase();
    std::str::from_utf8(slice).ok()
}

#[inline]
fn lookup_cached_host_ip(key: &str, ipv4_only: bool) -> Option<IpAddr> {
    let entry = TRANSPARENT_DNS_CACHE.get(key)?;
    entry.get(ipv4_only, now_ms())
}

fn store_cached_host_ip(key: &str, ip: IpAddr, ipv4_only: bool) {
    let expires_at = now_ms().saturating_add(TRANSPARENT_DNS_TTL_MS);
    if let Some(mut entry) = TRANSPARENT_DNS_CACHE.get_mut(key) {
        entry.record(ip, ipv4_only, expires_at);
        return;
    }
    if TRANSPARENT_DNS_CACHE.len() >= MAX_TRANSPARENT_DNS_ENTRIES {
        let now = now_ms();
        TRANSPARENT_DNS_CACHE.retain(|_, v| !v.is_expired(now));
        if TRANSPARENT_DNS_CACHE.len() >= MAX_TRANSPARENT_DNS_ENTRIES {
            TRANSPARENT_DNS_CACHE.clear();
        }
    }
    let mut cached = CachedHostIp::default();
    cached.record(ip, ipv4_only, expires_at);
    TRANSPARENT_DNS_CACHE.insert(Box::from(key), cached);
}

/// Resolves a `Host` value to a socket address. An IP literal is parsed;
/// a name checks the short-TTL transparent DNS cache first and otherwise
/// looks up on tokio's blocking pool, taking the first address (the first
/// IPv4 one with `ipv4_only`). `None` when it does not resolve.
async fn resolve_host(
    host: &str,
    default_port: u16,
    ipv4_only: bool,
) -> Option<SocketAddr> {
    let (name, port) = split_host_port(host, default_port);
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    let mut lower_buf = [0u8; 256];
    let cache_key = normalize_dns_cache_key(name, &mut lower_buf);
    if let Some(key) = cache_key
        && let Some(ip) = lookup_cached_host_ip(key, ipv4_only)
    {
        return Some(SocketAddr::new(ip, port));
    }
    let resolved = match tokio::net::lookup_host((name, port)).await {
        Ok(mut addrs) => addrs.find(|addr| !ipv4_only || addr.is_ipv4()),
        Err(e) => {
            debug!(
                target: LOG_TARGET,
                host,
                error = %e,
                "resolve transparent host fail"
            );
            None
        },
    }?;
    if let Some(key) = cache_key {
        store_cached_host_ip(key, resolved.ip(), ipv4_only);
    }
    Some(resolved)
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

    /// Returns a cached `Arc<str>` representation of `addr` so callers do not
    /// allocate a new `String` on every request.
    #[inline]
    pub fn address_of(&self, addr: &BackendAddr) -> Arc<str> {
        self.address_cache.of(addr)
    }

    #[inline]
    fn allow_slow_start_admission(&self, backend: &Backend) -> bool {
        self.slow_start
            .as_ref()
            .is_none_or(|slow_start| slow_start.allow_admission(&backend.addr))
    }

    #[inline]
    fn accept_backend(&self, backend: &Backend, healthy: bool) -> bool {
        // 1. If the backend is marked unhealthy by the health check, always reject it.
        if !healthy {
            return false;
        }
        // if circuit breaking is not configured, accept any healthy backend.
        let Some(states) = &self.circuit_breaker_states else {
            return true;
        };
        states.is_backend_acceptable(&backend.addr)
    }

    /// Picks a backend that is healthy and not held back by its circuit
    /// breaker, and that has not failed this request already.
    ///
    /// The first few candidates settle nearly every request. When all of
    /// them are refused the selection runs again with `max_steps(number of
    /// backends)` candidates, and when that finds nothing either, every
    /// backend is asked in turn: `None` means none of them can take the
    /// request.
    ///
    /// Stopping after the first few answered 503 while healthy backends
    /// were left. With round robin and five backends it was worse than a
    /// matter of chance: a refused selection moved the shared counter on by
    /// five, so the next request looked at the same four backends and
    /// skipped the same fifth one, every time.
    ///
    /// `failed` are the backends that have just failed this request. A
    /// retry used to be chosen like a first attempt: by a hash it went to
    /// the very backend that had refused the connection, every time, and
    /// by round robin it did so whenever the count came round to it. They
    /// are passed over while there is another backend to take, and taken
    /// again when there is none: a single backend is still tried twice.
    ///
    /// With `fail_open`, a request for which no backend is left goes to
    /// one all the same, healthy or not.
    #[inline]
    fn select_backend<S>(
        &self,
        lb: &LoadBalancer<S>,
        key: &[u8],
        max_steps: impl Fn(usize) -> usize,
        failed: &[String],
        by_key: bool,
    ) -> Option<Backend>
    where
        S: BackendSelection + 'static,
        S::Iter: BackendIter,
    {
        self.select_backend_with_fail_open(
            lb,
            key,
            max_steps,
            failed,
            by_key,
            self.fail_open,
        )
    }

    #[inline]
    fn select_backend_with_fail_open<S>(
        &self,
        lb: &LoadBalancer<S>,
        key: &[u8],
        max_steps: impl Fn(usize) -> usize,
        failed: &[String],
        by_key: bool,
        fail_open: bool,
    ) -> Option<Backend>
    where
        S: BackendSelection + 'static,
        S::Iter: BackendIter,
    {
        if let Some(backend) =
            self.select_able(lb, key, &max_steps, failed, !by_key)
        {
            return Some(backend);
        }
        if !fail_open {
            return None;
        }
        self.select_any(lb, key, max_steps, failed, by_key)
    }

    /// A backend that can take the request: healthy, let through by its
    /// circuit breaker, and not one that has just failed it while there
    /// is another.
    fn select_able<S>(
        &self,
        lb: &LoadBalancer<S>,
        key: &[u8],
        max_steps: &impl Fn(usize) -> usize,
        failed: &[String],
        use_slow_start: bool,
    ) -> Option<Backend>
    where
        S: BackendSelection + 'static,
        S::Iter: BackendIter,
    {
        if !failed.is_empty()
            && let Some(backend) = self.select_accepted(
                lb,
                key,
                max_steps,
                |backend| {
                    !has_failed_cached(&self.address_cache, backend, failed)
                },
                use_slow_start,
            )
        {
            return Some(backend);
        }
        self.select_accepted(lb, key, max_steps, |_| true, use_slow_start)
    }

    /// What `fail_open` falls back on: a backend whatever its health.
    fn select_any<S>(
        &self,
        lb: &LoadBalancer<S>,
        key: &[u8],
        max_steps: impl Fn(usize) -> usize,
        failed: &[String],
        by_key: bool,
    ) -> Option<Backend>
    where
        S: BackendSelection + 'static,
        S::Iter: BackendIter,
    {
        // None that is healthy: one that is not, rather than no answer at
        // all. Health checks that all fail at once say more of the check
        // than of the backends.
        let set = lb.backends().get_backend();
        if !by_key {
            // Each in turn, by a count of its own: the round robin of the
            // load balancer has been moved on by the selections above,
            // by the same number for every request, and with two
            // backends that is the same one every time.
            let start = self.fail_open_next.fetch_add(1, Ordering::Relaxed)
                % set.len().max(1);
            let mut turn = set.iter().skip(start).chain(set.iter().take(start));
            return turn
                .clone()
                .find(|backend| {
                    !has_failed_cached(&self.address_cache, backend, failed)
                })
                .or_else(|| turn.next())
                .cloned();
        }
        // By the hash, as ever: a request still goes where its key goes,
        // also one whose key is empty (the cookie it is taken from is
        // not there).
        let steps = max_steps(set.len());
        lb.select_with(key, steps, |backend, _| {
            !has_failed_cached(&self.address_cache, backend, failed)
        })
        .or_else(|| lb.select_with(key, steps, |_, _| true))
    }

    fn select_accepted_pass<S>(
        &self,
        lb: &LoadBalancer<S>,
        key: &[u8],
        max_steps: &impl Fn(usize) -> usize,
        accept: &impl Fn(&Backend, bool) -> bool,
    ) -> Option<Backend>
    where
        S: BackendSelection + 'static,
        S::Iter: BackendIter,
    {
        if let Some(backend) = lb.select_with(key, FAST_SELECT_STEPS, accept) {
            return Some(backend);
        }
        // Only now, off the common path: reading the backend set takes a
        // reference on it.
        let backends = lb.backends();
        let set = backends.get_backend();
        let steps = max_steps(set.len());
        if steps > FAST_SELECT_STEPS
            && let Some(backend) = lb.select_with(key, steps, accept)
        {
            return Some(backend);
        }
        // The selection above still only samples. Round robin draws from a
        // counter it shares with every other request, so under load the
        // candidates of one request are not consecutive and may repeat,
        // and a walk along the hash ring can keep landing on the same
        // backends. Whatever it missed is found by asking each backend
        // once.
        set.iter()
            .find(|backend| accept(backend, backends.ready(backend)))
            .cloned()
    }

    /// The selection of [`Self::select_backend`] among the backends that
    /// `allow` lets through.
    fn select_accepted<S>(
        &self,
        lb: &LoadBalancer<S>,
        key: &[u8],
        max_steps: &impl Fn(usize) -> usize,
        allow: impl Fn(&Backend) -> bool,
        use_slow_start: bool,
    ) -> Option<Backend>
    where
        S: BackendSelection + 'static,
        S::Iter: BackendIter,
    {
        if use_slow_start && let Some(slow_start) = &self.slow_start {
            let skipped_by_slow_start = std::cell::Cell::new(false);
            let accept_warming = |backend: &Backend, healthy: bool| {
                if !healthy || !allow(backend) {
                    return false;
                }
                if !slow_start.allow_admission(&backend.addr) {
                    skipped_by_slow_start.set(true);
                    return false;
                }
                self.accept_backend(backend, healthy)
            };
            if let Some(backend) =
                self.select_accepted_pass(lb, key, max_steps, &accept_warming)
            {
                return Some(backend);
            }
            if !skipped_by_slow_start.get() {
                return None;
            }
        }
        // Asked of the circuit breaker last: a breaker that is half open
        // counts each backend it lets through as a probe.
        let accept = |backend: &Backend, healthy: bool| {
            allow(backend) && self.accept_backend(backend, healthy)
        };
        self.select_accepted_pass(lb, key, max_steps, &accept)
    }

    /// The backend the client's cookie names, while that one can take
    /// the request, and otherwise one chosen as by round robin - together
    /// with the cookie to give the client for it.
    ///
    /// A cookie for a backend that is gone, unhealthy, held back by its
    /// circuit breaker or has just failed this request is no reason to
    /// fail: the client is moved, and told so by a new cookie.
    fn select_sticky(
        &self,
        lb: &LoadBalancer<RoundRobin>,
        cookie: &str,
        session: &Session,
        failed: &[String],
    ) -> Option<(Backend, Option<String>)> {
        let wanted =
            pingap_core::get_cookie_value(session.req_header(), cookie)
                .and_then(|value| u64::from_str_radix(value.trim(), 16).ok());
        // The backend of the cookie, where it is still there and has not
        // just failed this request, though it can not take it.
        let mut named = None;
        if let Some(wanted) = wanted {
            let backends = lb.backends();
            let set = backends.get_backend();
            if let Some(backend) = set
                .iter()
                .find(|backend| backend_id(backend) == wanted)
                .filter(|backend| {
                    !has_failed_cached(&self.address_cache, backend, failed)
                })
            {
                if self.accept_backend(backend, backends.ready(backend)) {
                    return Some((backend.clone(), None));
                }
                named = Some(backend.clone());
            }
        }
        let max_steps = |count: usize| count + 1;
        let backend = match self.select_able(lb, b"", &max_steps, failed, true)
        {
            Some(backend) => backend,
            None if !self.fail_open => return None,
            // `fail_open` and no backend that can take the request: one
            // is taken all the same, and for this client that is the one
            // it has been on. Taken in turn like the others, it was
            // moved with every request, a new cookie each time, for as
            // long as the health checks failed.
            None => match named {
                Some(backend) => return Some((backend, None)),
                None => self.select_any(lb, b"", max_steps, failed, false)?,
            },
        };
        let value = format!("{cookie}={:016x}", backend_id(&backend));
        Some((backend, Some(value)))
    }

    /// The backend with the fewest requests in flight for its weight,
    /// among those that are healthy, not held back by their circuit
    /// breaker and have not failed this request (while there is another).
    /// With `fail_open`, health is left out of it when no backend is
    /// healthy.
    ///
    /// Backends that are level are given requests by the weighted round
    /// robin of the load balancer: with nothing in flight, which is every
    /// request of an upstream that is not busy, it is round robin with
    /// the weights it has. Taken in turn, one each, a backend of weight
    /// nine got as many as one of weight one.
    ///
    #[inline]
    fn next_p2c_rand(&self) -> u64 {
        let mut z = self
            .p2c_rng
            .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn p2c_table_for(&self, set: &Arc<BTreeSet<Backend>>) -> Arc<P2cTable> {
        let ptr = Arc::as_ptr(set) as usize;
        if let Some(cached) = self.p2c_table.load_full()
            && cached.set_ptr == ptr
        {
            return cached;
        }
        let table = Arc::new(P2cTable::from_set(set));
        self.p2c_table.store(Some(table.clone()));
        table
    }

    fn sample_p2c_candidate(
        &self,
        backends: &pingora::lb::Backends,
        table: &P2cTable,
        exclude: &Backend,
    ) -> Option<Backend> {
        const P2C_SAMPLE_ATTEMPTS: usize = 8;
        for _ in 0..P2C_SAMPLE_ATTEMPTS {
            let candidate = table.sample(self.next_p2c_rand())?;
            if candidate != exclude
                && backends.ready(candidate)
                && self.allow_slow_start_admission(candidate)
            {
                return Some(candidate.clone());
            }
        }
        None
    }

    /// O(1) / O(log N) weighted Power of Two Choices (P2C) for large backend
    /// sets (`> P2C_BACKEND_THRESHOLD`). Draws the primary candidate from
    /// Pingora's weighted round-robin selector and, when busy, compares against
    /// an independent weighted-random second choice.
    fn try_select_least_conn_p2c(
        &self,
        lb: &LoadBalancer<RoundRobin>,
        counts: &InflightCounts,
        set: &Arc<BTreeSet<Backend>>,
    ) -> Option<Backend> {
        let slow_start = self.slow_start.as_deref();
        let first = lb
            .select_with(b"", FAST_SELECT_STEPS, |b, health| {
                health && self.allow_slow_start_admission(b)
            })
            .or_else(|| {
                lb.select_with(b"", FAST_SELECT_STEPS, |_, health| health)
            })?;
        let first_load = weighted_load(counts, &first, slow_start);
        let best = if first_load.0 == 0 {
            first
        } else {
            let table = self.p2c_table_for(set);
            let backends = lb.backends();
            if let Some(second) =
                self.sample_p2c_candidate(backends, &table, &first)
                && is_less_loaded(
                    weighted_load(counts, &second, slow_start),
                    first_load,
                )
            {
                second
            } else {
                first
            }
        };
        self.accept_backend(&best, true).then_some(best)
    }

    fn select_least_conn_exact(
        &self,
        lb: &LoadBalancer<RoundRobin>,
        counts: &InflightCounts,
        set: &BTreeSet<Backend>,
        failed: &[String],
        fail_open: bool,
    ) -> Option<Backend> {
        let backends = lb.backends();
        let slow_start = self.slow_start.as_deref();
        // Snapshot per-backend loads once so `level` and `select_with` do not
        // repeatedly hash and lock DashMap shards for every candidate check.
        let loads: smallvec::SmallVec<[(&BackendAddr, (u64, u64)); 16]> = set
            .iter()
            .map(|b| (&b.addr, weighted_load(counts, b, slow_start)))
            .collect();
        let load_of = |backend: &Backend| {
            loads
                .iter()
                .find(|(addr, _)| *addr == &backend.addr)
                .map(|(_, load)| *load)
                .unwrap_or_else(|| {
                    (
                        0,
                        (backend.weight.max(1) as u64 * SLOW_START_FULL_BPS)
                            .max(1),
                    )
                })
        };
        // One of those that `allow` lets through and that carry the least.
        let pick = |allow: &dyn Fn(&Backend) -> bool| {
            let least = set
                .iter()
                .filter(|backend| allow(backend))
                .map(load_of)
                .reduce(|least, load| {
                    if is_less_loaded(load, least) {
                        load
                    } else {
                        least
                    }
                })?;
            let level = |backend: &Backend| {
                allow(backend) && !is_less_loaded(least, load_of(backend))
            };
            if self.slow_start.is_some()
                && let Some(backend) =
                    lb.select_with(b"", set.len() + 1, |backend, _| {
                        level(backend)
                            && self.allow_slow_start_admission(backend)
                    })
            {
                return Some(backend);
            }
            lb.select_with(b"", set.len() + 1, |backend, _| level(backend))
                .or_else(|| set.iter().find(|backend| level(backend)).cloned())
                .or_else(|| set.iter().find(|backend| allow(backend)).cloned())
        };
        let healthy = |backend: &Backend| backends.ready(backend);
        let choose = |allow: &dyn Fn(&Backend) -> bool| {
            // The circuit breaker is asked of the one that is chosen
            // only: half open, it counts each backend it lets through
            // as a probe.
            let mut refused: Vec<Backend> = vec![];
            loop {
                let backend = pick(&|backend| {
                    allow(backend) && !refused.contains(backend)
                })?;
                if self.accept_backend(&backend, true) {
                    return Some(backend);
                }
                refused.push(backend);
            }
        };
        (!failed.is_empty())
            .then(|| {
                choose(&|backend| {
                    healthy(backend)
                        && !has_failed_cached(
                            &self.address_cache,
                            backend,
                            failed,
                        )
                })
            })
            .flatten()
            .or_else(|| choose(&healthy))
            .or_else(|| {
                if !fail_open {
                    return None;
                }
                pick(&|backend| {
                    !has_failed_cached(&self.address_cache, backend, failed)
                })
                .or_else(|| pick(&|_| true))
            })
    }

    /// Small clusters (`<= P2C_BACKEND_THRESHOLD`) examine all backends with a
    /// single-pass load snapshot; large clusters (`> P2C_BACKEND_THRESHOLD`)
    /// use O(1) weighted P2C on the healthy path and fall back to exact scan on
    /// retries or circuit-breaker rejections.
    fn select_least_conn(
        &self,
        lb: &LoadBalancer<RoundRobin>,
        counts: &InflightCounts,
        failed: &[String],
    ) -> Option<(Backend, Arc<AtomicU32>)> {
        self.select_least_conn_with_fail_open(
            lb,
            counts,
            failed,
            self.fail_open,
        )
    }

    fn select_least_conn_with_fail_open(
        &self,
        lb: &LoadBalancer<RoundRobin>,
        counts: &InflightCounts,
        failed: &[String],
        fail_open: bool,
    ) -> Option<(Backend, Arc<AtomicU32>)> {
        let set = lb.backends().get_backend();
        if set.is_empty() {
            return None;
        }
        if failed.is_empty()
            && set.len() > P2C_BACKEND_THRESHOLD
            && let Some(chosen) =
                self.try_select_least_conn_p2c(lb, counts, &set)
        {
            let count = counts.of(&chosen, &set);
            return Some((chosen, count));
        }
        let chosen =
            self.select_least_conn_exact(lb, counts, &set, failed, fail_open)?;
        let count = counts.of(&chosen, &set);
        Some((chosen, count))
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
            *inflight = counted.map(InflightGuard::new);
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

    fn select_l4_peer(
        &self,
        client_ip: Option<&str>,
        failed: &[String],
        count_processing: bool,
        fail_open: bool,
    ) -> Option<TcpPeer> {
        let mut counted = None;
        let backend = match &self.lb {
            SelectionLb::RoundRobin(lb) => {
                if let Some(counts) = &self.least_conn {
                    let (backend, count) = self
                        .select_least_conn_with_fail_open(
                            lb, counts, failed, fail_open,
                        )?;
                    counted = Some(count);
                    backend
                } else {
                    self.select_backend_with_fail_open(
                        lb,
                        b"",
                        |count| count + 1,
                        failed,
                        false,
                        fail_open,
                    )?
                }
            },
            SelectionLb::Consistent { lb, .. } => {
                let key = client_ip.unwrap_or_default().as_bytes();
                self.select_backend_with_fail_open(
                    lb,
                    key,
                    |count| {
                        (count * CONSISTENT_SELECT_STEPS_PER_BACKEND)
                            .clamp(64, 1024)
                    },
                    failed,
                    true,
                    fail_open,
                )?
            },
            SelectionLb::Transparent => return None,
        };
        if count_processing {
            self.processing.fetch_add(1, Ordering::Relaxed);
        }
        Some(TcpPeer {
            addr_str: self.address_of(&backend.addr),
            addr: backend.addr,
            connection_timeout: self.connection_timeout,
            tcp_keepalive: self.tcp_keepalive.clone(),
            tcp_recv_buf: self.tcp_recv_buf,
            tcp_fast_open: self.tcp_fast_open,
            send_proxy_protocol: self.send_proxy_protocol,
            inflight: counted.map(InflightGuard::new),
        })
    }

    /// Selects a backend for a Layer 4 TCP connection using this upstream's
    /// configured load-balancing strategy, health state, and circuit breakers.
    ///
    /// Pass `count_processing = true` only on the first dial attempt of a
    /// connection; callers pair that with `UpstreamInstance::completed()` when
    /// the connection finishes.
    pub fn select_tcp_peer(
        &self,
        client_ip: Option<&str>,
        failed: &[String],
        count_processing: bool,
    ) -> Option<TcpPeer> {
        self.select_l4_peer(client_ip, failed, count_processing, self.fail_open)
    }

    /// Selects a backend for a Layer 4 UDP session.
    ///
    /// When no active `health_check` was configured explicitly (`"none"` or
    /// omitted), falls back to configured backends even if default TCP probes
    /// failed, whereas explicit checks (`udp://...`) still enforce `fail_open`.
    pub fn select_udp_peer(
        &self,
        client_ip: Option<&str>,
        failed: &[String],
        count_processing: bool,
    ) -> Option<TcpPeer> {
        self.select_l4_peer(
            client_ip,
            failed,
            count_processing,
            self.fail_open || !self.explicit_health_check,
        )
    }

    /// Records the outcome of a Layer 4 TCP dial attempt against `address` so
    /// per-backend failure stats and half-open circuit breakers stay updated.
    pub fn record_tcp_connect_result(&self, address: &str, ok: bool) {
        if ok {
            self.on_response(address, StatusCode::OK);
        } else {
            self.on_transport_failure(address);
        }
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

#[async_trait]
impl BackgroundTask for HealthCheckTask {
    async fn execute(&self, check_count: u32) -> Result<bool, ServiceError> {
        // get upstream names
        let mut upstreams = self.upstream_provider.list();
        upstreams.retain(|(_, up)| !up.is_transparent());
        let interval = self.interval;
        // Run the health check of each upstream, each as a task of its
        // own, and do not wait for them. The round used to end when the
        // slowest was done: an upstream whose backends all ran into the
        // check timeout held up the next round of every other upstream,
        // their service discovery included, for as long as it took.
        // What a slow upstream holds up now is itself: while its round is
        // still going on it is not given another.
        for (name, up) in upstreams {
            if !self.running.insert(name.clone()) {
                debug!(
                    target: LOG_TARGET,
                    name,
                    "health check of the last round is still running, skip"
                );
                continue;
            }
            let done = RoundDone {
                running: self.running.clone(),
                name: name.clone(),
            };
            let runtime = pingora_runtime::current_handle();
            runtime.spawn(async move {
                // On every way out of the task, a panic included.
                let _done = done;
                let check_frequency_matched = |frequency: Duration| -> bool {
                    is_due(check_count, frequency, interval)
                };

                // get update frequency(update service)
                // and health check frequency
                let (update_frequency, health_check_frequency) =
                    up.lb.get_health_frequency();

                // the first time should match update check (static discovery
                // already loaded synchronously at construction / reload)
                if !up.is_static_discovery
                    && (check_count == 0
                        || (!update_frequency.is_zero()
                            && check_frequency_matched(update_frequency)))
                {
                    let update_backend_start_time = Instant::now();
                    let result = up.lb.update().await;
                    if let Err(e) = result {
                        error!(
                            target: LOG_TARGET,
                            error = %e,
                            name,
                            "update backends fail"
                        )
                    } else {
                        up.prune_to_current_backends();
                        debug!(
                            target: LOG_TARGET,
                            name,
                            elapsed = format!(
                                "{}ms",
                                update_backend_start_time.elapsed().as_millis()
                            ),
                            "update backend success"
                        );
                    }
                }

                // health check
                if health_check_frequency.is_zero()
                    || !check_frequency_matched(health_check_frequency)
                {
                    return;
                }
                let health_check_start_time = Instant::now();
                up.check_backends().await;
                debug!(
                    target: LOG_TARGET,
                    name,
                    elapsed = format!(
                        "{}ms",
                        health_check_start_time.elapsed().as_millis()
                    ),
                    "health check is done"
                );
            });
        }

        // each 10 times, check unhealthy upstreams
        if check_count % 10 == 1 {
            let current_unhealthy_upstreams =
                self.unhealthy_upstreams.load().clone();
            let mut notify_healthy_upstreams = vec![];
            let mut unhealthy_upstreams = vec![];
            for (name, status) in self.upstream_provider.healthy_status().iter()
            {
                if self
                    .upstream_provider
                    .get(name)
                    .is_some_and(|up| up.is_transparent())
                {
                    continue;
                }
                if status.healthy == 0 {
                    unhealthy_upstreams.push(name.to_string());
                } else if current_unhealthy_upstreams.contains(name) {
                    notify_healthy_upstreams.push(name.to_string());
                }
            }
            let mut notify_unhealthy_upstreams = vec![];
            for name in unhealthy_upstreams.iter() {
                if !current_unhealthy_upstreams.contains(name) {
                    notify_unhealthy_upstreams.push(name.to_string());
                }
            }
            self.unhealthy_upstreams
                .store(Arc::new(unhealthy_upstreams));
            if let Some(sender) = &self.sender {
                if !notify_unhealthy_upstreams.is_empty() {
                    let data = NotificationData {
                        category: "upstream_status".to_string(),
                        title: "Upstream unhealthy".to_string(),
                        message: notify_unhealthy_upstreams.join(", "),
                        level: NotificationLevel::Error,
                    };
                    sender.notify(data).await;
                }
                if !notify_healthy_upstreams.is_empty() {
                    let data = NotificationData {
                        category: "upstream_status".to_string(),
                        title: "Upstream healthy".to_string(),
                        message: notify_healthy_upstreams.join(", "),
                        ..Default::default()
                    };
                    sender.notify(data).await;
                }
            }
        }
        Ok(true)
    }
}

/// Whether something with a period of `frequency` is due on tick
/// `check_count` of a task that ticks every `interval`.
///
/// The period is rounded up to whole ticks, and is never less than one. It
/// used to be cut down to whole seconds first, which made anything under a
/// second a period of zero ticks: a `check_frequency` of `500ms` ran the
/// health check on the first tick and never again.
fn is_due(check_count: u32, frequency: Duration, interval: Duration) -> bool {
    let ticks = frequency
        .as_millis()
        .div_ceil(interval.as_millis().max(1))
        .clamp(1, u32::MAX as u128) as u32;
    check_count.is_multiple_of(ticks)
}

struct HealthCheckTask {
    interval: Duration,
    sender: Option<Arc<NotificationSender>>,
    unhealthy_upstreams: ArcSwap<Vec<String>>,
    upstream_provider: Arc<dyn UpstreamProvider>,
    /// The upstreams whose round is still going on.
    running: Arc<DashSet<String>>,
}

/// Takes an upstream out of the running set when its round ends.
struct RoundDone {
    running: Arc<DashSet<String>>,
    name: String,
}

impl Drop for RoundDone {
    fn drop(&mut self) {
        self.running.remove(&self.name);
    }
}

pub fn new_upstream_health_check_task(
    upstream_provider: Arc<dyn UpstreamProvider>,
    interval: Duration,
    sender: Option<Arc<NotificationSender>>,
) -> BackgroundTaskService {
    let task = Box::new(HealthCheckTask {
        interval,
        sender,
        unhealthy_upstreams: ArcSwap::new(Arc::new(vec![])),
        upstream_provider,
        running: Arc::new(DashSet::new()),
    });
    let name = "upstream_health_check";
    let mut service =
        BackgroundTaskService::new_single(name, interval, name, task);
    service.set_immediately(true);
    service
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_MAX_H2_STREAMS, InflightGuard, P2C_BACKEND_THRESHOLD,
        PeerAttempt, Upstream, UpstreamConf, UpstreamProvider, ca_group_key,
        has_failed, host_name, http_peer_for_backend, new_backends,
        new_client_cert, new_load_balancer, resolve_host, split_host_port,
    };
    use crate::first_round::FirstRound;
    use crate::new_ahash_upstreams;
    use bytesize::ByteSize;
    use http::StatusCode;
    use pingap_core::UpstreamInstance;
    use pingap_discovery::Discovery;
    use pingora::protocols::ALPN;
    use pingora::proxy::Session;
    use pingora::upstreams::peer::{
        H1UpgradePolicy, HttpUpstreamRequestPolicy, Peer,
    };
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::time::Duration;
    use tokio_test::io::Builder;

    /// A unix backend is an `HttpPeer` of that path. `HttpPeer::new` is not
    /// used: it only builds an IP peer.
    #[cfg(unix)]
    #[test]
    fn test_unix_backend_peer_is_the_path() {
        let path = "/tmp/pingap-upstream.sock";
        let unix = match std::os::unix::net::SocketAddr::from_pathname(path) {
            Ok(addr) => addr,
            Err(err) => panic!("path: {err}"),
        };
        let backend = pingora::lb::Backend {
            addr: pingora::protocols::l4::socket::SocketAddr::Unix(unix),
            weight: 2,
            ext: http::Extensions::new(),
        };
        let peer =
            match http_peer_for_backend(&backend, true, "app".to_string()) {
                Some(peer) => peer,
                None => panic!("expected a peer"),
            };
        let got = peer.address().as_unix().and_then(|addr| addr.as_pathname());
        let Some(got) = got else {
            panic!("expected a unix address");
        };
        assert_eq!(std::path::Path::new(path), got);
        // The retry list and this peer spell the address the same way.
        assert_eq!(backend.addr.to_string(), peer.address().to_string());
        assert!(has_failed(&backend, &[peer.address().to_string()]));
        assert!(!has_failed(
            &backend,
            &["unix:/tmp/pingap-upstream.sock".to_string()]
        ));
    }

    struct TmpProvider {
        upstream: Arc<Upstream>,
    }

    impl UpstreamProvider for TmpProvider {
        fn get(&self, name: &str) -> Option<Arc<Upstream>> {
            if name == self.upstream.name.as_ref() {
                return Some(self.upstream.clone());
            }
            None
        }
        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            vec![(
                self.upstream.name.as_ref().to_string(),
                self.upstream.clone(),
            )]
        }
    }

    /// Regression: a round of the health check task ended when the slowest
    /// upstream was done, so one whose backends ran into the timeout held
    /// up the checks and the service discovery of all the others.
    #[tokio::test]
    async fn test_slow_upstream_does_not_hold_up_the_round() {
        use super::HealthCheckTask;
        use pingap_core::BackgroundTask;
        use std::time::Instant;

        struct Provider(Vec<Arc<Upstream>>);
        impl UpstreamProvider for Provider {
            fn get(&self, name: &str) -> Option<Arc<Upstream>> {
                self.0.iter().find(|up| up.name.as_ref() == name).cloned()
            }
            fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                self.0
                    .iter()
                    .map(|up| (up.name.to_string(), up.clone()))
                    .collect()
            }
        }

        // Takes the connection and never answers: the http check of this
        // upstream runs until its read timeout.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let silent_addr = silent.local_addr().unwrap().to_string();
        // Nobody listens there: its tcp check fails at once.
        let closed_addr = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().to_string()
        };
        let new_upstream = |name: &str, addr: &str, health_check: String| {
            Arc::new(
                Upstream::new(
                    name,
                    &UpstreamConf {
                        addrs: vec![addr.to_string()],
                        health_check: Some(health_check),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap(),
            )
        };
        let task = HealthCheckTask {
            interval: Duration::from_secs(10),
            sender: None,
            unhealthy_upstreams: Default::default(),
            upstream_provider: Arc::new(Provider(vec![
                new_upstream(
                    "slow",
                    &silent_addr,
                    format!(
                        "http://{silent_addr}/ping?connection_timeout=1s&read_timeout=2s"
                    ),
                ),
                new_upstream(
                    "fast",
                    &closed_addr,
                    format!("tcp://{closed_addr}?connection_timeout=1s"),
                ),
            ])),
            running: Default::default(),
        };

        let start = Instant::now();
        task.execute(0).await.unwrap();
        assert_eq!(true, start.elapsed() < Duration::from_secs(1));
        let deadline = Instant::now() + Duration::from_millis(1500);
        while task.running.contains("fast") && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The fast one is done, the slow one still at it.
        assert_eq!(false, task.running.contains("fast"));
        assert_eq!(true, task.running.contains("slow"));

        // The next round leaves the slow one alone and checks the other.
        let start = Instant::now();
        task.execute(1).await.unwrap();
        assert_eq!(true, start.elapsed() < Duration::from_secs(1));
        assert_eq!(1, task.running.iter().filter(|n| **n == "slow").count());

        // Its round ends with the timeout, and it is free for the next.
        let deadline = Instant::now() + Duration::from_secs(8);
        while !task.running.is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(true, task.running.is_empty());
        drop(silent);
    }

    #[test]
    fn test_new_backends() {
        let _ = new_backends(
            "",
            &Discovery::new(vec![
                "192.168.1.1:8001 10".to_string(),
                "192.168.1.2:8001".to_string(),
            ]),
        )
        .unwrap();

        let _ = new_backends(
            "",
            &Discovery::new(vec![
                "192.168.1.1".to_string(),
                "192.168.1.2:8001".to_string(),
            ]),
        )
        .unwrap();

        let _ = new_backends(
            "dns",
            &Discovery::new(vec!["example.test".to_string()]),
        )
        .unwrap();
    }
    #[test]
    fn test_new_upstream() {
        let result = Upstream::new(
            "charts",
            &UpstreamConf {
                ..Default::default()
            },
            None,
        );
        assert_eq!(
            "Common error, category: new_upstream, upstream addrs is empty",
            result.err().unwrap().to_string()
        );

        let up = Upstream::new(
            "charts",
            &UpstreamConf {
                addrs: vec!["192.168.1.1".to_string()],
                algo: Some("hash:cookie:user-id".to_string()),
                alpn: Some("h2".to_string()),
                max_h2_streams: Some(100),
                connection_timeout: Some(Duration::from_secs(5)),
                total_connection_timeout: Some(Duration::from_secs(10)),
                read_timeout: Some(Duration::from_secs(3)),
                idle_timeout: Some(Duration::from_secs(30)),
                write_timeout: Some(Duration::from_secs(5)),
                tcp_idle: Some(Duration::from_secs(60)),
                tcp_probe_count: Some(100),
                tcp_interval: Some(Duration::from_secs(60)),
                tcp_recv_buf: Some(bytesize::ByteSize(1024)),
                tcp_fast_open: Some(true),
                ..Default::default()
            },
            None,
        )
        .unwrap();

        assert_eq!(ALPN::H2.to_string(), up.alpn.to_string());
        assert_eq!(Some(100), up.max_h2_streams);
        assert_eq!("Some(5s)", format!("{:?}", up.connection_timeout));
        assert_eq!("Some(10s)", format!("{:?}", up.total_connection_timeout));
        assert_eq!("Some(3s)", format!("{:?}", up.read_timeout));
        assert_eq!("Some(30s)", format!("{:?}", up.idle_timeout));
        assert_eq!("Some(5s)", format!("{:?}", up.write_timeout));
        #[cfg(target_os = "linux")]
        assert_eq!(
            "Some(TcpKeepalive { idle: 60s, interval: 60s, count: 100, user_timeout: 0ns })",
            format!("{:?}", up.tcp_keepalive)
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            "Some(TcpKeepalive { idle: 60s, interval: 60s, count: 100 })",
            format!("{:?}", up.tcp_keepalive)
        );
        assert_eq!("Some(1024)", format!("{:?}", up.tcp_recv_buf));
        let peer = up.select_tcp_peer(None, &[], false).unwrap();
        assert_eq!(Some(true), peer.tcp_fast_open);
        assert_eq!(Some(1024), peer.tcp_recv_buf);
        assert!(peer.tcp_keepalive.is_some());
    }

    #[tokio::test]
    async fn test_upstream() {
        let headers = [
            "Host: github.com",
            "Referer: https://github.com/",
            "User-Agent: pingap/0.1.1",
            "Cookie: deviceId=abc",
            "Accept: application/json",
        ]
        .join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();

        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let up = Upstream::new(
            "upstreamname",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        up.processing.fetch_add(10, Ordering::Relaxed);
        let value = up.processing.load(Ordering::Relaxed);
        // completed() returns the remaining count after releasing one slot
        assert_eq!(value - 1, up.completed());
        assert_eq!(value - 1, up.processing.load(Ordering::Relaxed));
        let mut client_ip = None;
        assert_eq!(
            true,
            up.new_http_peer(&session, &mut client_ip, true)
                .await
                .is_some()
        );
        assert_eq!(value, up.processing.load(Ordering::Relaxed));
        // A retry must not bump processing again
        assert_eq!(
            true,
            up.new_http_peer(&session, &mut client_ip, false)
                .await
                .is_some()
        );
        assert_eq!(value, up.processing.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_upstream_peer_max_h2_streams() {
        let input_header =
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        // Configured value reaches the generated peer.
        let up = Upstream::new(
            "h2upstream",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                alpn: Some("H2".to_string()),
                max_h2_streams: Some(256),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let mut client_ip = None;
        let peer = up
            .new_http_peer(&session, &mut client_ip, true)
            .await
            .unwrap();
        assert_eq!(256, peer.options.max_h2_streams);

        // Explicit 1 disables multiplexing per connection.
        let up = Upstream::new(
            "h2single",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                alpn: Some("H2".to_string()),
                max_h2_streams: Some(1),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let mut client_ip = None;
        let peer = up
            .new_http_peer(&session, &mut client_ip, true)
            .await
            .unwrap();
        assert_eq!(1, peer.options.max_h2_streams);

        // Unset defaults to DEFAULT_MAX_H2_STREAMS (100) for out-of-box H2 multiplexing.
        let up = Upstream::new(
            "h2default",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                alpn: Some("H2".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let mut client_ip = None;
        let peer = up
            .new_http_peer(&session, &mut client_ip, true)
            .await
            .unwrap();
        assert_eq!(DEFAULT_MAX_H2_STREAMS, peer.options.max_h2_streams);
        assert_eq!(None, peer.options.h2_ping_interval);

        // Configured `h2_ping_interval` reaches PeerOptions.
        let up = Upstream::new(
            "h2ping",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                alpn: Some("H2".to_string()),
                h2_ping_interval: Some(Duration::from_secs(15)),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let mut client_ip = None;
        let peer = up
            .new_http_peer(&session, &mut client_ip, true)
            .await
            .unwrap();
        assert_eq!(
            Some(Duration::from_secs(15)),
            peer.options.h2_ping_interval
        );

        // Zero `h2_ping_interval` normalizes to None (disabled).
        let up = Upstream::new(
            "h2ping_zero",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                alpn: Some("H2".to_string()),
                h2_ping_interval: Some(Duration::ZERO),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let mut client_ip = None;
        let peer = up
            .new_http_peer(&session, &mut client_ip, true)
            .await
            .unwrap();
        assert_eq!(None, peer.options.h2_ping_interval);
    }

    #[tokio::test]
    async fn test_upstream_peer_request_header_policy() {
        let input_header =
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let new_peer = async |conf: UpstreamConf| {
            let up = Upstream::new("policy", &conf, None).unwrap();
            let mut client_ip = None;
            up.new_http_peer(&session, &mut client_ip, true)
                .await
                .unwrap()
        };

        // Nothing set: pingora's standards-oriented default, untouched.
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            ..Default::default()
        })
        .await;
        assert_eq!(
            HttpUpstreamRequestPolicy::default(),
            peer.options.http_upstream_request_policy
        );

        // The full legacy recipe is pingora's `preserve()` preset.
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            strip_hop_by_hop: Some(false),
            strip_connection_nominated: Some(false),
            reject_malformed_connection_nominations: Some(false),
            h1_upgrade: Some("preserve".to_string()),
            ..Default::default()
        })
        .await;
        assert_eq!(
            HttpUpstreamRequestPolicy::preserve(),
            peer.options.http_upstream_request_policy
        );

        // One field at a time: only the named field moves, case ignored.
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            h1_upgrade: Some("Deny".to_string()),
            ..Default::default()
        })
        .await;
        assert_eq!(
            HttpUpstreamRequestPolicy::deny_upgrades(),
            peer.options.http_upstream_request_policy
        );
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            strip_connection_nominated: Some(false),
            ..Default::default()
        })
        .await;
        let policy = peer.options.http_upstream_request_policy;
        assert_eq!(false, policy.strip_connection_nominated);
        assert_eq!(true, policy.strip_hop_by_hop);
        assert_eq!(H1UpgradePolicy::WebSocketOnly, policy.h1_upgrade);
    }

    /// `send_proxy_protocol`: a connection to a backend starts with the
    /// header of the client it is made for, and is kept for that client.
    #[tokio::test]
    async fn test_upstream_send_proxy_protocol() {
        use super::health_check_connector;
        use pingap_core::{ProxyProtocolVersion, new_proxy_protocol_header};
        use tokio::io::AsyncReadExt;

        let input_header = "GET / HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap().to_string();
        // What a connection made with `connector` starts with.
        let sent_by =
            async |connector: &pingap_health::HealthCheckConnector| {
                let addr = backend.parse().unwrap();
                let stream = connector.connect(&addr).await.unwrap();
                drop(stream);
                let (mut accepted, _) = listener.accept().await.unwrap();
                let mut received = Vec::new();
                accepted.read_to_end(&mut received).await.unwrap();
                received
            };
        let conf = |version: Option<&str>| UpstreamConf {
            addrs: vec![backend.clone()],
            send_proxy_protocol: version.map(str::to_string),
            connection_timeout: Some(Duration::from_secs(5)),
            tcp_recv_buf: Some(ByteSize::kib(64)),
            ..Default::default()
        };

        // Not set: pingora connects, and its connections are shared.
        let up = Upstream::new("pp", &conf(None), None).unwrap();
        let peer = up.new_http_peer(&session, &mut None, true).await.unwrap();
        assert_eq!(true, peer.options.custom_l4.is_none());
        assert_eq!(0, peer.group_key);
        assert_eq!(true, health_check_connector(&conf(None)).is_none());

        // A client without an address (this session is not on a socket)
        // is one the backend is told nothing of.
        let up = Upstream::new("pp", &conf(Some("v1")), None).unwrap();
        let peer = up.new_http_peer(&session, &mut None, true).await.unwrap();
        assert_ne!(0, peer.group_key);
        // The connector is given the address of the backend and nothing
        // else: what the peer says of the socket and of the time to
        // connect is with it, or it applied to no connection.
        let connector = format!("{:?}", peer.options.custom_l4);
        for option in [
            "connection_timeout: Some(5s)",
            "tcp_recv_buf: Some(65536)",
            "tcp_fast_open: false",
        ] {
            assert_eq!(true, connector.contains(option), "{connector}");
        }
        let fast_open = Upstream::new(
            "pp",
            &UpstreamConf {
                tcp_fast_open: Some(true),
                ..conf(Some("v1"))
            },
            None,
        )
        .unwrap()
        .new_http_peer(&session, &mut None, true)
        .await
        .unwrap();
        let connector = format!("{:?}", fast_open.options.custom_l4);
        assert_eq!(true, connector.contains("tcp_fast_open: true"));
        assert_eq!(
            b"PROXY UNKNOWN\r\n".to_vec(),
            sent_by(peer.options.custom_l4.as_ref().unwrap()).await
        );
        // The check of the upstream says the same of itself.
        assert_eq!(
            b"PROXY UNKNOWN\r\n".to_vec(),
            sent_by(&health_check_connector(&conf(Some("v1"))).unwrap()).await
        );
        assert_eq!(
            new_proxy_protocol_header(ProxyProtocolVersion::V2, None),
            sent_by(&health_check_connector(&conf(Some("V2"))).unwrap()).await
        );

        // The connections of two clients are two kinds of connection to
        // pingora, which hands a kept one to a request of its own kind
        // only: the header was said once, for one of them.
        let server = "198.51.100.1:443".parse().unwrap();
        let peer_for = |client: &str, version| {
            let mut peer = peer.clone();
            up.send_proxy_protocol_to(
                &mut peer,
                version,
                Some((client.parse().unwrap(), server)),
                true,
            );
            peer
        };
        let v2 = ProxyProtocolVersion::V2;
        let first = peer_for("192.0.2.1:56324", v2);
        assert_eq!(Some(Duration::from_secs(60)), first.options.idle_timeout);
        let mut short_lived = peer.clone();
        up.send_proxy_protocol_to(
            &mut short_lived,
            v2,
            Some(("192.0.2.1:56324".parse().unwrap(), server)),
            false,
        );
        assert_eq!(Some(Duration::ZERO), short_lived.options.idle_timeout);
        assert_eq!(first.group_key, short_lived.group_key);
        let again = peer_for("192.0.2.1:56324", v2);
        let other_port = peer_for("192.0.2.1:56325", v2);
        let other_client = peer_for("192.0.2.2:56324", v2);
        assert_eq!(first.reuse_hash(), again.reuse_hash());
        for other in [&other_port, &other_client, &peer] {
            assert_ne!(first.reuse_hash(), other.reuse_hash());
        }
        assert_eq!(
            new_proxy_protocol_header(
                v2,
                Some(("192.0.2.1:56324".parse().unwrap(), server))
            ),
            sent_by(first.options.custom_l4.as_ref().unwrap()).await
        );
        assert_eq!(
            b"PROXY TCP4 192.0.2.2 198.51.100.1 56324 443\r\n".to_vec(),
            sent_by(
                peer_for("192.0.2.2:56324", ProxyProtocolVersion::V1)
                    .options
                    .custom_l4
                    .as_ref()
                    .unwrap()
            )
            .await
        );

        // And a connection of another CA is another kind as before.
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
                .unwrap();
        let with_ca = Upstream::new(
            "pp",
            &UpstreamConf {
                sni: Some("localhost".to_string()),
                ca: Some(cert.cert.pem()),
                ..conf(Some("v2"))
            },
            None,
        )
        .unwrap();
        let mut other_ca = first.clone();
        with_ca.send_proxy_protocol_to(
            &mut other_ca,
            v2,
            Some(("192.0.2.1:56324".parse().unwrap(), server)),
            true,
        );
        assert_ne!(first.group_key, other_ca.group_key);
    }

    /// The header names the two ends of the connection the request came
    /// on, each in its place: where the client is, and which address of
    /// this proxy it came to.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_send_proxy_protocol_names_the_client() {
        use pingora::protocols::l4::stream::Stream;
        use pingora::protocols::{GetSocketDigest, SocketDigest};
        use std::os::unix::io::AsRawFd;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // The connection of a client to this proxy, as a listener has it.
        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = front.local_addr().unwrap();
        let mut client =
            tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let (accepted, _) = front.accept().await.unwrap();
        let mut stream = Stream::from(accepted);
        let fd = stream.as_raw_fd();
        stream.set_socket_digest(SocketDigest::from_raw_fd(fd));
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: pp.test\r\n\r\n")
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(stream));
        session.read_request().await.unwrap();
        assert_ne!(client_addr.port(), proxy_addr.port());

        let backend =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = Upstream::new(
            "pp",
            &UpstreamConf {
                addrs: vec![backend.local_addr().unwrap().to_string()],
                send_proxy_protocol: Some("v1".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let peer = up.new_http_peer(&session, &mut None, true).await.unwrap();
        let connector = peer.options.custom_l4.as_ref().unwrap();
        drop(connector.connect(peer.address()).await.unwrap());
        let (mut accepted, _) = backend.accept().await.unwrap();
        let mut received = String::new();
        accepted.read_to_string(&mut received).await.unwrap();
        assert_eq!(
            format!(
                "PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n",
                client_addr.port(),
                proxy_addr.port()
            ),
            received
        );
    }

    /// Through pingora's own pool: a connection that is kept goes to the
    /// next request of the client it was opened for, and to nobody
    /// else's. Handed to whoever came next, as the connections of any
    /// other upstream are, the backend took one client for another.
    #[tokio::test]
    async fn test_send_proxy_protocol_keeps_connections_apart() {
        use pingap_core::{ProxyProtocolVersion, new_proxy_protocol_header};
        use pingora::connectors::http::Connector;
        use pingora::http::RequestHeader;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let input_header = "GET / HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        // A backend that reads the header of each connection and then
        // answers every request on it.
        let v2 = ProxyProtocolVersion::V2;
        let server = "198.51.100.1:443".parse().unwrap();
        let header_of = |client: &str| {
            new_proxy_protocol_header(
                v2,
                Some((client.parse().unwrap(), server)),
            )
            .to_vec()
        };
        let header_len = header_of("192.0.2.1:56324").len();
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap().to_string();
        let (tx, mut opened) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut header = vec![0u8; header_len];
                    if stream.read_exact(&mut header).await.is_err() {
                        return;
                    }
                    let _ = tx.send(header);
                    // One answer for each request, however it arrives.
                    let mut read = Vec::new();
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            return;
                        }
                        read.extend_from_slice(&buf[..n]);
                        while let Some(end) =
                            read.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            read.drain(..end + 4);
                            let answered = stream
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                                )
                                .await;
                            if answered.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });

        let up = Upstream::new(
            "pp",
            &UpstreamConf {
                addrs: vec![backend],
                send_proxy_protocol: Some("v2".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let peer = up.new_http_peer(&session, &mut None, true).await.unwrap();
        let peer_for = |client: &str| {
            let mut peer = peer.clone();
            up.send_proxy_protocol_to(
                &mut peer,
                v2,
                Some((client.parse().unwrap(), server)),
                true,
            );
            peer
        };
        // A request and its answer on a connection of pingora's, which
        // is given back to the pool. Whether it came from there.
        let connector = Connector::new(None);
        let request = async |client: &str| {
            let peer = peer_for(client);
            let (mut session, reused) =
                connector.get_http_session(&peer).await.unwrap();
            let mut header = RequestHeader::build("GET", b"/", None).unwrap();
            header.insert_header("Host", "pp.test").unwrap();
            session
                .write_request_header(Box::new(header))
                .await
                .unwrap();
            session.finish_request_body().await.unwrap();
            session.read_response_header().await.unwrap();
            while session.read_response_body().await.unwrap().is_some() {}
            connector.release_http_session(session, &peer, None).await;
            reused
        };

        assert_eq!(false, request("192.0.2.1:56324").await);
        // the same client connection again: the connection it has
        assert_eq!(true, request("192.0.2.1:56324").await);
        // another connection of that client, and another client: each a
        // connection of its own, though one is idle in the pool
        assert_eq!(false, request("192.0.2.1:56325").await);
        assert_eq!(false, request("192.0.2.2:56324").await);
        // and each finds its own again
        assert_eq!(true, request("192.0.2.2:56324").await);
        assert_eq!(true, request("192.0.2.1:56324").await);

        // Three connections for six requests, each under its own header.
        let mut headers = Vec::new();
        for _ in 0..3 {
            headers.push(opened.recv().await.unwrap());
        }
        assert_eq!(
            vec![
                header_of("192.0.2.1:56324"),
                header_of("192.0.2.1:56325"),
                header_of("192.0.2.2:56324"),
            ],
            headers
        );
        assert_eq!(true, opened.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_upstream_peer_ca_and_h2_window() {
        let input_header =
            "GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let new_peer = async |conf: UpstreamConf| {
            let up = Upstream::new("ca", &conf, None).unwrap();
            let mut client_ip = None;
            up.new_http_peer(&session, &mut client_ip, true)
                .await
                .unwrap()
        };

        // Nothing set: system trust store and pingora's window defaults.
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            ..Default::default()
        })
        .await;
        assert_eq!(true, peer.options.ca.is_none());
        assert_eq!(0, peer.group_key);
        assert_eq!(None, peer.options.h2_stream_window_size);
        assert_eq!(None, peer.options.h2_connection_window_size);

        // A self-signed bundle with two certificates and explicit windows.
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
                .unwrap();
        let pem = cert.cert.pem();
        let bundle = format!("{pem}{pem}");
        let peer = new_peer(UpstreamConf {
            addrs: vec!["192.168.1.1:8001".to_string()],
            sni: Some("localhost".to_string()),
            ca: Some(bundle),
            h2_stream_window_size: Some(ByteSize::mib(1)),
            h2_connection_window_size: Some(ByteSize::mib(16)),
            ..Default::default()
        })
        .await;
        assert_eq!(2, peer.options.ca.as_ref().unwrap().len());
        // Pooled connections are keyed by the CA bundle as well.
        assert_ne!(0, peer.group_key);
        assert_eq!(Some(1024 * 1024), peer.options.h2_stream_window_size);
        assert_eq!(
            Some(16 * 1024 * 1024),
            peer.options.h2_connection_window_size
        );

        // Garbage is rejected when the upstream is built, not per request.
        let err = Upstream::new(
            "ca",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                ca: Some(
                    "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----"
                        .to_string(),
                ),
                ..Default::default()
            },
            None,
        )
        .unwrap_err()
        .to_string();
        assert_eq!(true, err.contains("category: ca"), "{err}");
    }

    /// `algo`, `alpn` and the failure status codes are checked when the
    /// upstream is built.
    #[test]
    fn test_new_upstream_rejects_invalid_values() {
        let build = |conf: UpstreamConf| {
            Upstream::new("invalid", &conf, None)
                .expect_err("error")
                .to_string()
        };
        let addrs = vec!["192.168.1.1:8001".to_string()];
        assert_eq!(
            "Common error, category: new_upstream, algo \"random\" is invalid, expected round_robin, least_conn, sticky:<cookie> or hash:<type>[:<key>]",
            build(UpstreamConf {
                addrs: addrs.clone(),
                algo: Some("random".to_string()),
                ..Default::default()
            })
        );
        assert_eq!(
            "Common error, category: new_upstream, algo \"least_conn:x\" is invalid, least_conn takes no parameter",
            build(UpstreamConf {
                addrs: addrs.clone(),
                algo: Some("least_conn:x".to_string()),
                ..Default::default()
            })
        );
        assert_eq!(
            "Common error, category: new_upstream, hash type \"ipv4\" of algo \"hash:ipv4\" is invalid, expected ip, url, path, header, cookie or query",
            build(UpstreamConf {
                addrs: addrs.clone(),
                algo: Some("hash:ipv4".to_string()),
                ..Default::default()
            })
        );
        assert_eq!(
            "Common error, category: new_upstream, alpn \"H3\" is invalid, expected h1, h2 or h2h1",
            build(UpstreamConf {
                addrs: addrs.clone(),
                alpn: Some("h3".to_string()),
                ..Default::default()
            })
        );
        assert_eq!(
            "Common error, category: new_upstream, backend failure status code \"5xx\" is invalid",
            build(UpstreamConf {
                addrs: addrs.clone(),
                backend_failure_status_code: Some("500, 5xx".to_string()),
                ..Default::default()
            })
        );
        // `hash` alone hashes the path; `round_robin` and blank are round robin.
        for algo in ["hash", "hash:path", "round_robin", ""] {
            assert!(
                Upstream::new(
                    "ok",
                    &UpstreamConf {
                        addrs: addrs.clone(),
                        algo: Some(algo.to_string()),
                        ..Default::default()
                    },
                    None
                )
                .is_ok(),
                "{algo}"
            );
        }
    }

    #[test]
    fn test_split_host_port() {
        assert_eq!(("example.com", 80), split_host_port("example.com", 80));
        assert_eq!(
            ("example.com", 8080),
            split_host_port("example.com:8080", 80)
        );
        assert_eq!(("::1", 443), split_host_port("[::1]", 443));
        assert_eq!(("::1", 8443), split_host_port("[::1]:8443", 443));
        assert_eq!(("127.0.0.1", 80), split_host_port("127.0.0.1", 80));
        // a bare IPv6 literal is not a name:port
        assert_eq!(("::1", 80), split_host_port("::1", 80));
        assert_eq!("example.com", host_name("example.com:8080"));
    }

    static TRANSPARENT_DNS_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn test_resolve_host() {
        let _guard = TRANSPARENT_DNS_TEST_LOCK.lock().await;
        assert_eq!(
            Some("127.0.0.1:8080".parse().unwrap()),
            resolve_host("127.0.0.1:8080", 80, false).await
        );
        assert_eq!(
            Some("[::1]:443".parse().unwrap()),
            resolve_host("[::1]", 443, false).await
        );
        // A name is looked up; `ipv4_only` skips its IPv6 addresses.
        let addr = resolve_host("localhost", 80, true).await.unwrap();
        assert_eq!(true, addr.is_ipv4());
        assert_eq!(80, addr.port());
        // Mixed-case lookup hits the same normalized cache entry and applies
        // the caller's port.
        let cached_addr =
            resolve_host("LocalHost:8088", 80, true).await.unwrap();
        assert_eq!(addr.ip(), cached_addr.ip());
        assert_eq!(8088, cached_addr.port());
        assert_eq!(None, resolve_host("nonexistent.invalid", 80, false).await);
    }

    #[test]
    fn test_address_cache_and_dns_cache_helpers() {
        let up = Upstream::new(
            "api",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:8001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!("upstream.api", &*up.span_name);
        let addr: super::BackendAddr = "127.0.0.1:8001".parse().unwrap();
        let first = up.address_of(&addr);
        let second = up.address_of(&addr);
        assert_eq!("127.0.0.1:8001", first.as_ref());
        assert_eq!(true, Arc::ptr_eq(&first, &second));

        let mut buf = [0u8; 256];
        assert_eq!(
            Some("example.com"),
            super::normalize_dns_cache_key("Example.COM", &mut buf)
        );
        assert_eq!(None, super::normalize_dns_cache_key("", &mut buf));
        let overlong = "a".repeat(254);
        assert_eq!(None, super::normalize_dns_cache_key(&overlong, &mut buf));

        let mut entry = super::CachedHostIp::default();
        let v4: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        entry.record(v4, false, 1_000);
        assert_eq!(Some(v4), entry.get(false, 999));
        assert_eq!(Some(v4), entry.get(true, 999));
        assert_eq!(None, entry.get(false, 1_000));
        assert_eq!(true, entry.is_expired(1_000));
    }

    /// A transparent upstream resolves the request's host itself: an IP
    /// literal (with or without a port) directly, a name through the
    /// resolver, and a host that does not resolve is `None` rather than a
    /// panic inside pingora's peer constructor.
    /// Regression: a transparent upstream sends each request where the
    /// request points and has no addresses to list, yet one without any
    /// was refused - while the documentation writes it as `addrs = []`.
    #[test]
    fn test_transparent_upstream_needs_no_addrs() {
        let conf = |discovery: Option<&str>| UpstreamConf {
            addrs: vec![],
            discovery: discovery.map(|value| value.to_string()),
            ..Default::default()
        };
        let up = Upstream::new("passthrough", &conf(Some("transparent")), None)
            .unwrap();
        assert_eq!(true, up.is_transparent());
        // Any other upstream still needs them.
        let err = Upstream::new("empty", &conf(None), None)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert_eq!(true, err.contains("upstream addrs is empty"), "{err}");
    }

    #[tokio::test]
    async fn test_transparent_peer() {
        let _guard = TRANSPARENT_DNS_TEST_LOCK.lock().await;
        let peer_for = async |host: &str| {
            let input_header =
                format!("GET /vicanso/pingap HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let mock_io = Builder::new().read(input_header.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let up = Upstream::new(
                "transparent",
                &UpstreamConf {
                    addrs: vec!["transparent".to_string()],
                    discovery: Some("transparent".to_string()),
                    sni: Some("$host".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            assert_eq!(true, up.is_transparent());
            let mut client_ip = None;
            up.new_http_peer(&session, &mut client_ip, true).await
        };
        let peer = peer_for("127.0.0.1:19999").await.unwrap();
        assert_eq!("127.0.0.1:19999", peer.address().to_string());
        assert_eq!("127.0.0.1", peer.sni);
        let peer = peer_for("[::1]:8443").await.unwrap();
        assert_eq!("[::1]:8443", peer.address().to_string());
        // tls on (sni set), so the default port is 443
        let peer = peer_for("127.0.0.1").await.unwrap();
        assert_eq!("127.0.0.1:443", peer.address().to_string());
        let peer = peer_for("localhost").await.unwrap();
        assert_eq!(443, peer.address().as_inet().unwrap().port());
        assert_eq!(true, peer_for("nonexistent.invalid").await.is_none());
        assert_eq!(true, peer_for("example.com:notaport:1").await.is_none());
    }

    #[test]
    fn test_upstream_stats_update_timing() {
        // Static discovery refreshes the backends while the upstream is
        // built, so pingora's timings are available right away.
        let up = Upstream::new(
            "timing",
            &UpstreamConf {
                addrs: vec!["192.168.1.1:8001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let stats = up.stats();
        assert_eq!(true, stats.discovery_duration.is_some());
        assert_eq!(true, stats.selector_build_duration.is_some());
    }

    #[test]
    fn test_get_upstreams_processing_connected() {
        let mut tmp_upstream = Upstream::new(
            "test",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        tmp_upstream.processing = AtomicI32::new(10);
        let upstream = Arc::new(tmp_upstream);

        let upstream_provider = Arc::new(TmpProvider { upstream });

        let stat = upstream_provider.get_all_stats();

        assert_eq!(1, stat.len());
        assert_eq!(10, stat.get("test").unwrap().processing);
    }

    #[test]
    fn test_get_upstream_healthy_status() {
        let tmp_upstream = Upstream::new(
            "test",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let upstream_provider = Arc::new(TmpProvider {
            upstream: Arc::new(tmp_upstream),
        });
        let status = upstream_provider.healthy_status();
        assert_eq!(1, status.len());
        // no health check, so is healthy
        assert_eq!(1, status.get("test").unwrap().healthy);

        let tmp_upstream = Upstream::new(
            "ip",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                algo: Some("hash:ip".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let upstream_provider = Arc::new(TmpProvider {
            upstream: Arc::new(tmp_upstream),
        });
        let status = upstream_provider.healthy_status();
        assert_eq!(1, status.len());
        // no health check, so is healthy
        assert_eq!(1, status.get("ip").unwrap().healthy);
    }

    #[test]
    fn test_new_ahash_upstreams() {
        let mut tmp_upstream = Upstream::new(
            "test",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        tmp_upstream.processing = AtomicI32::new(10);
        let upstream = Arc::new(tmp_upstream);
        let upstream_provider = Arc::new(TmpProvider { upstream });

        let mut upstream_configs = HashMap::new();
        upstream_configs.insert(
            "test".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
        );
        let (upstreams, updated_upstreams) = new_ahash_upstreams(
            &upstream_configs,
            upstream_provider.clone(),
            None,
        )
        .unwrap();
        assert_eq!(0, updated_upstreams.len());
        assert_eq!(1, upstreams.len());
        assert_eq!(true, upstreams.contains_key("test"));

        // new upstream address
        let mut upstream_configs = HashMap::new();
        upstream_configs.insert(
            "test".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5002".to_string()],
                ..Default::default()
            },
        );
        let (upstreams, updated_upstreams) = new_ahash_upstreams(
            &upstream_configs,
            upstream_provider.clone(),
            None,
        )
        .unwrap();
        assert_eq!(1, updated_upstreams.len());
        assert_eq!(1, upstreams.len());
        assert_eq!(true, upstreams.contains_key("test"));

        // new upstream, remove old upstream
        let mut upstream_configs = HashMap::new();
        upstream_configs.insert(
            "test1".to_string(),
            UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
        );
        let (upstreams, updated_upstreams) =
            new_ahash_upstreams(&upstream_configs, upstream_provider, None)
                .unwrap();

        assert_eq!(1, updated_upstreams.len());
        assert_eq!(1, upstreams.len());
        assert_eq!(false, upstreams.contains_key("test"));
        assert_eq!(true, upstreams.contains_key("test1"));
    }

    // A certificate (`O=Pingap Test, CN=test-client`), its key, and a key
    // that is not its.
    // spellchecker:off
    const CLIENT_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBiTCCAS+gAwIBAgIUNClp5P/VCqYvyxD/pG2zGGDTQlEwCgYIKoZIzj0EAwIw\nGTEXMBUGA1UEAwwOcGluZ2FwIHRlc3QgY2EwHhcNMjYxMDA3MDk0MzQyWhcNMzYx\nMDA0MDk0MzQyWjAsMRQwEgYDVQQKDAtQaW5nYXAgVGVzdDEUMBIGA1UEAwwLdGVz\ndC1jbGllbnQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQP4q5L3ngZ+aX9Ii7v\nI7ySNugQuzvMBIkx0DvmW9IYtpSKfrRvP10t0xSwQU3Xv4wslFixRT4mTfQNVgJD\n52Ato0IwQDAdBgNVHQ4EFgQU1Z/2+9o7WTm1B5SiK6o3qGsoPgswHwYDVR0jBBgw\nFoAU4inB1pEJmanbIh8o64KLxrKqtdgwCgYIKoZIzj0EAwIDSAAwRQIhAL5oqSvF\n56C0NkEz2nIdK6Ni8UET4SqhR6RzAshJRDNwAiByIrZeLMG/rOHoUs81cXF5u+k/\nxOuznx6ERPEBpBhckQ==\n-----END CERTIFICATE-----";
    const CLIENT_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQglS0KcPHC4A6RJNrv\nNPChq2wQ+7PN0djBzWtgIPYfNH6hRANCAAQP4q5L3ngZ+aX9Ii7vI7ySNugQuzvM\nBIkx0DvmW9IYtpSKfrRvP10t0xSwQU3Xv4wslFixRT4mTfQNVgJD52At\n-----END PRIVATE KEY-----";
    const OTHER_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgT8m71ZSr1d7aRQne\nvfBqeCN68I7nyA2UxSfsgUk76puhRANCAARJFiTBKupuS2Xrz5daZAAegLjc/0uc\nDQffoibr1IvEsihSvW74Qh9DMq8qRp3405Yh46Ag4F+Jy6kixZvvJHd5\n-----END PRIVATE KEY-----";
    // spellchecker:on

    /// `client_cert` and `client_key`: what a backend that asks its
    /// clients for a certificate is shown.
    #[test]
    fn test_new_client_cert() {
        let conf = |cert: Option<&str>, key: Option<&str>| UpstreamConf {
            addrs: vec!["127.0.0.1:5001".to_string()],
            sni: Some("api.example.com".to_string()),
            client_cert: cert.map(str::to_string),
            client_key: key.map(str::to_string),
            ..Default::default()
        };
        // Shown in a handshake, which an upstream without `sni` has none
        // of.
        assert_eq!(
            "Common error, category: client_cert, client_cert needs an upstream that uses TLS (set sni)",
            new_client_cert(&UpstreamConf {
                sni: None,
                ..conf(Some(CLIENT_CERT), Some(CLIENT_KEY))
            })
            .err()
            .unwrap()
            .to_string()
        );
        // Two upstreams that show different certificates never share a
        // connection, also when the certificates have the same serial.
        let key_of = |cert: Option<&str>| {
            ca_group_key(&UpstreamConf {
                client_cert: cert.map(str::to_string),
                ..Default::default()
            })
        };
        assert_eq!(0, key_of(None));
        assert_eq!(false, key_of(Some("a")) == key_of(Some("b")));
        assert_eq!(false, key_of(Some("a")) == 0);

        // On-disk CA or client_cert rotation changes ca_group_key so keepalive
        // pools do not reuse connections from the prior CA or client cert.
        struct TempFile(std::path::PathBuf);
        impl Drop for TempFile {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ca_file = TempFile(
            std::env::temp_dir().join(format!("pingap-ca-group-{unique}.pem")),
        );
        std::fs::write(&ca_file.0, CLIENT_CERT).unwrap();
        let ca_conf = UpstreamConf {
            ca: Some(ca_file.0.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let group_v1 = ca_group_key(&ca_conf);
        std::fs::write(&ca_file.0, format!("{CLIENT_CERT}\n")).unwrap();
        let group_v2 = ca_group_key(&ca_conf);
        assert_ne!(group_v1, group_v2);
        assert_eq!(true, new_client_cert(&conf(None, None)).unwrap().is_none());
        assert_eq!(
            true,
            new_client_cert(&conf(Some(" "), Some("")))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            true,
            new_client_cert(&conf(Some(CLIENT_CERT), Some(CLIENT_KEY)))
                .unwrap()
                .is_some()
        );
        // As base64, the way the other certificates of a configuration
        // may be written.
        let encoded = pingap_util::base64_encode(CLIENT_CERT);
        assert_eq!(
            true,
            new_client_cert(&conf(Some(&encoded), Some(CLIENT_KEY)))
                .unwrap()
                .is_some()
        );

        let error = |cert: Option<&str>, key: Option<&str>| {
            new_client_cert(&conf(cert, key)).err().unwrap().to_string()
        };
        let prefix = "Common error, category: client_cert, ";
        for (cert, key) in [(Some(CLIENT_CERT), None), (None, Some(CLIENT_KEY))]
        {
            assert_eq!(
                format!("{prefix}client_cert and client_key are set together"),
                error(cert, key)
            );
        }
        // Found when the upstream is made, not by each connection.
        assert_eq!(
            true,
            error(Some(CLIENT_CERT), Some(OTHER_KEY)).starts_with(&format!(
                "{prefix}client_key is not the key of client_cert"
            )),
        );
        assert_eq!(
            format!("{prefix}no private key found in client_key"),
            error(Some(CLIENT_CERT), Some(CLIENT_CERT))
        );
        assert_eq!(
            true,
            error(Some(CLIENT_KEY), Some(CLIENT_KEY)).starts_with(&format!(
                "{prefix}no certificate found in client_cert"
            )),
        );

        // And it is on the peer of a request.
        assert_eq!(
            true,
            Upstream::new(
                "mtls",
                &conf(Some(CLIENT_CERT), Some(OTHER_KEY)),
                None
            )
            .is_err()
        );
    }

    /// The peer of a request carries the certificate, and with
    /// `sni = "$host"` asks the backend for the host the client asked
    /// for - on any upstream, not only a transparent one.
    #[tokio::test]
    async fn test_peer_has_client_cert_and_host_sni() {
        let upstream = |sni: &str, algo: Option<&str>| {
            Upstream::new(
                "mtls",
                &UpstreamConf {
                    addrs: vec!["127.0.0.1:5001".to_string()],
                    sni: Some(sni.to_string()),
                    algo: algo.map(str::to_string),
                    client_cert: Some(CLIENT_CERT.to_string()),
                    client_key: Some(CLIENT_KEY.to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap()
        };
        let peer = async |upstream: &Upstream, headers: &str| {
            let input = format!("GET / HTTP/1.1\r\n{headers}\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            upstream
                .new_http_peer(&session, &mut None, false)
                .await
                .unwrap()
        };
        let fixed = upstream("backend.internal", None);
        let p = peer(&fixed, "Host: api.example.com\r\n").await;
        assert_eq!("backend.internal", p.sni);
        assert_eq!(true, p.client_cert_key.is_some());

        for algo in [None, Some("hash:ip")] {
            let by_host = upstream("$host", algo);
            let p = peer(&by_host, "Host: api.example.com:8443\r\n").await;
            assert_eq!("api.example.com", p.sni, "{algo:?}");
            assert_eq!(true, p.is_tls());
            // One spelling of a name, so one pool of connections.
            let p = peer(&by_host, "Host: Other.Example.com.\r\n").await;
            assert_eq!("other.example.com", p.sni, "{algo:?}");

            // Regression: without a name to ask for there was a peer all
            // the same, with an empty one - which the OpenSSL backend
            // connects to without looking at the certificate at all.
            for headers in
                ["", "Host:\r\n", "Host: 10.1.1.1\r\n", "Host: [::1]:443\r\n"]
            {
                let input = format!("GET / HTTP/1.1\r\n{headers}\r\n");
                let mock_io = Builder::new().read(input.as_bytes()).build();
                let mut session = Session::new_h1(Box::new(mock_io));
                session.read_request().await.unwrap();
                assert_eq!(
                    true,
                    by_host
                        .new_http_peer(&session, &mut None, false)
                        .await
                        .is_none(),
                    "{algo:?} {headers:?}"
                );
            }
        }
        // A name that is configured is the name, whatever the request.
        let p = peer(&fixed, "").await;
        assert_eq!("backend.internal", p.sni);
        // Without one nothing is presented.
        let plain = Upstream::new(
            "plain",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:5001".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let p = peer(&plain, "Host: api.example.com\r\n").await;
        assert_eq!(true, p.client_cert_key.is_none());
        assert_eq!(false, p.is_tls());
    }

    #[test]
    fn test_selection_load_balancer() {
        let round_robin = new_load_balancer(
            "test",
            &UpstreamConf {
                discovery: Some("dns".to_string()),
                addrs: vec!["127.0.0.1:3000".to_string()],
                update_frequency: Some(Duration::from_secs(5)),
                health_check: Some(
                    "http://127.0.0.1:3000/?check_frequency=3s".to_string(),
                ),
                ..Default::default()
            },
            None,
            super::LoadBalancerBuildParams {
                first_round: &Arc::new(FirstRound::new()),
                slow_start: None,
                seed_initial_warm: true,
                client_cert_key: None,
                gate: Arc::default(),
                initial_enablement: None,
            },
        )
        .unwrap();
        let (update_frequency, health_check_frequency) =
            round_robin.lb.get_health_frequency();
        assert_eq!(Duration::from_secs(5), update_frequency);
        assert_eq!(Duration::from_secs(3), health_check_frequency);

        let consistent = new_load_balancer(
            "test",
            &UpstreamConf {
                discovery: Some("dns".to_string()),
                algo: Some("hash:ip".to_string()),
                addrs: vec!["127.0.0.1:3000".to_string()],
                update_frequency: Some(Duration::from_secs(10)),
                health_check: Some(
                    "http://127.0.0.1:3000/?check_frequency=2s".to_string(),
                ),
                ..Default::default()
            },
            None,
            super::LoadBalancerBuildParams {
                first_round: &Arc::new(FirstRound::new()),
                slow_start: None,
                seed_initial_warm: true,
                client_cert_key: None,
                gate: Arc::default(),
                initial_enablement: None,
            },
        )
        .unwrap();
        let (update_frequency, health_check_frequency) =
            consistent.lb.get_health_frequency();
        assert_eq!(Duration::from_secs(10), update_frequency);
        assert_eq!(Duration::from_secs(2), health_check_frequency);
    }

    /// Regression: a period under one second was a period of zero ticks,
    /// due on the first tick only.
    #[test]
    fn test_is_due() {
        let tick = Duration::from_secs(10);
        let due = |frequency: Duration| -> Vec<u32> {
            (0..7)
                .filter(|count| super::is_due(*count, frequency, tick))
                .collect()
        };
        let every_tick: Vec<u32> = (0..7).collect();
        // Shorter than a tick: every tick, which is as often as it gets.
        assert_eq!(every_tick, due(Duration::from_millis(500)));
        assert_eq!(every_tick, due(Duration::ZERO));
        assert_eq!(every_tick, due(Duration::from_secs(3)));
        assert_eq!(every_tick, due(Duration::from_secs(10)));
        // Rounded up to whole ticks.
        assert_eq!(vec![0, 2, 4, 6], due(Duration::from_secs(11)));
        assert_eq!(vec![0, 2, 4, 6], due(Duration::from_secs(20)));
        assert_eq!(vec![0, 3, 6], due(Duration::from_millis(20_001)));
        assert_eq!(vec![0, 6], due(Duration::from_secs(60)));
    }
    /// Whether the upstream's only backend is currently ready.
    fn only_backend_ready(up: &Upstream) -> bool {
        let backends = up.get_backends().unwrap();
        let set = backends.get_backend();
        assert_eq!(1, set.len());
        backends.ready(set.iter().next().unwrap())
    }

    /// Regression: with one healthy backend out of five, nearly every
    /// request got a 503. A selection stopped after four candidates, and a
    /// refused round-robin selection moved the counter on by five, so each
    /// request skipped the same backend.
    #[tokio::test]
    async fn test_select_reaches_the_only_healthy_backend() {
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        // Ports with nothing listening on them, and one that answers.
        let dead: Vec<String> = (0..4)
            .map(|_| {
                let listener =
                    std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                listener.local_addr().unwrap().to_string()
            })
            .collect();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let alive = listener.local_addr().unwrap().to_string();

        for algo in [None, Some("hash:url".to_string())] {
            // The healthy backend at every position of the list.
            for position in 0..=dead.len() {
                let mut addrs = dead.clone();
                addrs.insert(position, alive.clone());
                let up = Upstream::new(
                    "one-healthy",
                    &UpstreamConf {
                        addrs,
                        algo: algo.clone(),
                        health_check: Some(
                            "tcp://127.0.0.1?connection_timeout=1s".to_string(),
                        ),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap();
                up.run_health_check().await.unwrap();

                let mut client_ip = None;
                for _ in 0..20 {
                    let peer = up
                        .new_http_peer(&session, &mut client_ip, false)
                        .await
                        .unwrap_or_else(|| {
                            panic!("no backend, algo {algo:?} at {position}")
                        });
                    assert_eq!(alive, peer.address().to_string());
                }
            }
        }
    }

    /// Listeners for the health check of a test to find, and their
    /// addresses.
    fn listening(count: usize) -> (Vec<std::net::TcpListener>, Vec<String>) {
        let listeners: Vec<_> = (0..count)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let addrs = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().to_string())
            .collect();
        (listeners, addrs)
    }

    /// A session to ask an upstream for a peer with.
    async fn request_session() -> Session {
        let mock_io = Builder::new()
            .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        session
    }

    /// The peer of an attempt of a request that `failed` backends have
    /// failed already.
    async fn peer_after(
        up: &Upstream,
        session: &Session,
        failed: &[String],
    ) -> Option<String> {
        up.new_http_peer_for(
            session,
            PeerAttempt {
                client_ip: &mut None,
                count_processing: false,
                failed,
                inflight: None,
                sticky_cookie: None,
                location: None,
            },
        )
        .await
        .map(|peer| peer.address().to_string())
    }

    /// Regression: a retry was chosen like a first attempt. By a hash
    /// that is the backend that has just failed, every time; by round
    /// robin it is whenever the count comes round to it.
    #[tokio::test]
    async fn test_retry_goes_to_another_backend() {
        let session = request_session().await;
        let (_listeners, addrs) = listening(3);
        for algo in ["round_robin", "hash:url", "least_conn"] {
            let up = Upstream::new(
                "retry",
                &UpstreamConf {
                    addrs: addrs.clone(),
                    algo: Some(algo.to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            up.run_health_check().await.unwrap();
            let first = peer_after(&up, &session, &[]).await.unwrap();
            let mut failed = vec![first.clone()];
            for _ in 0..20 {
                let second = peer_after(&up, &session, &failed).await.unwrap();
                assert_eq!(true, second != first, "{algo}: {second}");
            }
            // And to the one that is left when two have failed.
            let second = peer_after(&up, &session, &failed).await.unwrap();
            failed.push(second);
            let third = peer_after(&up, &session, &failed).await.unwrap();
            assert_eq!(false, failed.contains(&third), "{algo}");
            // With none left it is one of them again, not no backend:
            // an upstream of one backend is retried on that backend.
            failed.push(third);
            let again = peer_after(&up, &session, &failed).await;
            assert_eq!(true, again.is_some(), "{algo}");
        }
    }

    /// `least_conn`: the backend with the fewest requests in flight for
    /// its weight, and each in turn while they are level.
    #[tokio::test]
    async fn test_least_conn() {
        let session = request_session().await;
        let (_listeners, addrs) = listening(3);
        let up = Upstream::new(
            "least",
            &UpstreamConf {
                addrs: vec![
                    addrs[0].clone(),
                    addrs[1].clone(),
                    format!("{} 2", addrs[2]),
                ],
                algo: Some("least_conn".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        up.run_health_check().await.unwrap();
        let attempt = async |slot: &mut Option<InflightGuard>| {
            up.new_http_peer_for(
                &session,
                PeerAttempt {
                    client_ip: &mut None,
                    count_processing: false,
                    failed: &[],
                    inflight: Some(slot),
                    sticky_cookie: None,
                    location: None,
                },
            )
            .await
            .map(|peer| peer.address().to_string())
            .unwrap()
        };

        // Nothing in flight, one request after another: round robin by
        // the weights. Regression: each in turn, one each, whatever its
        // weight - a third of the requests for half of the capacity.
        let mut seen = vec![];
        for _ in 0..8 {
            let mut slot = None;
            seen.push(attempt(&mut slot).await);
        }
        let idle = |addr: &str| {
            seen.iter().filter(|item| item.as_str() == addr).count()
        };
        assert_eq!(
            (2, 2, 4),
            (idle(&addrs[0]), idle(&addrs[1]), idle(&addrs[2])),
            "{seen:?}"
        );

        // Requests that stay: eight of them are two each on the backends
        // of weight one and four on the one of weight two.
        let mut held = vec![];
        let mut chosen = vec![];
        for _ in 0..8 {
            let mut slot = None;
            chosen.push(attempt(&mut slot).await);
            held.push(slot);
        }
        let count = |addr: &str| {
            chosen.iter().filter(|item| item.as_str() == addr).count()
        };
        assert_eq!(
            (2, 2, 4),
            (count(&addrs[0]), count(&addrs[1]), count(&addrs[2])),
            "{chosen:?}"
        );
        // One of them ends: the next request takes its place.
        let ended = chosen.swap_remove(0);
        drop(held.swap_remove(0));
        let mut slot = None;
        assert_eq!(ended, attempt(&mut slot).await);
        // A request that is tried again is counted on its new backend
        // and no longer on the one before.
        let before = attempt(&mut slot).await;
        let counts = up.least_conn.as_ref().unwrap();
        let total = || -> u32 {
            counts
                .counts
                .iter()
                .map(|item| item.value().load(Ordering::Relaxed))
                .sum()
        };
        assert_eq!(8, total(), "{before}");
        drop(slot);
        drop(held);
        assert_eq!(0, total());
    }

    #[tokio::test]
    async fn test_least_conn_large_cluster_p2c() {
        let session = request_session().await;
        let (_listeners, addrs) = listening(P2C_BACKEND_THRESHOLD + 8);
        let up = Upstream::new(
            "least-p2c",
            &UpstreamConf {
                addrs: addrs.clone(),
                algo: Some("least_conn".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        up.run_health_check().await.unwrap();

        let mut held = Vec::new();
        for _ in 0..64 {
            let mut slot = None;
            let peer = up
                .new_http_peer_for(
                    &session,
                    PeerAttempt {
                        client_ip: &mut None,
                        count_processing: false,
                        failed: &[],
                        inflight: Some(&mut slot),
                        sticky_cookie: None,
                        location: None,
                    },
                )
                .await
                .unwrap();
            assert_eq!(true, addrs.contains(&peer.address().to_string()));
            held.push(slot);
        }
        let counts = up.least_conn.as_ref().unwrap();
        let total: u32 = counts
            .counts
            .iter()
            .map(|item| item.value().load(Ordering::Relaxed))
            .sum();
        assert_eq!(64, total);
        drop(held);
        let after: u32 = counts
            .counts
            .iter()
            .map(|item| item.value().load(Ordering::Relaxed))
            .sum();
        assert_eq!(0, after);
    }

    /// `sticky:<cookie>`: a client stays on the backend it was given
    /// first, by a cookie the upstream hands out itself.
    #[tokio::test]
    async fn test_sticky() {
        let (_listeners, addrs) = listening(3);
        let new = || {
            let up = Upstream::new(
                "sticky",
                &UpstreamConf {
                    addrs: addrs.clone(),
                    algo: Some("sticky:route".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            assert_eq!(Some("route".to_string()), up.sticky);
            up
        };
        let up = new();
        up.run_health_check().await.unwrap();
        // The backend of a request with these cookies that `failed` have
        // failed already, and the cookie to give the client.
        let attempt = async |up: &Upstream, cookie: &str, failed: &[String]| {
            let header = if cookie.is_empty() {
                String::new()
            } else {
                format!("Cookie: {cookie}\r\n")
            };
            let input =
                format!("GET / HTTP/1.1\r\nHost: github.com\r\n{header}\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut set_cookie = None;
            let peer = up
                .new_http_peer_for(
                    &session,
                    PeerAttempt {
                        client_ip: &mut None,
                        count_processing: false,
                        failed,
                        inflight: None,
                        sticky_cookie: Some(&mut set_cookie),
                        location: None,
                    },
                )
                .await
                .unwrap();
            (peer.address().to_string(), set_cookie)
        };

        // No cookie yet: a backend by round robin, and its cookie.
        let (first, cookie) = attempt(&up, "", &[]).await;
        let cookie = cookie.unwrap();
        let (name, id) = cookie.split_once('=').unwrap();
        assert_eq!("route", name);
        assert_eq!(16, id.len(), "{cookie}");
        assert_eq!(true, id.bytes().all(|byte| byte.is_ascii_hexdigit()));
        // With it: that backend, every time, and nothing to set.
        for _ in 0..10 {
            assert_eq!(
                (first.clone(), None),
                attempt(&up, &format!("theme=dark; {cookie}"), &[]).await
            );
        }
        // Without it the others get their turn: it is round robin.
        let mut seen = vec![];
        for _ in 0..6 {
            seen.push(attempt(&up, "", &[]).await.0);
        }
        for addr in addrs.iter() {
            assert_eq!(
                2,
                seen.iter().filter(|item| *item == addr).count(),
                "{seen:?}"
            );
        }
        // The cookie says the same of a backend in every process that
        // serves the upstream.
        let other = new();
        other.run_health_check().await.unwrap();
        assert_eq!((first.clone(), None), attempt(&other, &cookie, &[]).await);

        // A cookie that names no backend of this upstream - one that is
        // gone, or nothing at all - is a client without one.
        for stale in ["route=0000000000000001", "route=not-a-number", "route="]
        {
            let (_, set_cookie) = attempt(&up, stale, &[]).await;
            assert_eq!(true, set_cookie.is_some(), "{stale}");
        }
        // The backend it names has just failed this request: another one,
        // and the cookie that goes with it.
        let (second, moved) =
            attempt(&up, &cookie, std::slice::from_ref(&first)).await;
        assert_eq!(true, second != first);
        let moved = moved.unwrap();
        assert_eq!(true, moved != cookie);
        assert_eq!((second, None), attempt(&up, &moved, &[]).await);

        // The name is all that follows the first colon, here as where
        // the cookie is read: `sticky:route:a;b` used to pass for its
        // `route` and then look for a cookie `route:a;b`.
        for algo in [
            "sticky",
            "sticky:",
            "sticky: ",
            "sticky:a b",
            "sticky:a;b",
            "sticky:route:a;b",
            "sticky:route:x",
        ] {
            let error = Upstream::new(
                "sticky",
                &UpstreamConf {
                    addrs: addrs.clone(),
                    algo: Some(algo.to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap_err()
            .to_string();
            assert_eq!(
                true,
                error.contains("expected sticky:<cookie name>"),
                "{algo}: {error}"
            );
        }
    }

    /// `fail_open`: with no backend that is healthy, one of them is taken
    /// all the same.
    #[tokio::test]
    async fn test_fail_open() {
        let session = request_session().await;
        // Ports with nothing listening on them.
        let dead: Vec<String> = (0..2)
            .map(|_| {
                let listener =
                    std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                listener.local_addr().unwrap().to_string()
            })
            .collect();
        for algo in ["round_robin", "hash:url", "least_conn"] {
            for fail_open in [None, Some(true)] {
                let up = Upstream::new(
                    "fail-open",
                    &UpstreamConf {
                        addrs: dead.clone(),
                        algo: Some(algo.to_string()),
                        fail_open,
                        health_check: Some(
                            "tcp://127.0.0.1?connection_timeout=1s".to_string(),
                        ),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap();
                up.run_health_check().await.unwrap();
                let peer = peer_after(&up, &session, &[]).await;
                assert_eq!(
                    fail_open.is_some(),
                    peer.is_some(),
                    "{algo} {fail_open:?}"
                );
                // And another one for the retry.
                if let Some(first) = peer {
                    let second =
                        peer_after(&up, &session, std::slice::from_ref(&first))
                            .await;
                    assert_eq!(true, second.is_some_and(|addr| addr != first));
                }
                // Regression: without a key they take turns. Chosen by
                // the round robin that the refused selections had moved
                // on, every request went to the same backend.
                if fail_open.is_some() && algo == "round_robin" {
                    let mut seen = vec![];
                    for _ in 0..10 {
                        seen.push(
                            peer_after(&up, &session, &[]).await.unwrap(),
                        );
                    }
                    for addr in dead.iter() {
                        assert_eq!(
                            5,
                            seen.iter().filter(|item| *item == addr).count(),
                            "{algo}: {seen:?}"
                        );
                    }
                }
            }
        }
    }

    /// `sticky` with `fail_open` and no backend that is healthy: a
    /// client stays on the backend of its cookie. Taken in turn like a
    /// client without one, it was moved with every request and given a
    /// new cookie each time.
    #[tokio::test]
    async fn test_sticky_fail_open_keeps_the_backend() {
        // Ports with nothing listening on them.
        let dead: Vec<String> = (0..3)
            .map(|_| {
                let listener =
                    std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                listener.local_addr().unwrap().to_string()
            })
            .collect();
        let up = Upstream::new(
            "sticky-fail-open",
            &UpstreamConf {
                addrs: dead.clone(),
                algo: Some("sticky:route".to_string()),
                fail_open: Some(true),
                health_check: Some(
                    "tcp://127.0.0.1?connection_timeout=1s".to_string(),
                ),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        up.run_health_check().await.unwrap();
        let attempt = async |cookie: &str, failed: &[String]| {
            let header = if cookie.is_empty() {
                String::new()
            } else {
                format!("Cookie: {cookie}\r\n")
            };
            let input =
                format!("GET / HTTP/1.1\r\nHost: github.com\r\n{header}\r\n");
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut set_cookie = None;
            let peer = up
                .new_http_peer_for(
                    &session,
                    PeerAttempt {
                        client_ip: &mut None,
                        count_processing: false,
                        failed,
                        inflight: None,
                        sticky_cookie: Some(&mut set_cookie),
                        location: None,
                    },
                )
                .await
                .unwrap();
            (peer.address().to_string(), set_cookie)
        };
        // Without a cookie: one of them, in turn, and its cookie.
        let (first, cookie) = attempt("", &[]).await;
        let cookie = cookie.unwrap();
        let mut seen = vec![];
        for _ in 0..6 {
            seen.push(attempt("", &[]).await.0);
        }
        for addr in dead.iter() {
            assert_eq!(
                2,
                seen.iter().filter(|item| *item == addr).count(),
                "{seen:?}"
            );
        }
        // With it: that backend, every time, and nothing to set.
        for _ in 0..6 {
            assert_eq!((first.clone(), None), attempt(&cookie, &[]).await);
        }
        // Unless it has just failed this request: another, with its
        // cookie.
        let (second, moved) =
            attempt(&cookie, std::slice::from_ref(&first)).await;
        assert_eq!(true, second != first);
        assert_eq!(true, moved.is_some_and(|moved| moved != cookie));
    }

    /// The round run before a new upstream is switched in keeps a dead
    /// backend out even with `failure` above 1; after that first round the
    /// configured threshold applies again.
    #[tokio::test]
    async fn test_first_health_check_round_is_decisive() {
        // A port with nothing listening on it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let up = Upstream::new(
            "first-round",
            &UpstreamConf {
                addrs: vec![addr.to_string()],
                health_check: Some(format!(
                    "tcp://{addr}?connection_timeout=1s&failure=3"
                )),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        // pingora starts every backend healthy.
        assert_eq!(true, only_backend_ready(&up));

        // One failed check in the first round is enough.
        up.run_health_check().await.unwrap();
        assert_eq!(false, only_backend_ready(&up));

        // The backend comes up and recovers on the next round.
        let listener = std::net::TcpListener::bind(addr).unwrap();
        up.run_health_check().await.unwrap();
        assert_eq!(true, only_backend_ready(&up));

        // It goes away again: now `failure = 3` applies, so one failed
        // round does not flip it.
        drop(listener);
        up.run_health_check().await.unwrap();
        assert_eq!(true, only_backend_ready(&up));
    }

    #[tokio::test]
    async fn test_select_tcp_peer_round_robin_failover_least_conn_and_hash() {
        // 1. Round robin + failover skip list + PROXY protocol version
        let rr = Upstream::new(
            "tcp_rr",
            &UpstreamConf {
                addrs: vec![
                    "127.0.0.1:7001".to_string(),
                    "127.0.0.1:7002".to_string(),
                ],
                send_proxy_protocol: Some("v2".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let p1 = rr.select_tcp_peer(None, &[], true).unwrap();
        assert_eq!(
            Some(super::ProxyProtocolVersion::V2),
            p1.send_proxy_protocol
        );
        assert_eq!(1, rr.stats().processing);
        let p2 = rr
            .select_tcp_peer(None, &[p1.addr_str.to_string()], false)
            .unwrap();
        assert_ne!(p1.addr_str, p2.addr_str);
        assert_eq!(0, rr.completed());

        // 2. Least conn tracks in-flight guard and skips failed backend
        let lc = Upstream::new(
            "tcp_lc",
            &UpstreamConf {
                addrs: vec![
                    "127.0.0.1:7011".to_string(),
                    "127.0.0.1:7012".to_string(),
                ],
                algo: Some("least_conn".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let held = lc.select_tcp_peer(None, &[], false).unwrap();
        assert_eq!(true, held.inflight.is_some());
        let next = lc.select_tcp_peer(None, &[], false).unwrap();
        assert_ne!(held.addr_str, next.addr_str);
        drop(held);
        drop(next);

        // 3. Consistent hash distributes stably by client_ip
        let hashed = Upstream::new(
            "tcp_hash",
            &UpstreamConf {
                addrs: vec![
                    "127.0.0.1:7021".to_string(),
                    "127.0.0.1:7022".to_string(),
                ],
                algo: Some("hash:ip".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let a = hashed
            .select_tcp_peer(Some("10.1.2.3"), &[], false)
            .unwrap();
        let b = hashed
            .select_tcp_peer(Some("10.1.2.3"), &[], false)
            .unwrap();
        assert_eq!(a.addr_str, b.addr_str);
    }

    #[tokio::test]
    async fn test_circuit_breaker_auto_enables_backend_stats() {
        let session = request_session().await;
        let (_listeners, addrs) = listening(1);
        let addr = addrs[0].clone();

        // When enable_backend_stats is unset (None), configuring a circuit
        // breaker enables backend_stats automatically so failures trip it.
        let up = Upstream::new(
            "circuit-auto-stats",
            &UpstreamConf {
                addrs: vec![addr.clone()],
                circuit_break_max_consecutive_failures: Some(2),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(true, up.backend_stats.is_some());
        assert_eq!(true, up.circuit_breaker_states.is_some());

        up.on_response(&addr, http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(Some(&0), up.stats().circuit_states.get(&addr));
        assert_eq!(
            true,
            up.new_http_peer(&session, &mut None, false).await.is_some()
        );

        up.on_response(&addr, http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(Some(&1), up.stats().circuit_states.get(&addr));
        assert_eq!(
            true,
            up.new_http_peer(&session, &mut None, false).await.is_none()
        );

        // An explicit enable_backend_stats = false is still respected.
        let disabled = Upstream::new(
            "circuit-disabled-stats",
            &UpstreamConf {
                addrs: vec![addr.clone()],
                enable_backend_stats: Some(false),
                circuit_break_max_consecutive_failures: Some(2),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(false, disabled.backend_stats.is_some());
        disabled.on_response(&addr, http::StatusCode::INTERNAL_SERVER_ERROR);
        disabled.on_response(&addr, http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(Some(&0), disabled.stats().circuit_states.get(&addr));
        assert_eq!(
            true,
            disabled
                .new_http_peer(&session, &mut None, false)
                .await
                .is_some()
        );
    }

    #[test]
    fn test_select_least_conn_exact_with_small_and_large_sets() {
        for count in [4usize, 20usize] {
            let addrs: Vec<String> = (0..count)
                .map(|i| format!("127.0.0.1:{}", 18000 + i))
                .collect();
            let up = Upstream::new(
                &format!("lc-{count}"),
                &UpstreamConf {
                    addrs: addrs.clone(),
                    algo: Some("least_conn".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            let first = up.select_tcp_peer(None, &[], false).unwrap();
            let second = up.select_tcp_peer(None, &[], false).unwrap();
            assert_ne!(first.addr_str, second.addr_str);
            // Retry skips the failed backend even when SmallVec spills (>16).
            let retried = up
                .select_tcp_peer(None, &[first.addr_str.to_string()], false)
                .unwrap();
            assert_ne!(first.addr_str, retried.addr_str);
        }
    }

    #[tokio::test]
    async fn test_slow_start_ramp_curve() {
        use super::{SLOW_START_FULL_BPS, SlowStart};

        let ss = SlowStart::new(Duration::from_millis(200));
        let b1: super::BackendAddr = "127.0.0.1:9101"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        let b2: super::BackendAddr = "127.0.0.1:9102"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();

        // Unknown / initial healthy backends are warm at 100%.
        assert_eq!(SLOW_START_FULL_BPS, ss.ramp_bps(&b1));
        ss.record_initial_healthy(&b1);
        assert_eq!(SLOW_START_FULL_BPS, ss.ramp_bps(&b1));

        // Failure + pass after first round triggers warmup from ~10%.
        ss.mark_down(&b1);
        ss.on_check_pass(&b1);
        let initial_bps = ss.ramp_bps(&b1);
        assert!(
            (1_000..=3_000).contains(&initial_bps),
            "expected ~10% initially, got {initial_bps}"
        );

        // Brand-new backend seen after first round also triggers warmup.
        ss.on_check_pass(&b2);
        let b2_bps = ss.ramp_bps(&b2);
        assert!(
            (1_000..=3_000).contains(&b2_bps),
            "expected ~10% for new backend, got {b2_bps}"
        );

        // Once slow_start duration elapses, ramp reaches 100% and resets to 0.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(SLOW_START_FULL_BPS, ss.ramp_bps(&b1));
        assert_eq!(
            0,
            ss.states
                .get(&b1)
                .unwrap()
                .recovered_at_ms
                .load(Ordering::Relaxed)
        );
    }

    #[tokio::test]
    async fn test_slow_start_startup_backends_warm() {
        let session = request_session().await;
        let (_listeners, addrs) = listening(2);
        let up = Upstream::new(
            "ss-startup",
            &UpstreamConf {
                addrs: addrs.clone(),
                slow_start: Some(Duration::from_secs(30)),
                health_check: Some(
                    "tcp://127.0.0.1?connection_timeout=1s".to_string(),
                ),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        up.run_health_check().await.unwrap();

        let ss = up.slow_start.as_ref().unwrap();
        for addr in &addrs {
            let parsed: super::BackendAddr =
                addr.parse::<std::net::SocketAddr>().unwrap().into();
            assert_eq!(super::SLOW_START_FULL_BPS, ss.ramp_bps(&parsed));
        }

        let mut counts = HashMap::new();
        for _ in 0..20 {
            let peer = peer_after(&up, &session, &[]).await.unwrap();
            *counts.entry(peer).or_insert(0usize) += 1;
        }
        assert_eq!(Some(&10), counts.get(&addrs[0]), "{counts:?}");
        assert_eq!(Some(&10), counts.get(&addrs[1]), "{counts:?}");
    }

    #[tokio::test]
    async fn test_slow_start_recovered_and_new_backend_round_robin_and_sticky()
    {
        let session = request_session().await;
        let alive = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_warm = alive.local_addr().unwrap().to_string();
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_recover = dead_listener.local_addr().unwrap().to_string();
        drop(dead_listener);

        let up = Upstream::new(
            "ss-rr",
            &UpstreamConf {
                addrs: vec![addr_warm.clone(), addr_recover.clone()],
                slow_start: Some(Duration::from_secs(30)),
                health_check: Some(
                    "tcp://127.0.0.1?connection_timeout=1s".to_string(),
                ),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        // Round 1: addr_warm is healthy & warm, addr_recover is down.
        up.run_health_check().await.unwrap();
        assert_eq!(addr_warm, peer_after(&up, &session, &[]).await.unwrap());

        // Bring addr_recover online and run Round 2.
        let _recovered_listener =
            std::net::TcpListener::bind(&addr_recover).unwrap();
        up.run_health_check().await.unwrap();

        let ss = up.slow_start.as_ref().unwrap();
        let warm_key: super::BackendAddr =
            addr_warm.parse::<std::net::SocketAddr>().unwrap().into();
        let rec_key: super::BackendAddr =
            addr_recover.parse::<std::net::SocketAddr>().unwrap().into();
        assert_eq!(super::SLOW_START_FULL_BPS, ss.ramp_bps(&warm_key));
        assert!(ss.ramp_bps(&rec_key) < 2_000);

        let mut warm_hits = 0usize;
        let mut rec_hits = 0usize;
        for _ in 0..40 {
            let chosen = peer_after(&up, &session, &[]).await.unwrap();
            if chosen == addr_warm {
                warm_hits += 1;
            } else if chosen == addr_recover {
                rec_hits += 1;
            }
        }
        assert!(
            warm_hits >= 30 && (1..=10).contains(&rec_hits),
            "expected ~10% on recovered backend, got warm={warm_hits}, rec={rec_hits}"
        );

        // L4 TCP RoundRobin also throttles the warming backend.
        let mut tcp_warm = 0usize;
        let mut tcp_rec = 0usize;
        for _ in 0..40 {
            let peer = up.select_tcp_peer(None, &[], false).unwrap();
            if peer.addr_str.as_ref() == addr_warm {
                tcp_warm += 1;
            } else {
                tcp_rec += 1;
            }
        }
        assert!(
            tcp_warm >= 30 && (1..=10).contains(&tcp_rec),
            "expected ~10% TCP on recovered backend, got warm={tcp_warm}, rec={tcp_rec}"
        );

        // Brand-new backend seen after first_round starts warming automatically.
        let new_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_new = new_listener.local_addr().unwrap().to_string();
        let new_key: super::BackendAddr =
            addr_new.parse::<std::net::SocketAddr>().unwrap().into();
        let mut dyn_backends = std::collections::BTreeSet::new();
        dyn_backends.insert(pingora::lb::Backend::new(&addr_warm).unwrap());
        dyn_backends.insert(pingora::lb::Backend::new(&addr_new).unwrap());
        let first_round = Arc::new(FirstRound::new());
        let dyn_ss = Arc::new(super::SlowStart::new(Duration::from_secs(30)));
        // Round 1 only checks addr_warm.
        dyn_ss.record_initial_healthy(&warm_key);
        first_round.finish();
        // Round 2 checks addr_new for the first time after first_round.
        dyn_ss.on_check_pass(&new_key);
        assert_eq!(super::SLOW_START_FULL_BPS, dyn_ss.ramp_bps(&warm_key));
        assert!(dyn_ss.ramp_bps(&new_key) < 2_000);

        // Sticky: existing valid cookie stays pinned to warming backend; new
        // clients without cookie mostly go to warm backend.
        let sticky_up = Upstream::new(
            "ss-sticky",
            &UpstreamConf {
                addrs: vec![addr_warm.clone(), addr_recover.clone()],
                algo: Some("sticky:route".to_string()),
                slow_start: Some(Duration::from_secs(30)),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        sticky_up.run_health_check().await.unwrap();
        sticky_up
            .slow_start
            .as_ref()
            .unwrap()
            .note_recovered(&rec_key);

        let rec_backend = pingora::lb::Backend::new(&addr_recover).unwrap();
        let rec_cookie =
            format!("route={:016x}", super::backend_id(&rec_backend));
        let sticky_req = format!(
            "GET / HTTP/1.1\r\nHost: github.com\r\nCookie: {rec_cookie}\r\n\r\n"
        );
        for _ in 0..10 {
            let mock_io = Builder::new().read(sticky_req.as_bytes()).build();
            let mut s = Session::new_h1(Box::new(mock_io));
            s.read_request().await.unwrap();
            let mut set_cookie = None;
            let peer = sticky_up
                .new_http_peer_for(
                    &s,
                    PeerAttempt {
                        client_ip: &mut None,
                        count_processing: false,
                        failed: &[],
                        inflight: None,
                        sticky_cookie: Some(&mut set_cookie),
                        location: None,
                    },
                )
                .await
                .unwrap();
            assert_eq!(addr_recover, peer.address().to_string());
            assert_eq!(None, set_cookie);
        }

        let mut new_warm = 0usize;
        let mut new_rec = 0usize;
        for _ in 0..40 {
            let mut set_cookie = None;
            let peer = sticky_up
                .new_http_peer_for(
                    &session,
                    PeerAttempt {
                        client_ip: &mut None,
                        count_processing: false,
                        failed: &[],
                        inflight: None,
                        sticky_cookie: Some(&mut set_cookie),
                        location: None,
                    },
                )
                .await
                .unwrap();
            assert!(set_cookie.is_some());
            if peer.address().to_string() == addr_warm {
                new_warm += 1;
            } else {
                new_rec += 1;
            }
        }
        assert!(
            new_warm >= 30 && new_rec <= 10,
            "sticky new clients should favor warm backend: warm={new_warm}, rec={new_rec}"
        );
    }

    #[tokio::test]
    async fn test_slow_start_least_conn_weight_one() {
        let session = request_session().await;
        let alive = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_warm = alive.local_addr().unwrap().to_string();
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_recover = dead_listener.local_addr().unwrap().to_string();
        drop(dead_listener);

        let up = Upstream::new(
            "ss-lc",
            &UpstreamConf {
                addrs: vec![addr_warm.clone(), addr_recover.clone()],
                algo: Some("least_conn".to_string()),
                slow_start: Some(Duration::from_secs(30)),
                health_check: Some(
                    "tcp://127.0.0.1?connection_timeout=1s".to_string(),
                ),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        up.run_health_check().await.unwrap();
        let _recovered_listener =
            std::net::TcpListener::bind(&addr_recover).unwrap();
        up.run_health_check().await.unwrap();

        // Concurrent held requests: weight=1 warming backend scales at ~10% capacity.
        let mut held = Vec::new();
        let mut warm_held = 0usize;
        let mut rec_held = 0usize;
        for _ in 0..22 {
            let mut slot = None;
            let peer = up
                .new_http_peer_for(
                    &session,
                    PeerAttempt {
                        client_ip: &mut None,
                        count_processing: false,
                        failed: &[],
                        inflight: Some(&mut slot),
                        sticky_cookie: None,
                        location: None,
                    },
                )
                .await
                .unwrap();
            if peer.address().to_string() == addr_warm {
                warm_held += 1;
            } else {
                rec_held += 1;
            }
            held.push(slot);
        }
        assert!(
            warm_held >= 18 && (1..=4).contains(&rec_held),
            "held least_conn should scale weight=1 by 10x: warm={warm_held}, rec={rec_held}"
        );
        drop(held);

        // Serial requests (inflight == 0): level tie-breaker also ramps smoothly.
        let mut warm_serial = 0usize;
        let mut rec_serial = 0usize;
        for _ in 0..40 {
            let mut slot = None;
            let peer = up
                .new_http_peer_for(
                    &session,
                    PeerAttempt {
                        client_ip: &mut None,
                        count_processing: false,
                        failed: &[],
                        inflight: Some(&mut slot),
                        sticky_cookie: None,
                        location: None,
                    },
                )
                .await
                .unwrap();
            if peer.address().to_string() == addr_warm {
                warm_serial += 1;
            } else {
                rec_serial += 1;
            }
        }
        assert!(
            warm_serial >= 30 && rec_serial <= 10,
            "serial least_conn should throttle warming backend: warm={warm_serial}, rec={rec_serial}"
        );
    }

    #[tokio::test]
    async fn test_slow_start_single_healthy_warming_backend_never_503s() {
        let session = request_session().await;
        for algo in ["round_robin", "least_conn"] {
            for fail_open in [None, Some(true)] {
                let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let addr_dead = l1.local_addr().unwrap().to_string();
                let second_dead =
                    std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let addr_warming =
                    second_dead.local_addr().unwrap().to_string();
                drop(second_dead);
                let up = Upstream::new(
                    "ss-single-healthy",
                    &UpstreamConf {
                        addrs: vec![addr_dead.clone(), addr_warming.clone()],
                        algo: Some(algo.to_string()),
                        fail_open,
                        slow_start: Some(Duration::from_secs(30)),
                        health_check: Some(
                            "tcp://127.0.0.1?connection_timeout=1s&failure=1"
                                .to_string(),
                        ),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap();
                // Round 1: addr_dead is up, addr_warming is down.
                up.run_health_check().await.unwrap();

                // Flip: addr_dead goes down, addr_warming comes up (warming!).
                drop(l1);
                let _l2 = std::net::TcpListener::bind(&addr_warming).unwrap();
                up.run_health_check().await.unwrap();

                for i in 0..30 {
                    let chosen =
                        peer_after(&up, &session, &[]).await.unwrap_or_else(|| {
                            panic!(
                                "slow_start must never 503 on single healthy backend ({algo}, fail_open={fail_open:?}, req={i})"
                            )
                        });
                    assert_eq!(
                        addr_warming, chosen,
                        "must not fail_open onto unhealthy backend ({algo}, fail_open={fail_open:?})"
                    );
                    let tcp = up.select_tcp_peer(None, &[], false).unwrap();
                    assert_eq!(addr_warming, tcp.addr_str.as_ref());
                }
            }
        }
    }

    #[tokio::test]
    async fn test_slow_start_circuit_breaker_and_consistent_hash() {
        let session = request_session().await;
        let (_listeners, addrs) = listening(2);

        // Circuit breaker transition OPEN -> HALF_OPEN -> CLOSED triggers slow start.
        let up = Upstream::new(
            "ss-cb",
            &UpstreamConf {
                addrs: addrs.clone(),
                slow_start: Some(Duration::from_secs(30)),
                circuit_break_max_consecutive_failures: Some(2),
                circuit_break_open_duration: Some(Duration::from_millis(20)),
                circuit_break_half_open_consecutive_success_threshold: Some(1),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        up.on_response(&addrs[1], http::StatusCode::INTERNAL_SERVER_ERROR);
        up.on_response(&addrs[1], http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(Some(&1), up.stats().circuit_states.get(&addrs[1]));

        tokio::time::sleep(Duration::from_millis(30)).await;
        let cb_states = up.circuit_breaker_states.as_ref().unwrap();
        let backend_1 = pingora::lb::Backend::new(&addrs[1]).unwrap();
        assert!(up.accept_backend(&backend_1, true));
        assert_eq!(Some(&2), up.stats().circuit_states.get(&addrs[1]));

        up.on_response(&addrs[1], http::StatusCode::OK);
        assert_eq!(0, cb_states.get_state_code(&addrs[1]));
        let bps_1 = up.slow_start.as_ref().unwrap().ramp_bps(&backend_1.addr);
        assert!(
            bps_1 < 2_000,
            "expected slow start after CB close, got {bps_1}"
        );

        let mut hits_0 = 0usize;
        let mut hits_1 = 0usize;
        for _ in 0..40 {
            let chosen = peer_after(&up, &session, &[]).await.unwrap();
            if chosen == addrs[0] {
                hits_0 += 1;
            } else {
                hits_1 += 1;
            }
        }
        assert!(
            hits_0 >= 30 && hits_1 <= 10,
            "CB recovery should throttle backend 1: b0={hits_0}, b1={hits_1}"
        );

        // Consistent hash must NOT be throttled by slow_start.
        let hashed = Upstream::new(
            "ss-hash",
            &UpstreamConf {
                addrs: addrs.clone(),
                algo: Some("hash:ip".to_string()),
                slow_start: Some(Duration::from_secs(30)),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let first = hashed
            .select_tcp_peer(Some("192.0.2.42"), &[], false)
            .unwrap();
        hashed
            .slow_start
            .as_ref()
            .unwrap()
            .note_recovered(&first.addr);
        for _ in 0..10 {
            let next = hashed
                .select_tcp_peer(Some("192.0.2.42"), &[], false)
                .unwrap();
            assert_eq!(first.addr_str, next.addr_str);
        }
    }

    #[tokio::test]
    async fn test_least_conn_p2c_skew_weights_and_slow_start() {
        let session = request_session().await;
        let count = P2C_BACKEND_THRESHOLD + 8;
        let (mut listeners, addrs) = listening(count);

        // 32 weight=1 backends (0..32) + 8 weight=3 backends (32..40).
        let weighted_addrs: Vec<String> = addrs
            .iter()
            .enumerate()
            .map(|(idx, addr)| {
                if idx >= P2C_BACKEND_THRESHOLD {
                    format!("{addr} 3")
                } else {
                    addr.clone()
                }
            })
            .collect();
        let up = Upstream::new(
            "least-p2c-skew-weight",
            &UpstreamConf {
                addrs: weighted_addrs,
                algo: Some("least_conn".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        up.run_health_check().await.unwrap();

        // Skew 0..32 (weight=1) with inflight=12 and half of weight=3 (32..36)
        // with inflight=36 (weighted load = 12), while keeping 36..40 (weight=3)
        // lightly loaded (inflight=1 => weighted load = 1/3). Every backend has
        // inflight >= 1 so P2C always draws two candidates and compares load.
        let super::SelectionLb::RoundRobin(lb) = &up.lb else {
            panic!("expected RoundRobin load balancer");
        };
        let set = lb.backends().get_backend();
        let counts = up.least_conn.as_ref().unwrap();
        let skewed_w1: std::collections::HashSet<&str> = addrs
            [..P2C_BACKEND_THRESHOLD]
            .iter()
            .map(String::as_str)
            .collect();
        let skewed_w3: std::collections::HashSet<&str> = addrs
            [P2C_BACKEND_THRESHOLD..P2C_BACKEND_THRESHOLD + 4]
            .iter()
            .map(String::as_str)
            .collect();
        let light_w3: std::collections::HashSet<&str> = addrs
            [P2C_BACKEND_THRESHOLD + 4..]
            .iter()
            .map(String::as_str)
            .collect();

        for backend in set.iter() {
            let addr = backend.addr.to_string();
            let initial = if skewed_w1.contains(addr.as_str()) {
                12
            } else if skewed_w3.contains(addr.as_str()) {
                36
            } else {
                1
            };
            counts.of(backend, &set).store(initial, Ordering::Relaxed);
        }

        let mut light_w3_hits = 0usize;
        let mut skewed_w3_hits = 0usize;
        let mut skewed_w1_hits = 0usize;
        for _ in 0..2_000 {
            let mut slot = None;
            let peer = up
                .new_http_peer_for(
                    &session,
                    PeerAttempt {
                        client_ip: &mut None,
                        count_processing: false,
                        failed: &[],
                        inflight: Some(&mut slot),
                        sticky_cookie: None,
                        location: None,
                    },
                )
                .await
                .unwrap();
            let addr = peer.address().to_string();
            if light_w3.contains(addr.as_str()) {
                light_w3_hits += 1;
            } else if skewed_w3.contains(addr.as_str()) {
                skewed_w3_hits += 1;
            } else if skewed_w1.contains(addr.as_str()) {
                skewed_w1_hits += 1;
            }
            drop(slot);
        }
        // Under WRR alone light_w3 and skewed_w3 have identical weights (4 * 3 = 12 each,
        // 21.4% share). With 44/56 weight overloaded at load=12, two-choice P2C yields
        // P(light_w3)=38.75% (~775/2000) vs P(skewed_w3)=16.58% (~332/2000, 2.34x ratio).
        assert!(
            light_w3_hits * 2 > skewed_w3_hits * 3 && light_w3_hits >= 600,
            "P2C should avoid skewed weight=3 backends: light_w3={light_w3_hits}, skewed_w3={skewed_w3_hits}, skewed_w1={skewed_w1_hits}"
        );

        // Reset to uniform equal inflight=1 across all 40 backends: weight=3
        // backends (8 of 40) carry 24/56 (~43%) of WRR weight AND lower
        // weighted_load (1/3 vs 1/1), so they dominate weight=1 backends per node.
        for backend in set.iter() {
            counts.of(backend, &set).store(1, Ordering::Relaxed);
        }
        let mut w3_total = 0usize;
        let mut w1_total = 0usize;
        for _ in 0..320 {
            let mut slot = None;
            let peer = up
                .new_http_peer_for(
                    &session,
                    PeerAttempt {
                        client_ip: &mut None,
                        count_processing: false,
                        failed: &[],
                        inflight: Some(&mut slot),
                        sticky_cookie: None,
                        location: None,
                    },
                )
                .await
                .unwrap();
            let addr = peer.address().to_string();
            if skewed_w1.contains(addr.as_str()) {
                w1_total += 1;
            } else {
                w3_total += 1;
            }
            drop(slot);
        }
        // Per-backend average: w3_total/8 vs w1_total/32 must be strongly > 3x.
        assert!(
            w3_total * 32 > w1_total * 8 * 4,
            "weight=3 backends should win significantly more per backend under P2C: w3={w3_total}, w1={w1_total}"
        );

        // P2C + slow_start: 8 recovered backends warming at 10% must be throttled
        // relative to 32 already-warm backends.
        let ss_up = Upstream::new(
            "least-p2c-slow-start",
            &UpstreamConf {
                addrs: addrs.clone(),
                algo: Some("least_conn".to_string()),
                slow_start: Some(Duration::from_secs(30)),
                health_check: Some(
                    "tcp://127.0.0.1?connection_timeout=1s".to_string(),
                ),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        ss_up.run_health_check().await.unwrap();
        // Drop last 8 listeners so they fail health check, then bring them back up.
        let down_addrs: Vec<String> = addrs[P2C_BACKEND_THRESHOLD..].to_vec();
        listeners.truncate(P2C_BACKEND_THRESHOLD);
        ss_up.run_health_check().await.unwrap();
        let _rebound: Vec<_> = down_addrs
            .iter()
            .map(|a| std::net::TcpListener::bind(a).unwrap())
            .collect();
        ss_up.run_health_check().await.unwrap();

        let warming_set: std::collections::HashSet<&str> =
            down_addrs.iter().map(String::as_str).collect();
        let mut warm_hits = 0usize;
        let mut warming_hits = 0usize;
        for _ in 0..400 {
            let mut slot = None;
            let peer = ss_up
                .new_http_peer_for(
                    &session,
                    PeerAttempt {
                        client_ip: &mut None,
                        count_processing: false,
                        failed: &[],
                        inflight: Some(&mut slot),
                        sticky_cookie: None,
                        location: None,
                    },
                )
                .await
                .unwrap();
            let addr = peer.address().to_string();
            if warming_set.contains(addr.as_str()) {
                warming_hits += 1;
            } else {
                warm_hits += 1;
            }
            drop(slot);
        }
        assert!(
            warm_hits >= 350 && warming_hits <= 50,
            "P2C + slow_start should throttle warming backends: warm={warm_hits}, warming={warming_hits}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_transparent_dns_cache_concurrent_ttl_expiry_and_eviction() {
        use std::net::IpAddr;

        let _guard = TRANSPARENT_DNS_TEST_LOCK.lock().await;
        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                super::TRANSPARENT_DNS_CACHE
                    .retain(|k, _| !k.starts_with("dns-test-"));
            }
        }
        let _cleanup = Cleanup;

        super::TRANSPARENT_DNS_CACHE.clear();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // 1. Expired entry returns None on lookup; fresh entry returns Some(ip).
        let now = pingap_core::now_ms();
        let mut expired = super::CachedHostIp::default();
        expired.record(ip, false, now.saturating_sub(1));
        super::TRANSPARENT_DNS_CACHE
            .insert(Box::from("dns-test-expired.invalid"), expired);
        assert_eq!(
            None,
            super::lookup_cached_host_ip("dns-test-expired.invalid", false)
        );
        super::store_cached_host_ip("dns-test-live.invalid", ip, false);
        assert_eq!(
            Some(ip),
            super::lookup_cached_host_ip("dns-test-live.invalid", false)
        );

        // 2. When len >= MAX_TRANSPARENT_DNS_ENTRIES with expired entries present,
        // `store_cached_host_ip` retains live entries and prunes expired ones.
        super::TRANSPARENT_DNS_CACHE.clear();
        let past = pingap_core::now_ms().saturating_sub(10);
        let future = pingap_core::now_ms().saturating_add(60_000);
        for i in 0..2_000 {
            let mut e = super::CachedHostIp::default();
            e.record(ip, false, past);
            super::TRANSPARENT_DNS_CACHE
                .insert(Box::from(format!("dns-test-old-{i}.invalid")), e);
        }
        for i in 0..(super::MAX_TRANSPARENT_DNS_ENTRIES - 2_000) {
            let mut e = super::CachedHostIp::default();
            e.record(ip, false, future);
            super::TRANSPARENT_DNS_CACHE
                .insert(Box::from(format!("dns-test-keep-{i}.invalid")), e);
        }
        assert_eq!(
            super::MAX_TRANSPARENT_DNS_ENTRIES,
            super::TRANSPARENT_DNS_CACHE.len()
        );
        super::store_cached_host_ip("dns-test-after-retain.invalid", ip, false);
        assert_eq!(
            super::MAX_TRANSPARENT_DNS_ENTRIES - 2_000 + 1,
            super::TRANSPARENT_DNS_CACHE.len()
        );
        assert_eq!(
            Some(ip),
            super::lookup_cached_host_ip("dns-test-keep-0.invalid", false)
        );
        assert_eq!(
            Some(ip),
            super::lookup_cached_host_ip(
                "dns-test-after-retain.invalid",
                false
            )
        );

        // 3. When all 4096 entries are live (none expired), crossing the cap
        // clears the table and inserts the new entry cleanly.
        for i in 0..1_999 {
            let mut e = super::CachedHostIp::default();
            e.record(ip, false, future);
            super::TRANSPARENT_DNS_CACHE
                .insert(Box::from(format!("dns-test-fill-{i}.invalid")), e);
        }
        assert_eq!(
            super::MAX_TRANSPARENT_DNS_ENTRIES,
            super::TRANSPARENT_DNS_CACHE.len()
        );
        super::store_cached_host_ip("dns-test-overflow.invalid", ip, false);
        assert_eq!(1, super::TRANSPARENT_DNS_CACHE.len());
        assert_eq!(
            Some(ip),
            super::lookup_cached_host_ip("dns-test-overflow.invalid", false)
        );

        // 4. Concurrent reads/writes across the 4096 cap do not deadlock/panic
        // and leave the map bounded.
        let mut tasks = Vec::new();
        for tid in 0..8 {
            tasks.push(tokio::spawn(async move {
                let ip: IpAddr =
                    format!("127.0.0.{}", (tid % 250) + 1).parse().unwrap();
                for i in 0..800 {
                    let host = format!("dns-test-c-{tid}-{i}.invalid");
                    super::store_cached_host_ip(&host, ip, i % 2 == 0);
                    let _ = super::lookup_cached_host_ip(&host, i % 2 == 0);
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert!(
            super::TRANSPARENT_DNS_CACHE.len()
                <= super::MAX_TRANSPARENT_DNS_ENTRIES + 8,
            "cache len exceeded bound: {}",
            super::TRANSPARENT_DNS_CACHE.len()
        );
    }

    struct MapProvider(HashMap<String, Arc<Upstream>>);

    impl UpstreamProvider for MapProvider {
        fn get(&self, name: &str) -> Option<Arc<Upstream>> {
            self.0.get(name).cloned()
        }

        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }

    struct RecordingNotification {
        events: Arc<
            std::sync::Mutex<
                Vec<(pingap_core::NotificationLevel, String, String)>,
            >,
        >,
    }

    #[async_trait::async_trait]
    impl pingap_core::Notification for RecordingNotification {
        async fn notify(&self, data: pingap_core::NotificationData) {
            self.events.lock().unwrap().push((
                data.level,
                data.title,
                data.message,
            ));
        }
    }

    async fn spawn_http_server(
        respond_ok: Arc<AtomicBool>,
        hits: Arc<std::sync::atomic::AtomicUsize>,
    ) -> String {
        use tokio::io::AsyncWriteExt;
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                hits.fetch_add(1, Ordering::Relaxed);
                let ok = respond_ok.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    let body = if ok {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                            .as_slice()
                    } else {
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
                            .as_slice()
                    };
                    let _ = stream.write_all(body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        addr
    }

    async fn spawn_stalling_server(
        hits: Arc<std::sync::atomic::AtomicUsize>,
    ) -> String {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                hits.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _stream = stream;
                    tokio::time::sleep(Duration::from_millis(350)).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn test_endpoint_refresh_preserves_state_slow_start_and_gates_dead_added()
     {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sender: Arc<pingap_core::NotificationSender> =
            Arc::new(Box::new(RecordingNotification {
                events: events.clone(),
            }));

        let alive1_ok = Arc::new(AtomicBool::new(true));
        let alive1_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let alive1 =
            spawn_http_server(alive1_ok.clone(), alive1_hits.clone()).await;

        let alive2_ok = Arc::new(AtomicBool::new(true));
        let alive2_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let alive2 =
            spawn_http_server(alive2_ok.clone(), alive2_hits.clone()).await;

        let slow_dead_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let slow_dead = spawn_stalling_server(slow_dead_hits.clone()).await;

        let added_ok = Arc::new(AtomicBool::new(true));
        let added_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let added_healthy =
            spawn_http_server(added_ok.clone(), added_hits.clone()).await;

        let added_dead_ok = Arc::new(AtomicBool::new(false));
        let added_dead_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let added_dead =
            spawn_http_server(added_dead_ok.clone(), added_dead_hits.clone())
                .await;

        let added_dead2_ok = Arc::new(AtomicBool::new(false));
        let added_dead2_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let added_dead2 =
            spawn_http_server(added_dead2_ok.clone(), added_dead2_hits.clone())
                .await;

        let hc_url = "http://127.0.0.1/?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2".to_string();
        let mut conf = UpstreamConf {
            addrs: vec![alive1.clone(), alive2.clone(), slow_dead.clone()],
            algo: Some("least_conn".to_string()),
            slow_start: Some(Duration::from_secs(30)),
            health_check: Some(hc_url.clone()),
            circuit_break_max_consecutive_failures: Some(2),
            circuit_break_open_duration: Some(Duration::from_secs(30)),
            enable_backend_stats: Some(true),
            enable_tracer: Some(true),
            ..Default::default()
        };

        let old_up = Arc::new(
            Upstream::new("api", &conf, Some(sender.clone())).unwrap(),
        );
        old_up.run_health_check().await.unwrap();
        assert_eq!(1, slow_dead_hits.load(Ordering::Relaxed));

        // Seed runtime state on surviving & departed backends.
        old_up.processing.store(7, Ordering::Relaxed);
        let backends_snapshot = old_up.get_backends().unwrap().get_backend();
        let b_alive1 = backends_snapshot
            .iter()
            .find(|b| b.addr.to_string() == alive1)
            .unwrap()
            .clone();
        let b_slow_dead = backends_snapshot
            .iter()
            .find(|b| b.addr.to_string() == slow_dead)
            .unwrap()
            .clone();
        assert!(old_up.get_backends().unwrap().ready(&b_alive1));
        assert!(!old_up.get_backends().unwrap().ready(&b_slow_dead));

        let inflight_guard = old_up
            .least_conn
            .as_ref()
            .unwrap()
            .of(&b_alive1, &backends_snapshot);
        inflight_guard.store(3, Ordering::Relaxed);
        let stats = old_up.backend_stats.as_ref().unwrap();
        let cb = old_up.circuit_breaker_states.as_ref().unwrap();
        stats.on_transport_failure(&alive1);
        cb.update_state_after_request(&alive1, true, stats);
        stats.on_transport_failure(&alive1);
        cb.update_state_after_request(&alive1, true, stats);
        stats.on_transport_failure(&alive2);
        cb.update_state_after_request(&alive2, true, stats);
        assert_eq!(1, cb.get_state_code(&alive1));
        {
            use pingora::upstreams::peer::Tracing;
            let tracer = old_up.peer_tracer.as_ref().unwrap();
            for _ in 0..4 {
                tracer.on_connected();
            }
        }

        let provider = Arc::new(MapProvider(HashMap::from([(
            "api".to_string(),
            old_up.clone(),
        )])));
        events.lock().unwrap().clear();

        conf.addrs = vec![
            alive1.clone(),
            slow_dead.clone(),
            added_healthy.clone(),
            added_dead.clone(),
            added_dead2.clone(),
        ];
        let prepared = crate::prepare_upstreams(
            &HashMap::from([("api".to_string(), conf)]),
            provider,
            Some(sender),
        )
        .unwrap();
        let (upstreams, updated) = prepared.activate().await;
        assert_eq!(vec!["api".to_string()], updated);
        let new_up = upstreams.get("api").unwrap().clone();

        // Same Arc<Upstream> instance mutated in place.
        assert!(Arc::ptr_eq(&old_up, &new_up));
        // Surviving slow/dead backend was NEVER re-probed.
        assert_eq!(1, slow_dead_hits.load(Ordering::Relaxed));

        // Departed `alive2` removed and pruned immediately.
        let lb_backends = new_up.get_backends().unwrap();
        let new_set = lb_backends.get_backend();
        assert!(!new_set.iter().any(|b| b.addr.to_string() == alive2));
        assert_eq!(0, stats.get_consecutive_failures(&alive2));
        assert_eq!(0, cb.get_state_code(&alive2));

        // Surviving `alive1` kept all state and stays warm at 100%.
        assert_eq!(7, new_up.processing.load(Ordering::Relaxed));
        assert_eq!(3, new_up.least_conn.as_ref().unwrap().load(&b_alive1));
        assert_eq!(2, stats.get_consecutive_failures(&alive1));
        assert_eq!(1, cb.get_state_code(&alive1));
        assert_eq!(4, new_up.connected().unwrap());
        let ss = new_up.slow_start.as_ref().unwrap();
        assert_eq!(super::SLOW_START_FULL_BPS, ss.ramp_bps(&b_alive1.addr));

        // Added healthy backend is ready and ramping via slow_start.
        let b_added_healthy = new_set
            .iter()
            .find(|b| b.addr.to_string() == added_healthy)
            .unwrap()
            .clone();
        assert!(lb_backends.ready(&b_added_healthy));
        assert!(
            ss.ramp_bps(&b_added_healthy.addr) < super::SLOW_START_FULL_BPS
        );

        // Added failing backends start unready and emitted one unhealthy notice each.
        let b_added_dead = new_set
            .iter()
            .find(|b| b.addr.to_string() == added_dead)
            .unwrap()
            .clone();
        let b_added_dead2 = new_set
            .iter()
            .find(|b| b.addr.to_string() == added_dead2)
            .unwrap()
            .clone();
        assert!(!lb_backends.ready(&b_added_dead));
        assert!(!lb_backends.ready(&b_added_dead2));
        let count_status_msgs = |addr: &str, needle: &str| -> usize {
            events
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, _, msg)| {
                    msg.contains(needle) && msg.contains(addr)
                })
                .count()
        };
        assert_eq!(1, count_status_msgs(&added_dead, "becomes unhealthy"));
        assert_eq!(1, count_status_msgs(&added_dead2, "becomes unhealthy"));

        // `added_dead` recovers after 2 consecutive passes; `added_dead2` fails
        // twice so Pingora flips Health false WITHOUT a duplicate unhealthy notice.
        added_dead_ok.store(true, Ordering::Relaxed);
        new_up.check_backends().await;
        // Pass #1 of 2: still gated!
        assert!(!lb_backends.ready(&b_added_dead));
        assert!(!lb_backends.ready(&b_added_dead2));
        assert_eq!(0, count_status_msgs(&added_dead, "becomes healthy"));

        new_up.check_backends().await;
        // Pass #2 of 2: `added_dead` graduates and enters slow_start.
        assert!(lb_backends.ready(&b_added_dead));
        assert!(!new_up.gate.is_gated(&b_added_dead.addr));
        assert!(ss.ramp_bps(&b_added_dead.addr) < super::SLOW_START_FULL_BPS);
        assert_eq!(1, count_status_msgs(&added_dead, "becomes healthy"));
        // `added_dead2` failed twice -> handed off to Pingora Health, NO duplicate notice.
        assert!(!lb_backends.ready(&b_added_dead2));
        assert!(!new_up.gate.is_gated(&b_added_dead2.addr));
        assert_eq!(1, count_status_msgs(&added_dead2, "becomes unhealthy"));
    }

    #[tokio::test]
    async fn test_endpoint_refresh_weight_change_preserves_health() {
        let (_listeners, addrs) = listening(1);
        let dead_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        let alive = addrs[0].clone();

        let mut conf = UpstreamConf {
            addrs: vec![format!("{dead_port} 1"), format!("{alive} 1")],
            health_check: Some(
                "tcp://127.0.0.1?connection_timeout=200ms".to_string(),
            ),
            ..Default::default()
        };
        let up = Arc::new(Upstream::new("weights", &conf, None).unwrap());
        up.run_health_check().await.unwrap();

        let b_set = up.get_backends().unwrap().get_backend();
        let b_dead_w1 = b_set
            .iter()
            .find(|b| b.addr.to_string() == dead_port)
            .unwrap()
            .clone();
        let b_alive_w1 = b_set
            .iter()
            .find(|b| b.addr.to_string() == alive)
            .unwrap()
            .clone();
        assert!(!up.get_backends().unwrap().ready(&b_dead_w1));
        assert!(up.get_backends().unwrap().ready(&b_alive_w1));

        let provider = Arc::new(MapProvider(HashMap::from([(
            "weights".to_string(),
            up.clone(),
        )])));
        conf.addrs = vec![format!("{dead_port} 5"), format!("{alive} 2")];
        let prepared = crate::prepare_upstreams(
            &HashMap::from([("weights".to_string(), conf)]),
            provider,
            None,
        )
        .unwrap();
        let (upstreams, _) = prepared.activate().await;
        let same_up = upstreams.get("weights").unwrap();
        assert!(Arc::ptr_eq(&up, same_up));

        let backends = same_up.get_backends().unwrap();
        let updated_set = backends.get_backend();
        let b_dead_w5 = updated_set
            .iter()
            .find(|b| b.addr.to_string() == dead_port)
            .unwrap()
            .clone();
        let b_alive_w2 = updated_set
            .iter()
            .find(|b| b.addr.to_string() == alive)
            .unwrap()
            .clone();
        assert_eq!(5, b_dead_w5.weight);
        assert_eq!(2, b_alive_w2.weight);
        assert!(!backends.ready(&b_dead_w5));
        assert!(backends.ready(&b_alive_w2));
    }

    #[tokio::test]
    async fn test_endpoint_refresh_rolling_replacement_avoids_503() {
        use tokio::io::AsyncWriteExt;
        let session = request_session().await;

        let listener_b =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap().to_string();
        let probe_started = Arc::new(tokio::sync::Notify::new());
        let allow_reply = Arc::new(tokio::sync::Notify::new());
        let probe_started_bg = probe_started.clone();
        let allow_reply_bg = allow_reply.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener_b.accept().await {
                probe_started_bg.notify_one();
                allow_reply_bg.notified().await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .await;
                let _ = stream.shutdown().await;
            }
        });

        let a_ok = Arc::new(AtomicBool::new(true));
        let a_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let real_a = spawn_http_server(a_ok, a_hits).await;
        let hc_url = "http://127.0.0.1/?connection_timeout=1s&read_timeout=1s"
            .to_string();
        let mut conf = UpstreamConf {
            addrs: vec![real_a.clone()],
            health_check: Some(hc_url),
            ..Default::default()
        };
        let up = Arc::new(Upstream::new("roll", &conf, None).unwrap());
        up.run_health_check().await.unwrap();
        assert_eq!(Some(real_a.clone()), peer_after(&up, &session, &[]).await);

        let provider = Arc::new(MapProvider(HashMap::from([(
            "roll".to_string(),
            up.clone(),
        )])));
        conf.addrs = vec![addr_b.clone()];
        let prepared = crate::prepare_upstreams(
            &HashMap::from([("roll".to_string(), conf)]),
            provider,
            None,
        )
        .unwrap();

        let activate_task =
            tokio::spawn(async move { prepared.activate().await });
        probe_started.notified().await;
        // While B is still being probed, A continues serving with zero 503 gap!
        assert_eq!(Some(real_a), peer_after(&up, &session, &[]).await);

        allow_reply.notify_waiters();
        let (upstreams, _) = activate_task.await.unwrap();
        let updated_up = upstreams.get("roll").unwrap();
        assert!(Arc::ptr_eq(&up, updated_up));
        assert_eq!(Some(addr_b), peer_after(updated_up, &session, &[]).await);
    }

    #[tokio::test]
    async fn test_endpoint_refresh_no_health_check_enables_slow_start() {
        let (_listeners, addrs) = listening(2);
        let mut conf = UpstreamConf {
            addrs: vec![addrs[0].clone()],
            slow_start: Some(Duration::from_secs(30)),
            ..Default::default()
        };
        let up = Arc::new(Upstream::new("nohc", &conf, None).unwrap());
        up.run_health_check().await.unwrap();

        let provider = Arc::new(MapProvider(HashMap::from([(
            "nohc".to_string(),
            up.clone(),
        )])));
        conf.addrs = vec![addrs[0].clone(), addrs[1].clone()];
        let prepared = crate::prepare_upstreams(
            &HashMap::from([("nohc".to_string(), conf)]),
            provider,
            None,
        )
        .unwrap();
        let (upstreams, _) = prepared.activate().await;
        let same_up = upstreams.get("nohc").unwrap();
        assert!(Arc::ptr_eq(&up, same_up));

        let set = same_up.get_backends().unwrap().get_backend();
        let b0 = set.iter().find(|b| b.addr.to_string() == addrs[0]).unwrap();
        let b1 = set.iter().find(|b| b.addr.to_string() == addrs[1]).unwrap();
        assert!(same_up.get_backends().unwrap().ready(b0));
        assert!(same_up.get_backends().unwrap().ready(b1));

        let ss = same_up.slow_start.as_ref().unwrap();
        assert_eq!(super::SLOW_START_FULL_BPS, ss.ramp_bps(&b0.addr));
        assert!(ss.ramp_bps(&b1.addr) < super::SLOW_START_FULL_BPS);
    }

    #[tokio::test]
    async fn test_upstream_rebuild_migrates_state_and_skips_dead_surviving_probes()
     {
        let alive_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let alive =
            spawn_http_server(Arc::new(AtomicBool::new(true)), alive_hits)
                .await;
        let slow_dead_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let slow_dead = spawn_stalling_server(slow_dead_hits.clone()).await;
        let added_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let added_healthy =
            spawn_http_server(Arc::new(AtomicBool::new(true)), added_hits)
                .await;

        let hc_url = "http://127.0.0.1/?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2".to_string();
        let mut conf = UpstreamConf {
            addrs: vec![alive.clone(), slow_dead.clone()],
            algo: Some("least_conn".to_string()),
            slow_start: Some(Duration::from_secs(30)),
            health_check: Some(hc_url),
            circuit_break_max_consecutive_failures: Some(2),
            circuit_break_open_duration: Some(Duration::from_secs(60)),
            enable_backend_stats: Some(true),
            enable_tracer: Some(true),
            read_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };

        let old_up = Arc::new(Upstream::new("rebuild", &conf, None).unwrap());
        old_up.run_health_check().await.unwrap();
        assert_eq!(1, slow_dead_hits.load(Ordering::Relaxed));

        let b_set = old_up.get_backends().unwrap().get_backend();
        let b_alive = b_set
            .iter()
            .find(|b| b.addr.to_string() == alive)
            .unwrap()
            .clone();
        let inflight = old_up.least_conn.as_ref().unwrap().of(&b_alive, &b_set);
        inflight.store(5, Ordering::Relaxed);
        let old_stats = old_up.backend_stats.as_ref().unwrap();
        let old_cb = old_up.circuit_breaker_states.as_ref().unwrap();
        old_stats.on_transport_failure(&alive);
        old_cb.update_state_after_request(&alive, true, old_stats);
        old_stats.on_transport_failure(&alive);
        old_cb.update_state_after_request(&alive, true, old_stats);
        assert_eq!(1, old_cb.get_state_code(&alive));
        {
            use pingora::upstreams::peer::Tracing;
            let tracer = old_up.peer_tracer.as_ref().unwrap();
            for _ in 0..9 {
                tracer.on_connected();
            }
        }

        let provider = Arc::new(MapProvider(HashMap::from([(
            "rebuild".to_string(),
            old_up.clone(),
        )])));
        conf.read_timeout = Some(Duration::from_secs(12));
        conf.circuit_break_open_duration = Some(Duration::from_millis(50));
        conf.addrs =
            vec![alive.clone(), slow_dead.clone(), added_healthy.clone()];

        let prepared = crate::prepare_upstreams(
            &HashMap::from([("rebuild".to_string(), conf.clone())]),
            provider,
            None,
        )
        .unwrap();
        let (upstreams, updated) = prepared.activate().await;
        assert_eq!(vec!["rebuild".to_string()], updated);
        let rebuilt = upstreams.get("rebuild").unwrap().clone();
        assert!(!Arc::ptr_eq(&old_up, &rebuilt));
        // Unchanged health probe spec must NOT re-probe dead surviving backends.
        assert_eq!(1, slow_dead_hits.load(Ordering::Relaxed));
        assert!(!rebuilt.first_round.is_active());

        // Migrated stats, inflight, peer tracer, and clamped circuit breaker.
        assert_eq!(
            2,
            rebuilt
                .backend_stats
                .as_ref()
                .unwrap()
                .get_consecutive_failures(&alive)
        );
        assert_eq!(5, rebuilt.least_conn.as_ref().unwrap().load(&b_alive));
        assert_eq!(9, rebuilt.connected().unwrap());
        let new_cb = rebuilt.circuit_breaker_states.as_ref().unwrap();
        assert_eq!(1, new_cb.get_state_code(&alive));
        tokio::time::sleep(Duration::from_millis(65)).await;
        assert!(new_cb.is_backend_acceptable(&alive));

        // Ready surviving stays warm; dead surviving stays unready; added starts warming.
        let new_backends = rebuilt.get_backends().unwrap();
        let new_set = new_backends.get_backend();
        let new_added = new_set
            .iter()
            .find(|b| b.addr.to_string() == added_healthy)
            .unwrap();
        let new_slow_dead = new_set
            .iter()
            .find(|b| b.addr.to_string() == slow_dead)
            .unwrap();
        assert!(new_backends.ready(&b_alive));
        assert!(!new_backends.ready(new_slow_dead));
        assert!(new_backends.ready(new_added));
        let ss = rebuilt.slow_start.as_ref().unwrap();
        assert_eq!(super::SLOW_START_FULL_BPS, ss.ramp_bps(&b_alive.addr));
        assert!(ss.ramp_bps(&new_added.addr) < super::SLOW_START_FULL_BPS);

        // Implicit switch from IP literal (`static`) to hostname (`dns`) triggers Rebuild.
        let (_, port) = alive.rsplit_once(':').unwrap();
        let dns_provider = Arc::new(MapProvider(HashMap::from([(
            "rebuild".to_string(),
            rebuilt.clone(),
        )])));
        conf.discovery = None;
        conf.addrs = vec![format!("localhost:{port}")];
        let prepared_dns = crate::prepare_upstreams(
            &HashMap::from([("rebuild".to_string(), conf)]),
            dns_provider,
            None,
        )
        .unwrap();
        let (upstreams_dns, _) = prepared_dns.activate().await;
        let dns_rebuilt = upstreams_dns.get("rebuild").unwrap();
        assert!(!Arc::ptr_eq(&rebuilt, dns_rebuilt));
        assert!(!dns_rebuilt.is_static_discovery);
        assert_eq!(
            2,
            dns_rebuilt
                .backend_stats
                .as_ref()
                .unwrap()
                .get_consecutive_failures(&alive)
        );
    }

    #[tokio::test]
    async fn test_prepare_upstreams_atomic_on_error() {
        let conf_ok = UpstreamConf {
            addrs: vec!["127.0.0.1:8101".to_string()],
            ..Default::default()
        };
        let conf_bad_initial = UpstreamConf {
            addrs: vec!["127.0.0.1:8102".to_string()],
            ..Default::default()
        };
        let up_ok = Arc::new(Upstream::new("ok", &conf_ok, None).unwrap());
        let up_bad =
            Arc::new(Upstream::new("bad", &conf_bad_initial, None).unwrap());
        let initial_key = up_ok.current_key();

        let provider = Arc::new(MapProvider(HashMap::from([
            ("ok".to_string(), up_ok.clone()),
            ("bad".to_string(), up_bad.clone()),
        ])));

        let err = crate::prepare_upstreams(
            &HashMap::from([
                (
                    "ok".to_string(),
                    UpstreamConf {
                        addrs: vec!["127.0.0.1:8999".to_string()],
                        ..Default::default()
                    },
                ),
                (
                    "bad".to_string(),
                    UpstreamConf {
                        addrs: vec!["127.0.0.1:8102".to_string()],
                        algo: Some("invalid_algo".to_string()),
                        ..Default::default()
                    },
                ),
            ]),
            provider,
            None,
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("invalid"));

        // `up_ok` has zero mutations after atomic Phase 1 abort.
        assert_eq!(initial_key, up_ok.current_key());
        let set = up_ok.get_backends().unwrap().get_backend();
        assert_eq!(1, set.len());
        assert_eq!(
            "127.0.0.1:8101",
            set.iter().next().unwrap().addr.to_string()
        );
    }

    #[tokio::test]
    async fn test_slow_outlier_circuit_breaker_and_rebuild_migration() {
        use http::StatusCode;
        use pingap_core::UpstreamInstance;

        let addr_slow = "127.0.0.1:8201";
        let addr_fast = "127.0.0.1:8202";
        let mut conf = UpstreamConf {
            addrs: vec![addr_slow.to_string(), addr_fast.to_string()],
            backend_slow_threshold: Some(Duration::from_millis(100)),
            circuit_break_max_consecutive_failures: Some(2),
            circuit_break_open_duration: Some(Duration::from_millis(60)),
            circuit_break_half_open_consecutive_success_threshold: Some(2),
            slow_start: Some(Duration::from_secs(5)),
            ..Default::default()
        };
        let up = Arc::new(Upstream::new("slow_cb", &conf, None).unwrap());
        assert!(up.has_slow_threshold());
        assert!(up.backend_stats.is_some());

        // Response within threshold does not trip consecutive failures.
        up.on_response_with_latency(
            addr_slow,
            StatusCode::OK,
            Some(Duration::from_millis(100)),
        );
        assert_eq!(
            0,
            up.backend_stats
                .as_ref()
                .unwrap()
                .get_consecutive_failures(addr_slow)
        );

        // Two slow 200 OK headers trip consecutive-failure breaker -> Open.
        up.on_response_with_latency(
            addr_slow,
            StatusCode::OK,
            Some(Duration::from_millis(150)),
        );
        up.on_response_with_latency(
            addr_slow,
            StatusCode::OK,
            Some(Duration::from_millis(150)),
        );
        let cb = up.circuit_breaker_states.as_ref().unwrap();
        assert_eq!(1, cb.get_state_code(addr_slow));

        // After open duration, HalfOpen lets probes through; a slow probe reopens.
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert!(cb.is_backend_acceptable_str(addr_slow));
        assert_eq!(2, cb.get_state_code(addr_slow));
        up.on_response_with_latency(
            addr_slow,
            StatusCode::OK,
            Some(Duration::from_millis(150)),
        );
        assert_eq!(1, cb.get_state_code(addr_slow));

        // After another open duration, fast probes close the breaker and trigger slow_start.
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert!(cb.is_backend_acceptable_str(addr_slow));
        up.on_response_with_latency(
            addr_slow,
            StatusCode::OK,
            Some(Duration::from_millis(20)),
        );
        assert!(cb.is_backend_acceptable_str(addr_slow));
        up.on_response_with_latency(
            addr_slow,
            StatusCode::OK,
            Some(Duration::from_millis(20)),
        );
        assert_eq!(0, cb.get_state_code(addr_slow));
        let slow_addr: super::BackendAddr =
            addr_slow.parse::<std::net::SocketAddr>().unwrap().into();
        assert!(
            up.slow_start.as_ref().unwrap().ramp_bps(&slow_addr)
                < super::SLOW_START_FULL_BPS
        );

        // Failure-rate circuit breaking also triggers on Slow Outliers.
        let rate_up = Upstream::new(
            "slow_rate",
            &UpstreamConf {
                addrs: vec![addr_slow.to_string()],
                backend_slow_threshold: Some(Duration::from_millis(100)),
                circuit_break_max_consecutive_failures: Some(100),
                circuit_break_max_failure_percent: Some(50),
                circuit_break_min_requests_threshold: Some(4),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        rate_up.on_response_with_latency(
            addr_slow,
            StatusCode::OK,
            Some(Duration::from_millis(20)),
        );
        rate_up.on_response_with_latency(
            addr_slow,
            StatusCode::OK,
            Some(Duration::from_millis(20)),
        );
        rate_up.on_response_with_latency(
            addr_slow,
            StatusCode::OK,
            Some(Duration::from_millis(150)),
        );
        rate_up.on_response_with_latency(
            addr_slow,
            StatusCode::OK,
            Some(Duration::from_millis(150)),
        );
        assert_eq!(
            1,
            rate_up
                .circuit_breaker_states
                .as_ref()
                .unwrap()
                .get_state_code(addr_slow)
        );

        // Rebuild migration: changing `h2_ping_interval` (same `backend_slow_threshold`)
        // reuses the exact `Arc<BackendStats>`.
        up.on_response_with_latency(
            addr_fast,
            StatusCode::OK,
            Some(Duration::from_millis(200)),
        );
        let stats_before = Arc::clone(up.backend_stats.as_ref().unwrap());
        conf.h2_ping_interval = Some(Duration::from_secs(15));
        let provider =
            Arc::new(MapProvider(HashMap::from([("slow_cb".to_string(), up)])));
        let prepared = crate::prepare_upstreams(
            &HashMap::from([("slow_cb".to_string(), conf.clone())]),
            provider,
            None,
        )
        .unwrap();
        let (rebuilt_map, _) = prepared.activate().await;
        let rebuilt_same_slow = rebuilt_map.get("slow_cb").unwrap();
        assert!(Arc::ptr_eq(
            &stats_before,
            rebuilt_same_slow.backend_stats.as_ref().unwrap()
        ));

        // Rebuild migration: changing `backend_slow_threshold` constructs fresh
        // `BackendStats` while preserving consecutive failure counters.
        conf.backend_slow_threshold = Some(Duration::from_millis(250));
        let provider2 = Arc::new(MapProvider(HashMap::from([(
            "slow_cb".to_string(),
            rebuilt_same_slow.clone(),
        )])));
        let prepared2 = crate::prepare_upstreams(
            &HashMap::from([("slow_cb".to_string(), conf)]),
            provider2,
            None,
        )
        .unwrap();
        let (rebuilt_map2, _) = prepared2.activate().await;
        let rebuilt_changed_slow = rebuilt_map2.get("slow_cb").unwrap();
        let stats_after = rebuilt_changed_slow.backend_stats.as_ref().unwrap();
        assert!(!Arc::ptr_eq(&stats_before, stats_after));
        assert_eq!(
            Some(Duration::from_millis(250)),
            stats_after.slow_threshold()
        );
        assert_eq!(1, stats_after.get_consecutive_failures(addr_fast));
    }

    #[tokio::test]
    async fn test_udp_health_check_none_and_select_udp_peer_behavior() {
        let udp_sock =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_sock.local_addr().unwrap().to_string();

        // 1. `health_check = "none"` disables background check frequency.
        let none_up = Upstream::new(
            "udp_none",
            &UpstreamConf {
                addrs: vec![udp_addr.clone()],
                health_check: Some("none".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(Duration::ZERO, none_up.lb.get_health_frequency().1);
        assert_eq!(false, none_up.explicit_health_check);

        // 2. Omitted health check: TCP check fails on UDP-only backend, yet
        //    `select_udp_peer` still returns the backend while `select_tcp_peer` does not.
        let implicit_up = Upstream::new(
            "udp_implicit",
            &UpstreamConf {
                addrs: vec![udp_addr.clone()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        implicit_up.run_health_check().await.unwrap();
        assert!(implicit_up.select_tcp_peer(None, &[], false).is_none());
        assert!(implicit_up.select_udp_peer(None, &[], false).is_some());

        // 3. Explicit `udp://` check expecting unmatched response marks backend
        //    unhealthy and `select_udp_peer` obeys `fail_open = false`.
        let explicit_up = Upstream::new(
            "udp_explicit",
            &UpstreamConf {
                addrs: vec![udp_addr],
                health_check: Some(
                    "udp://udp_explicit?send=ping&expect=pong&read_timeout=60ms&failure=1"
                        .to_string(),
                ),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(true, explicit_up.explicit_health_check);
        explicit_up.run_health_check().await.unwrap();
        assert!(explicit_up.select_udp_peer(None, &[], false).is_none());
    }

    #[tokio::test]
    async fn test_least_conn_inflight_guard_lifecycle_across_refresh_and_rebuild()
     {
        let session = request_session().await;
        let (_listeners, addrs) = listening(2);
        let mut conf = UpstreamConf {
            addrs: vec![addrs[0].clone(), addrs[1].clone()],
            algo: Some("least_conn".to_string()),
            read_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };
        let up = Arc::new(Upstream::new("lc-guard", &conf, None).unwrap());
        up.run_health_check().await.unwrap();

        let mut slot: Option<InflightGuard> = None;
        let first_peer = up
            .new_http_peer_for(
                &session,
                PeerAttempt {
                    client_ip: &mut None,
                    count_processing: false,
                    failed: &[],
                    inflight: Some(&mut slot),
                    sticky_cookie: None,
                    location: None,
                },
            )
            .await
            .unwrap();
        let held_addr = first_peer.address().to_string();
        let idle_addr = if held_addr == addrs[0] {
            addrs[1].clone()
        } else {
            addrs[0].clone()
        };
        let held_guard = slot.expect("least_conn must yield InflightGuard");
        let held_backend = pingora::lb::Backend::new(&held_addr).unwrap();
        assert_eq!(1, up.least_conn.as_ref().unwrap().load(&held_backend));

        let pick_without_holding = async |target: &Upstream| -> String {
            let mut tmp = None;
            target
                .new_http_peer_for(
                    &session,
                    PeerAttempt {
                        client_ip: &mut None,
                        count_processing: false,
                        failed: &[],
                        inflight: Some(&mut tmp),
                        sticky_cookie: None,
                        location: None,
                    },
                )
                .await
                .unwrap()
                .address()
                .to_string()
        };

        // (a) Static weight change preserves live InflightGuard and keeps
        // routing new requests to the idle peer even with higher weight on held.
        conf.addrs = vec![format!("{held_addr} 10"), format!("{idle_addr} 1")];
        let provider_a = Arc::new(MapProvider(HashMap::from([(
            "lc-guard".to_string(),
            up.clone(),
        )])));
        let (map_a, _) = crate::prepare_upstreams(
            &HashMap::from([("lc-guard".to_string(), conf.clone())]),
            provider_a,
            None,
        )
        .unwrap()
        .activate()
        .await;
        let after_weight = map_a.get("lc-guard").unwrap().clone();
        assert!(Arc::ptr_eq(&up, &after_weight));
        assert_eq!(
            1,
            after_weight
                .least_conn
                .as_ref()
                .unwrap()
                .load(&held_backend)
        );
        for _ in 0..5 {
            assert_eq!(idle_addr, pick_without_holding(&after_weight).await);
        }

        // (b) Remove `held_addr` while guard lives (`retain_live` retains non-zero
        // counters), then re-add it and verify it still routes to `idle_addr`.
        conf.addrs = vec![idle_addr.clone()];
        let provider_b1 = Arc::new(MapProvider(HashMap::from([(
            "lc-guard".to_string(),
            after_weight.clone(),
        )])));
        let (map_b1, _) = crate::prepare_upstreams(
            &HashMap::from([("lc-guard".to_string(), conf.clone())]),
            provider_b1,
            None,
        )
        .unwrap()
        .activate()
        .await;
        let after_remove = map_b1.get("lc-guard").unwrap().clone();
        assert!(Arc::ptr_eq(&after_weight, &after_remove));
        assert_eq!(
            1,
            after_remove
                .least_conn
                .as_ref()
                .unwrap()
                .load(&held_backend)
        );

        conf.addrs = vec![held_addr.clone(), idle_addr.clone()];
        let provider_b2 = Arc::new(MapProvider(HashMap::from([(
            "lc-guard".to_string(),
            after_remove.clone(),
        )])));
        let (map_b2, _) = crate::prepare_upstreams(
            &HashMap::from([("lc-guard".to_string(), conf.clone())]),
            provider_b2,
            None,
        )
        .unwrap()
        .activate()
        .await;
        let after_readd = map_b2.get("lc-guard").unwrap().clone();
        assert!(Arc::ptr_eq(&after_remove, &after_readd));
        assert_eq!(
            1,
            after_readd.least_conn.as_ref().unwrap().load(&held_backend)
        );
        for _ in 0..5 {
            assert_eq!(idle_addr, pick_without_holding(&after_readd).await);
        }

        // (c) Upstream rebuild (`read_timeout` change) migrates the shared
        // counter Arc so dropping the pre-reload guard returns it to 0.
        conf.read_timeout = Some(Duration::from_secs(12));
        let provider_c = Arc::new(MapProvider(HashMap::from([(
            "lc-guard".to_string(),
            after_readd.clone(),
        )])));
        let (map_c, _) = crate::prepare_upstreams(
            &HashMap::from([("lc-guard".to_string(), conf)]),
            provider_c,
            None,
        )
        .unwrap()
        .activate()
        .await;
        let rebuilt = map_c.get("lc-guard").unwrap().clone();
        assert!(!Arc::ptr_eq(&after_readd, &rebuilt));
        assert_eq!(1, rebuilt.least_conn.as_ref().unwrap().load(&held_backend));
        for _ in 0..5 {
            assert_eq!(idle_addr, pick_without_holding(&rebuilt).await);
        }

        drop(held_guard);
        assert_eq!(0, rebuilt.least_conn.as_ref().unwrap().load(&held_backend));
        let mut seen_held = false;
        for _ in 0..6 {
            if pick_without_holding(&rebuilt).await == held_addr {
                seen_held = true;
            }
        }
        assert!(seen_held, "released backend should be selectable again");
    }

    #[tokio::test]
    async fn test_static_weight_change_preserves_breaker_stats_and_slow_start()
    {
        let session = request_session().await;
        let (_listeners, live_addrs) = listening(3);
        let b_open = live_addrs[0].clone();
        let b_w1 = live_addrs[1].clone();
        let b_w2 = live_addrs[2].clone();

        let warming_dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let b_warming = warming_dead.local_addr().unwrap().to_string();
        drop(warming_dead);

        let mut conf = UpstreamConf {
            addrs: vec![
                format!("{b_open} 1"),
                format!("{b_warming} 1"),
                format!("{b_w1} 1"),
                format!("{b_w2} 1"),
            ],
            slow_start: Some(Duration::from_secs(30)),
            health_check: Some(
                "tcp://127.0.0.1?connection_timeout=500ms".to_string(),
            ),
            circuit_break_max_consecutive_failures: Some(3),
            circuit_break_max_failure_percent: Some(50),
            circuit_break_min_requests_threshold: Some(4),
            circuit_break_open_duration: Some(Duration::from_secs(30)),
            ..Default::default()
        };

        let up = Arc::new(Upstream::new("weight-keep", &conf, None).unwrap());
        up.run_health_check().await.unwrap();
        let _warming_listener =
            std::net::TcpListener::bind(&b_warming).unwrap();
        up.run_health_check().await.unwrap();

        let warming_addr: super::BackendAddr =
            b_warming.parse::<std::net::SocketAddr>().unwrap().into();
        assert!(
            up.slow_start.as_ref().unwrap().ramp_bps(&warming_addr)
                < super::SLOW_START_FULL_BPS
        );

        // Trip `b_open` to Open; seed `b_w1` with 2 OK + 1 failure (below min_requests_threshold=4).
        for _ in 0..3 {
            up.on_transport_failure(&b_open);
        }
        assert_eq!(
            1,
            up.circuit_breaker_states
                .as_ref()
                .unwrap()
                .get_state_code(&b_open)
        );
        up.on_response(&b_w1, StatusCode::OK);
        up.on_response(&b_w1, StatusCode::OK);
        up.on_response(&b_w1, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            0,
            up.circuit_breaker_states
                .as_ref()
                .unwrap()
                .get_state_code(&b_w1)
        );
        assert_eq!(
            3,
            up.backend_stats
                .as_ref()
                .unwrap()
                .get_window_stats(&b_w1)
                .total_requests
        );

        // Change static weights in place.
        conf.addrs = vec![
            format!("{b_open} 2"),
            format!("{b_warming} 2"),
            format!("{b_w1} 1"),
            format!("{b_w2} 16"),
        ];
        let provider = Arc::new(MapProvider(HashMap::from([(
            "weight-keep".to_string(),
            up.clone(),
        )])));
        let (updated_map, _) = crate::prepare_upstreams(
            &HashMap::from([("weight-keep".to_string(), conf)]),
            provider,
            None,
        )
        .unwrap()
        .activate()
        .await;
        let updated = updated_map.get("weight-keep").unwrap().clone();
        assert!(Arc::ptr_eq(&up, &updated));

        assert_eq!(
            1,
            updated
                .circuit_breaker_states
                .as_ref()
                .unwrap()
                .get_state_code(&b_open)
        );
        assert!(
            updated.slow_start.as_ref().unwrap().ramp_bps(&warming_addr)
                < super::SLOW_START_FULL_BPS
        );
        assert_eq!(
            3,
            updated
                .backend_stats
                .as_ref()
                .unwrap()
                .get_window_stats(&b_w1)
                .total_requests
        );

        let set = updated.get_backends().unwrap().get_backend();
        let weight_of = |addr: &str| {
            set.iter()
                .find(|b| b.addr.to_string() == addr)
                .unwrap()
                .weight
        };
        assert_eq!(2, weight_of(&b_open));
        assert_eq!(2, weight_of(&b_warming));
        assert_eq!(1, weight_of(&b_w1));
        assert_eq!(16, weight_of(&b_w2));

        let mut hits_open = 0usize;
        let mut hits_w1 = 0usize;
        let mut hits_w2 = 0usize;
        for _ in 0..100 {
            let chosen = peer_after(&updated, &session, &[]).await.unwrap();
            if chosen == b_open {
                hits_open += 1;
            } else if chosen == b_w1 {
                hits_w1 += 1;
            } else if chosen == b_w2 {
                hits_w2 += 1;
            }
        }
        assert_eq!(0, hits_open);
        assert!(
            hits_w2 >= 65 && hits_w2 >= hits_w1 * 2,
            "weighted selection did not update: w1={hits_w1}, w2={hits_w2}"
        );

        // A 4th request that fails brings `b_w1` to 50% over 4 requests -> Open.
        updated.on_response(&b_w1, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            1,
            updated
                .circuit_breaker_states
                .as_ref()
                .unwrap()
                .get_state_code(&b_w1)
        );
    }

    #[tokio::test]
    async fn test_rebuild_surviving_dead_backend_graduation() {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sender: Arc<pingap_core::NotificationSender> =
            Arc::new(Box::new(RecordingNotification {
                events: events.clone(),
            }));

        let alive_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let alive =
            spawn_http_server(Arc::new(AtomicBool::new(true)), alive_hits)
                .await;

        let early_ok = Arc::new(AtomicBool::new(false));
        let early_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flaky_early = spawn_http_server(early_ok.clone(), early_hits).await;

        let late_ok = Arc::new(AtomicBool::new(false));
        let late_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flaky_late = spawn_http_server(late_ok.clone(), late_hits).await;

        let hc_url = "http://127.0.0.1/?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2".to_string();
        let mut conf = UpstreamConf {
            addrs: vec![alive.clone(), flaky_early.clone(), flaky_late.clone()],
            slow_start: Some(Duration::from_secs(30)),
            health_check: Some(hc_url),
            read_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };

        let old_up = Arc::new(
            Upstream::new("rebuild-grad", &conf, Some(sender.clone())).unwrap(),
        );
        old_up.run_health_check().await.unwrap();
        events.lock().unwrap().clear();

        // Rebuild with `same_static_probe_spec == true`.
        conf.read_timeout = Some(Duration::from_secs(12));
        let provider = Arc::new(MapProvider(HashMap::from([(
            "rebuild-grad".to_string(),
            old_up.clone(),
        )])));
        let (map, _) = crate::prepare_upstreams(
            &HashMap::from([("rebuild-grad".to_string(), conf)]),
            provider,
            Some(sender),
        )
        .unwrap()
        .activate()
        .await;
        let rebuilt = map.get("rebuild-grad").unwrap().clone();
        assert!(!Arc::ptr_eq(&old_up, &rebuilt));

        let lb_backends = rebuilt.get_backends().unwrap();
        let set = lb_backends.get_backend();
        let b_early = set
            .iter()
            .find(|b| b.addr.to_string() == flaky_early)
            .unwrap()
            .clone();
        let b_late = set
            .iter()
            .find(|b| b.addr.to_string() == flaky_late)
            .unwrap()
            .clone();
        assert!(!lb_backends.ready(&b_early));
        assert!(!lb_backends.ready(&b_late));
        assert!(rebuilt.gate.is_gated(&b_early.addr));
        assert!(rebuilt.gate.is_gated(&b_late.addr));

        let count_status_msgs = |addr: &str, needle: &str| -> usize {
            events
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, _, msg)| {
                    msg.contains(needle) && msg.contains(addr)
                })
                .count()
        };
        assert_eq!(0, count_status_msgs(&flaky_early, "becomes unhealthy"));
        assert_eq!(0, count_status_msgs(&flaky_late, "becomes unhealthy"));

        // Check #1 while both are dead: no duplicate unhealthy notice.
        rebuilt.check_backends().await;
        assert!(!lb_backends.ready(&b_early));
        assert!(!lb_backends.ready(&b_late));
        assert_eq!(0, count_status_msgs(&flaky_early, "becomes unhealthy"));
        assert_eq!(0, count_status_msgs(&flaky_late, "becomes unhealthy"));

        // Recover `flaky_early` before failure=2 flips Pingora Health; keep
        // `flaky_late` dead through failure=2 so Pingora flips it without
        // emitting a duplicate unhealthy notice.
        early_ok.store(true, Ordering::Relaxed);
        rebuilt.check_backends().await;
        assert!(!lb_backends.ready(&b_early));
        assert_eq!(0, count_status_msgs(&flaky_early, "becomes healthy"));
        assert!(!lb_backends.ready(&b_late));
        assert!(!rebuilt.gate.is_gated(&b_late.addr));
        assert_eq!(0, count_status_msgs(&flaky_late, "becomes unhealthy"));

        // Pass #2 of 2: `flaky_early` graduates via BackendEnabler, emits healthy
        // notice, and engages slow_start.
        rebuilt.check_backends().await;
        assert!(lb_backends.ready(&b_early));
        assert!(!rebuilt.gate.is_gated(&b_early.addr));
        assert_eq!(1, count_status_msgs(&flaky_early, "becomes healthy"));
        let ss = rebuilt.slow_start.as_ref().unwrap();
        assert!(ss.ramp_bps(&b_early.addr) < super::SLOW_START_FULL_BPS);

        // `flaky_late` recovers after `consecutive_success = 2` passes and also
        // engages slow_start.
        late_ok.store(true, Ordering::Relaxed);
        rebuilt.check_backends().await;
        assert!(!lb_backends.ready(&b_late));
        rebuilt.check_backends().await;
        assert!(lb_backends.ready(&b_late));
        assert_eq!(1, count_status_msgs(&flaky_late, "becomes healthy"));
        assert!(ss.ramp_bps(&b_late.addr) < super::SLOW_START_FULL_BPS);
    }

    #[tokio::test]
    async fn test_rebuild_changed_health_check_url_runs_full_probes_and_migrates()
     {
        let session = request_session().await;
        let alive_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let alive = spawn_http_server(
            Arc::new(AtomicBool::new(true)),
            alive_hits.clone(),
        )
        .await;
        let dead_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dead = spawn_http_server(
            Arc::new(AtomicBool::new(false)),
            dead_hits.clone(),
        )
        .await;

        let mut conf = UpstreamConf {
            addrs: vec![alive.clone(), dead.clone()],
            algo: Some("least_conn".to_string()),
            health_check: Some(
                "http://127.0.0.1/healthz?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2"
                    .to_string(),
            ),
            circuit_break_max_consecutive_failures: Some(2),
            circuit_break_open_duration: Some(Duration::from_secs(60)),
            enable_backend_stats: Some(true),
            ..Default::default()
        };
        let old_up = Arc::new(Upstream::new("hc-change", &conf, None).unwrap());
        old_up.run_health_check().await.unwrap();
        assert_eq!(1, alive_hits.load(Ordering::Relaxed));
        assert_eq!(1, dead_hits.load(Ordering::Relaxed));

        // Hold an InflightGuard on `alive` and trip its circuit breaker Open.
        let mut inflight_guard: Option<InflightGuard> = None;
        let peer = old_up
            .new_http_peer_for(
                &session,
                PeerAttempt {
                    client_ip: &mut None,
                    count_processing: false,
                    failed: &[],
                    inflight: Some(&mut inflight_guard),
                    sticky_cookie: None,
                    location: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(alive, peer.address().to_string());
        let held_guard = inflight_guard.expect("expected InflightGuard");
        old_up.on_transport_failure(&alive);
        old_up.on_transport_failure(&alive);
        assert_eq!(
            1,
            old_up
                .circuit_breaker_states
                .as_ref()
                .unwrap()
                .get_state_code(&alive)
        );

        // Change `health_check` URL (`same_static_probe_spec == false`) and clamp
        // circuit breaker open duration.
        conf.health_check = Some(
            "http://127.0.0.1/readyz?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2"
                .to_string(),
        );
        conf.circuit_break_open_duration = Some(Duration::from_millis(50));
        let provider = Arc::new(MapProvider(HashMap::from([(
            "hc-change".to_string(),
            old_up.clone(),
        )])));
        let (rebuilt_map, _) = crate::prepare_upstreams(
            &HashMap::from([("hc-change".to_string(), conf)]),
            provider,
            None,
        )
        .unwrap()
        .activate()
        .await;
        let rebuilt = rebuilt_map.get("hc-change").unwrap().clone();
        assert!(!Arc::ptr_eq(&old_up, &rebuilt));

        // Full initial health checks ran against BOTH surviving backends.
        assert_eq!(2, alive_hits.load(Ordering::Relaxed));
        assert_eq!(2, dead_hits.load(Ordering::Relaxed));
        assert!(!rebuilt.first_round.is_active());
        let backends = rebuilt.get_backends().unwrap();
        let set = backends.get_backend();
        let b_alive = set.iter().find(|b| b.addr.to_string() == alive).unwrap();
        let b_dead = set.iter().find(|b| b.addr.to_string() == dead).unwrap();
        assert!(backends.ready(b_alive));
        assert!(!backends.ready(b_dead));

        // Stats, clamped circuit breaker state, and least_conn inflight all migrated.
        assert_eq!(
            2,
            rebuilt
                .backend_stats
                .as_ref()
                .unwrap()
                .get_consecutive_failures(&alive)
        );
        let new_cb = rebuilt.circuit_breaker_states.as_ref().unwrap();
        assert_eq!(1, new_cb.get_state_code(&alive));
        tokio::time::sleep(Duration::from_millis(65)).await;
        assert!(new_cb.is_backend_acceptable(&alive));

        assert_eq!(1, rebuilt.least_conn.as_ref().unwrap().load(b_alive));
        drop(held_guard);
        assert_eq!(0, rebuilt.least_conn.as_ref().unwrap().load(b_alive));
    }

    #[tokio::test]
    async fn test_consistent_hash_endpoint_refresh_gates_dead_added_until_recovery()
     {
        let b1_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let b1 =
            spawn_http_server(Arc::new(AtomicBool::new(true)), b1_hits).await;
        let b2_ok = Arc::new(AtomicBool::new(false));
        let b2_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let b2 = spawn_http_server(b2_ok.clone(), b2_hits).await;

        let peer_with_key =
            async |target: &Upstream, key: &str| -> Option<String> {
                let input = format!(
                    "GET / HTTP/1.1\r\nHost: github.com\r\nx-key: {key}\r\n\r\n"
                );
                let mock_io = Builder::new().read(input.as_bytes()).build();
                let mut s = Session::new_h1(Box::new(mock_io));
                s.read_request().await.unwrap();
                target
                    .new_http_peer(&s, &mut None, false)
                    .await
                    .map(|p| p.address().to_string())
            };

        // Determine a header key that hashes onto `b2` on the 2-node Ketama ring.
        let probe_ring = Upstream::new(
            "ch-probe",
            &UpstreamConf {
                addrs: vec![b1.clone(), b2.clone()],
                algo: Some("hash:header:x-key".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let mut key_for_b2 = None;
        for i in 0..500 {
            let candidate = format!("tenant-ring-{i}");
            if peer_with_key(&probe_ring, &candidate).await.as_deref()
                == Some(b2.as_str())
            {
                key_for_b2 = Some(candidate);
                break;
            }
        }
        let target_key = key_for_b2
            .expect("failed to find key hashing to b2 on Ketama ring");

        let hc_url = "http://127.0.0.1/?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2".to_string();
        let mut conf = UpstreamConf {
            addrs: vec![b1.clone()],
            algo: Some("hash:header:x-key".to_string()),
            health_check: Some(hc_url),
            ..Default::default()
        };
        let up = Arc::new(Upstream::new("ch-refresh", &conf, None).unwrap());
        up.run_health_check().await.unwrap();

        // Add initially dead `b2`: it stays gated off the Ketama ring.
        conf.addrs = vec![b1.clone(), b2.clone()];
        let provider = Arc::new(MapProvider(HashMap::from([(
            "ch-refresh".to_string(),
            up.clone(),
        )])));
        let (updated_map, _) = crate::prepare_upstreams(
            &HashMap::from([("ch-refresh".to_string(), conf)]),
            provider,
            None,
        )
        .unwrap()
        .activate()
        .await;
        let updated = updated_map.get("ch-refresh").unwrap().clone();
        assert!(Arc::ptr_eq(&up, &updated));

        let backends = updated.get_backends().unwrap();
        let set = backends.get_backend();
        let backend_1 = set.iter().find(|b| b.addr.to_string() == b1).unwrap();
        let backend_2 = set.iter().find(|b| b.addr.to_string() == b2).unwrap();
        assert!(backends.ready(backend_1));
        assert!(!backends.ready(backend_2));
        assert!(updated.gate.is_gated(&backend_2.addr));
        assert_eq!(
            Some(b1.clone()),
            peer_with_key(&updated, &target_key).await
        );

        // Check while dead: still gated off the ring.
        updated.check_backends().await;
        assert!(updated.gate.is_gated(&backend_2.addr));
        assert_eq!(
            Some(b1.clone()),
            peer_with_key(&updated, &target_key).await
        );

        // Bring `b2` online: pass #1 still gated, pass #2 lifts gate via
        // `BackendEnabler::Consistent` and routes `target_key` to `b2`.
        b2_ok.store(true, Ordering::Relaxed);
        updated.check_backends().await;
        assert!(updated.gate.is_gated(&backend_2.addr));
        assert!(!backends.ready(backend_2));
        assert_eq!(Some(b1), peer_with_key(&updated, &target_key).await);

        updated.check_backends().await;
        assert!(!updated.gate.is_gated(&backend_2.addr));
        assert!(backends.ready(backend_2));
        assert_eq!(Some(b2), peer_with_key(&updated, &target_key).await);
    }

    #[test]
    fn test_upstream_host_header_and_authority_validation() {
        let up = Upstream::new(
            "host-override",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:8080".to_string()],
                host: Some("api.internal:8443".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(
            Some("api.internal:8443"),
            up.host_header().and_then(|v| v.to_str().ok())
        );
        assert_eq!(
            Some("api.internal:8443"),
            up.host_authority().map(|a| a.as_str())
        );

        let none = Upstream::new(
            "no-host",
            &UpstreamConf {
                addrs: vec!["127.0.0.1:8080".to_string()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(None, none.host_header());
        assert_eq!(None, none.host_authority());

        assert_eq!(
            true,
            Upstream::new(
                "bad-host",
                &UpstreamConf {
                    addrs: vec!["127.0.0.1:8080".to_string()],
                    host: Some("user@bad.internal".to_string()),
                    ..Default::default()
                },
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn test_upstream_http_consul_k8s_discovery_builders() {
        for (discovery, addr) in [
            ("http", "http://127.0.0.1:8080/endpoints"),
            (
                "consul",
                "http://127.0.0.1:8500/v1/health/service/api?passing=true",
            ),
            ("kubernetes", "default/api:8080"),
        ] {
            let up = Upstream::new(
                discovery,
                &UpstreamConf {
                    addrs: vec![addr.to_string()],
                    discovery: Some(discovery.to_string()),
                    update_frequency: Some(Duration::from_secs(15)),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            assert!(!up.is_static_discovery, "{discovery}");
        }
    }

    #[tokio::test]
    async fn test_health_check_task_excludes_transparent_and_prunes_dynamic() {
        use super::{HealthCheckTask, SLOW_START_FULL_BPS};
        use pingap_core::{BackgroundTask, NotificationData};
        use pingap_discovery::TRANSPARENT_DISCOVERY;
        use std::time::Instant;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sender: Arc<pingap_core::NotificationSender> =
            Arc::new(Box::new(RecordingNotification {
                events: events.clone(),
            }));

        // HTTP discovery server whose response we swap dynamically.
        let disc_body = Arc::new(parking_lot::Mutex::new(String::new()));
        let disc_fail = Arc::new(AtomicBool::new(false));
        let disc_listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let disc_addr = disc_listener.local_addr().unwrap();
        let disc_body_bg = disc_body.clone();
        let disc_fail_bg = disc_fail.clone();
        let disc_srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = disc_listener.accept().await {
                let body = disc_body_bg.lock().clone();
                let fail = disc_fail_bg.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let resp = if fail {
                        concat!(
                            "HTTP/1.1 500 Err\r\n",
                            "Content-Length: 0\r\n",
                            "Connection: close\r\n\r\n",
                        )
                        .to_string()
                    } else {
                        format!(
                            concat!(
                                "HTTP/1.1 200 OK\r\n",
                                "Content-Type: application/json\r\n",
                                "Content-Length: {}\r\n",
                                "Connection: close\r\n\r\n{}",
                            ),
                            body.len(),
                            body
                        )
                    };
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let b1 = spawn_http_server(
            Arc::new(AtomicBool::new(true)),
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        )
        .await;
        let b2 = spawn_http_server(
            Arc::new(AtomicBool::new(true)),
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        )
        .await;
        let b1_addr: pingora::protocols::l4::socket::SocketAddr =
            b1.parse().unwrap();
        let b2_addr: pingora::protocols::l4::socket::SocketAddr =
            b2.parse().unwrap();

        *disc_body.lock() = format!(r#"["{b1}"]"#);

        let transparent_up = Arc::new(
            Upstream::new(
                "transparent_svc",
                &UpstreamConf {
                    discovery: Some(TRANSPARENT_DISCOVERY.to_string()),
                    ..Default::default()
                },
                Some(sender.clone()),
            )
            .unwrap(),
        );
        let dead_addr = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };
        let unhealthy_up = Arc::new(
            Upstream::new(
                "down_svc",
                &UpstreamConf {
                    addrs: vec![dead_addr.clone()],
                    health_check: Some(
                        "tcp://down?connection_timeout=100ms&failure=1"
                            .to_string(),
                    ),
                    ..Default::default()
                },
                Some(sender.clone()),
            )
            .unwrap(),
        );
        unhealthy_up.run_health_check().await.unwrap();

        let dynamic_up = Arc::new(
            Upstream::new(
                "dyn_svc",
                &UpstreamConf {
                    addrs: vec![format!("http://{disc_addr}/endpoints")],
                    discovery: Some("http".to_string()),
                    algo: Some("least_conn".to_string()),
                    slow_start: Some(Duration::from_secs(30)),
                    health_check: Some(
                        concat!(
                            "http://127.0.0.1/?connection_timeout=150ms",
                            "&read_timeout=150ms",
                        )
                        .to_string(),
                    ),
                    circuit_break_max_consecutive_failures: Some(2),
                    circuit_break_open_duration: Some(Duration::from_secs(30)),
                    enable_backend_stats: Some(true),
                    update_frequency: Some(Duration::from_secs(10)),
                    ..Default::default()
                },
                Some(sender.clone()),
            )
            .unwrap(),
        );

        let provider = Arc::new(MapProvider(HashMap::from([
            ("transparent_svc".to_string(), transparent_up.clone()),
            ("down_svc".to_string(), unhealthy_up.clone()),
            ("dyn_svc".to_string(), dynamic_up.clone()),
        ])));
        let task = HealthCheckTask {
            interval: Duration::from_secs(10),
            sender: Some(sender),
            unhealthy_upstreams: Default::default(),
            upstream_provider: provider,
            running: Default::default(),
        };

        // Tick 0: runs dynamic discovery (`b1`) and health checks (`b1` warm).
        task.execute(0).await.unwrap();
        let wait_idle = || async {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !task.running.is_empty() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(true, task.running.is_empty());
        };
        wait_idle().await;

        // Populate all 5 per-backend state stores on `b1`.
        dynamic_up.address_of(&b1_addr);
        if let Some(stats) = &dynamic_up.backend_stats {
            stats.on_transport_failure(&b1);
            stats.on_transport_failure(&b1);
            if let Some(cb) = &dynamic_up.circuit_breaker_states {
                cb.update_state_after_request(&b1, true, stats);
                assert_eq!(1, cb.get_state_code(&b1));
            }
            assert_eq!(2, stats.get_consecutive_failures(&b1));
        }
        if let Some(counts) = &dynamic_up.least_conn {
            let b = dynamic_up
                .get_backends()
                .unwrap()
                .get_backend()
                .iter()
                .next()
                .unwrap()
                .clone();
            let guard = counts
                .of(&b, &dynamic_up.get_backends().unwrap().get_backend());
            drop(guard);
            assert_eq!(1, counts.counts.len());
        }
        assert_eq!(1, dynamic_up.address_cache.addrs.len());
        assert_eq!(
            SLOW_START_FULL_BPS,
            dynamic_up.slow_start.as_ref().unwrap().ramp_bps(&b1_addr)
        );

        // Discovery error keeps last-known-good backends and does NOT prune.
        disc_fail.store(true, Ordering::Relaxed);
        task.execute(1).await.unwrap();
        wait_idle().await;
        assert_eq!(
            1,
            dynamic_up
                .circuit_breaker_states
                .as_ref()
                .unwrap()
                .get_state_code(&b1)
        );
        assert_eq!(1, dynamic_up.address_cache.addrs.len());

        // Verify tick 1 (`check_count % 10 == 1`) alerted `down_svc` ONLY,
        // excluding `transparent_svc` despite its 0/0 healthy_status.
        let unhealthy_msgs: Vec<String> = events
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, title, _)| title == "Upstream unhealthy")
            .map(|(_, _, msg)| msg.clone())
            .collect();
        assert_eq!(vec!["down_svc".to_string()], unhealthy_msgs);
        let _ = NotificationData::default();

        // Now discovery drops `b1` and adds `b2`: tick 2 prunes `b1` from all
        // 5 stores (CircuitStates, SlowStart, BackendStats, InflightCounts,
        // BackendAddressCache).
        disc_fail.store(false, Ordering::Relaxed);
        *disc_body.lock() = format!(r#"["{b2}"]"#);
        task.execute(2).await.unwrap();
        wait_idle().await;

        let cb = dynamic_up.circuit_breaker_states.as_ref().unwrap();
        assert_eq!(0, cb.get_state_code(&b1));
        assert_eq!(true, cb.get_all_state_codes().is_empty());
        assert_eq!(
            0,
            dynamic_up
                .backend_stats
                .as_ref()
                .unwrap()
                .get_consecutive_failures(&b1)
        );
        assert_eq!(
            false,
            dynamic_up
                .least_conn
                .as_ref()
                .unwrap()
                .counts
                .contains_key(&b1_addr)
        );
        assert_eq!(
            false,
            dynamic_up.address_cache.addrs.contains_key(&b1_addr)
        );
        assert_eq!(
            false,
            dynamic_up
                .slow_start
                .as_ref()
                .unwrap()
                .states
                .contains_key(&b1_addr)
        );
        assert_eq!(
            true,
            dynamic_up
                .slow_start
                .as_ref()
                .unwrap()
                .states
                .contains_key(&b2_addr)
        );

        // Recycled IP (`b1` re-discovered later) must enter SlowStart warming
        // (`< SLOW_START_FULL_BPS`) rather than bypassing as stale-warm.
        *disc_body.lock() = format!(r#"["{b1}", "{b2}"]"#);
        task.execute(3).await.unwrap();
        wait_idle().await;
        assert_eq!(
            true,
            dynamic_up.slow_start.as_ref().unwrap().ramp_bps(&b1_addr)
                < SLOW_START_FULL_BPS
        );

        disc_srv.abort();
    }
}
