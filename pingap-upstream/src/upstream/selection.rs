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

use super::Upstream;
use crate::hash_strategy::HashStrategy;
use crate::slow_start::{SLOW_START_FULL_BPS, SlowStart};
use dashmap::DashMap;
use derive_more::Debug;
use http::StatusCode;
use pingap_core::{
    AddrStr, InflightGuard, LocationInstance, ProxyProtocolVersion,
    UpstreamInstance,
};
use pingora::lb::selection::{
    BackendIter, BackendSelection, Consistent, RoundRobin,
};
use pingora::lb::{Backend, Backends, LoadBalancer, UpdateTimings};
use pingora::protocols::l4::ext::TcpKeepalive;
use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
use pingora::proxy::Session;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// How many candidates a backend selection looks at before it reads the
/// size of the backend set, see `Upstream::select_backend`.
const FAST_SELECT_STEPS: usize = 4;
/// Candidates per backend that a consistent-hash selection may look at.
pub(super) const CONSISTENT_SELECT_STEPS_PER_BACKEND: usize = 16;
/// Above this backend count, `least_conn` uses O(1) weighted Power of Two
/// Choices (P2C) on the normal healthy path instead of scanning all backends.
pub(super) const P2C_BACKEND_THRESHOLD: usize = 32;
const MAX_CACHED_BACKEND_ADDRESSES: usize = 2048;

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
    pub(crate) counts: DashMap<BackendAddr, Arc<AtomicU32>>,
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

    pub(crate) fn load(&self, backend: &Backend) -> u32 {
        self.counts
            .get(&backend.addr)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }

    /// The count of `backend`, to count a request in. What is kept of
    /// backends that are gone is dropped when it has become most of what
    /// is kept.
    pub(crate) fn of(
        &self,
        backend: &Backend,
        set: &BTreeSet<Backend>,
    ) -> Arc<AtomicU32> {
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

/// Cached `Arc<str>` representations of backend addresses so per-request peer
/// bookkeeping, access logs, and OpenTelemetry attributes avoid formatting
/// `peer.address().to_string()` on every request.
#[derive(Default)]
pub(crate) struct BackendAddressCache {
    pub(crate) addrs: DashMap<BackendAddr, Arc<str>>,
}

impl BackendAddressCache {
    pub(crate) fn retain_addrs(&self, live_addrs: &HashSet<BackendAddr>) {
        self.addrs.retain(|addr, _| live_addrs.contains(addr));
    }

    #[inline]
    pub(super) fn of(&self, addr: &BackendAddr) -> Arc<str> {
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
pub(super) fn sticky_cookie_name(algo: &str) -> Option<&str> {
    let (name, cookie) = algo.split_once(':')?;
    (name.trim() == "sticky").then(|| cookie.trim())
}

/// What a `sticky` upstream tells its backends apart by, in the cookie it
/// gives the client: a number made of the address, the same in every
/// process and every version that serves the upstream, and not the
/// address itself.
pub(super) fn backend_id(backend: &Backend) -> u64 {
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
    pub(crate) fn get_health_frequency(&self) -> (Duration, Duration) {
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
    pub(super) fn last_update_timing(&self) -> Option<UpdateTimings> {
        match self {
            SelectionLb::RoundRobin(lb) => lb.last_update_timing(),
            SelectionLb::Consistent { lb, .. } => lb.last_update_timing(),
            SelectionLb::Transparent => None,
        }
    }
    pub(super) async fn run_health_check(&self) {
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

/// Cumulative-weight backend table rebuilt only when the discovery `BTreeSet`
/// changes, giving O(log N) independent weighted P2C sampling without advancing
/// Pingora's `RoundRobin` cursor or flattening large weights.
pub(super) struct P2cTable {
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
pub(super) fn has_failed(backend: &Backend, failed: &[String]) -> bool {
    has_failed_cached(&BackendAddressCache::default(), backend, failed)
}

impl Upstream {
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
    pub(super) fn accept_backend(
        &self,
        backend: &Backend,
        healthy: bool,
    ) -> bool {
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
    pub(super) fn select_backend<S>(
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
    pub(super) fn select_sticky(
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
        backends: &Backends,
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
    pub(super) fn select_least_conn(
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::UpstreamConf;
    use pretty_assertions::assert_eq;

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

    #[test]
    fn test_backend_address_cache_saturation_fallback() {
        let cache = BackendAddressCache::default();
        let make_addr = |idx: usize| -> BackendAddr {
            let ip = std::net::Ipv4Addr::new(
                10,
                0,
                (idx / 256) as u8,
                (idx % 256) as u8,
            );
            BackendAddr::Inet(std::net::SocketAddr::new(
                std::net::IpAddr::V4(ip),
                8080,
            ))
        };

        let first_addr = make_addr(0);
        let first_cached = cache.of(&first_addr);
        assert_eq!("10.0.0.0:8080", first_cached.as_ref());
        assert_eq!(true, Arc::ptr_eq(&first_cached, &cache.of(&first_addr)));

        for i in 1..MAX_CACHED_BACKEND_ADDRESSES {
            let addr = make_addr(i);
            let s = cache.of(&addr);
            assert_eq!(addr.to_string(), s.as_ref());
        }
        assert_eq!(MAX_CACHED_BACKEND_ADDRESSES, cache.addrs.len());

        // Saturating past MAX_CACHED_BACKEND_ADDRESSES clears the map and
        // returns a newly allocated Arc<str> for the overflowing address.
        let overflow_addr = make_addr(MAX_CACHED_BACKEND_ADDRESSES);
        let overflow = cache.of(&overflow_addr);
        assert_eq!(overflow_addr.to_string(), overflow.as_ref());
        assert_eq!(1, cache.addrs.len());
        assert_eq!(true, Arc::ptr_eq(&overflow, &cache.of(&overflow_addr)));

        // Evicted entry falls back to fresh allocation on next lookup.
        let reloaded_first = cache.of(&first_addr);
        assert_eq!("10.0.0.0:8080", reloaded_first.as_ref());
        assert_eq!(false, Arc::ptr_eq(&first_cached, &reloaded_first));
        assert_eq!(2, cache.addrs.len());

        // `retain_addrs` keeps only live addresses.
        cache.retain_addrs(&HashSet::from([overflow_addr.clone()]));
        assert_eq!(1, cache.addrs.len());
        assert_eq!(true, cache.addrs.contains_key(&overflow_addr));
        assert_eq!(false, cache.addrs.contains_key(&first_addr));
    }
}
