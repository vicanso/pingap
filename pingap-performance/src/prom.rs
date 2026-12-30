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

use super::{Error, LOG_TARGET, Result, get_process_system_info};
use ahash::AHashMap;
use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use parking_lot::Mutex;
use pingap_cache::{CACHE_READING_TIME, CACHE_WRITING_TIME};
use pingap_certificate::{CertificateProvider, DynamicCertificates};
use pingap_core::BackgroundTask;
use pingap_core::Error as ServiceError;
use pingap_core::{Ctx, get_hostname};
use pingap_location::LocationProvider;
use pingap_upstream::UpstreamProvider;
use pingap_util::{format_duration, parse_duration};
use pingora::cache::{CachePhase, NoCacheReason};
use pingora::proxy::Session;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use prometheus::core::Collector;
use prometheus::local::LocalHistogram;
use prometheus::{
    Encoder, GaugeVec, HistogramVec, Opts, ProtobufEncoder, Registry,
    TextEncoder,
};
use prometheus::{
    Histogram, HistogramOpts, IntCounter, IntCounterVec, IntGauge, IntGaugeVec,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tracing::{error, warn};
use url::Url;

/// Optional upstream provider used to refresh per-backend gauges on scrape.
static METRICS_UPSTREAM_PROVIDER: OnceLock<Arc<dyn UpstreamProvider>> =
    OnceLock::new();

/// Registers the process-wide upstream provider so Prometheus scrapes can
/// export per-backend failure rate and circuit-breaker state.
pub fn set_metrics_upstream_provider(provider: Arc<dyn UpstreamProvider>) {
    let _ = METRICS_UPSTREAM_PROVIDER.set(provider);
}

/// Optional location provider: what a scrape goes by to tell the
/// locations that are configured from the ones that are gone.
static METRICS_LOCATION_PROVIDER: OnceLock<Arc<dyn LocationProvider>> =
    OnceLock::new();

/// Registers the process-wide location provider, so that the series of a
/// location that was removed or renamed are dropped instead of exported
/// with their last values for as long as the process runs.
pub fn set_metrics_location_provider(provider: Arc<dyn LocationProvider>) {
    let _ = METRICS_LOCATION_PROVIDER.set(provider);
}

/// Optional certificate provider used to refresh certificate expiry gauges on scrape.
static METRICS_CERTIFICATE_PROVIDER: OnceLock<Arc<dyn CertificateProvider>> =
    OnceLock::new();

/// Registers the process-wide certificate provider so Prometheus scrapes can
/// export certificate expiration timestamps and remaining lifetimes.
pub fn set_metrics_certificate_provider(
    provider: Arc<dyn CertificateProvider>,
) {
    let _ = METRICS_CERTIFICATE_PROVIDER.set(provider);
}

/// How long a location has to be gone before its series are dropped.
///
/// A reload takes the location out of the configuration first and out of
/// the routes a moment later, with the reloads of other things and their
/// notifications in between; a request is still matched to it meanwhile.
/// Counted while the series were being dropped, it left some of them
/// behind for good. A minute later no route has the location any more.
const LOCATION_GONE_GRACE: Duration = Duration::from_secs(60);

const HISTOGRAM_SHARDS: usize = 16;

static NEXT_HISTOGRAM_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static HISTOGRAM_SHARD_IDX: usize =
        NEXT_HISTOGRAM_SHARD.fetch_add(1, Ordering::Relaxed)
            & (HISTOGRAM_SHARDS - 1);
}

#[inline]
fn current_histogram_shard() -> usize {
    HISTOGRAM_SHARD_IDX.with(|idx| *idx)
}

#[repr(align(128))]
struct HistogramShard(Mutex<LocalHistogram>);

struct ShardedHistogram {
    shards: Box<[HistogramShard; HISTOGRAM_SHARDS]>,
}

impl ShardedHistogram {
    fn new(h: Histogram) -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| {
                HistogramShard(Mutex::new(h.local()))
            })),
        }
    }

    #[inline]
    fn observe(&self, v: f64) {
        self.shards[current_histogram_shard()].0.lock().observe(v);
    }

    fn flush(&self) {
        for shard in self.shards.iter() {
            shard.0.lock().flush();
        }
    }
}

impl Drop for ShardedHistogram {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Tag used to dynamically replace with actual hostname in prometheus push URLs.
/// This allows for dynamic host identification in distributed deployments.
static HOST_NAME_TAG: &str = "$HOSTNAME";

/// Comprehensive metrics collector for HTTP server monitoring.
///
/// This struct maintains various Prometheus metrics types to track:
/// - HTTP traffic patterns (requests, responses, payload sizes)
/// - Connection handling (reuse, TLS handshakes)
/// - Upstream server performance
/// - Cache efficiency
/// - System resource utilization
///
/// Each metric is labeled with appropriate dimensions (e.g., location, status code)
/// to enable detailed analysis and alerting.
pub struct Prometheus {
    /// Central registry for all metrics
    r: Registry,

    /// The children of the empty `location` label - the "every request"
    /// series - resolved once at construction. They are touched by every
    /// request, and looking them up means hashing the label set inside
    /// prometheus' `MetricVec` each time.
    all: LocationMetrics,

    /// `http_responses_codes` children of the empty `location` label, one
    /// per status class, indexed by [`code_class`].
    all_codes: [IntCounter; CODE_LABELS.len()],

    /// The exact status codes and the cache results of every request, the
    /// children of the empty `location` label.
    all_status: StatusSeries,
    all_cache: [OnceLock<IntCounter>; CACHE_LABELS.len()],

    /// The children of each location a request was counted against, found
    /// in the vectors once and kept. A request used to look every one of
    /// them up again - nine lookups for its location and five for its
    /// upstream, each a hash of the labels, a read lock on the vector and a
    /// reference count taken and given back - on state all worker threads
    /// share.
    location_series: ArcSwap<AHashMap<String, Arc<LocationSeries>>>,

    /// The same for each upstream. An upstream that is removed is dropped
    /// from here together with its series.
    upstream_series: ArcSwap<AHashMap<String, Arc<UpstreamSeries>>>,

    /// Per-`(location, upstream)` children for `pingap_llm_tokens_total`.
    llm_tokens_series: ArcSwap<AHashMap<String, Arc<LlmLocationSeries>>>,

    /// Upstream names seen by the previous metrics refresh, so the
    /// per-upstream series of an upstream that has since been removed from
    /// the configuration can be dropped rather than exported forever.
    known_upstreams: ArcSwap<Vec<String>>,

    /// The locations a scrape found gone, with when it first did. Their
    /// series are dropped once that is long enough ago, see
    /// `forget_removed_locations`.
    locations_gone_since: Mutex<HashMap<String, Instant>>,

    /// Counter tracking total HTTP requests by location.
    /// Helps understand traffic patterns and load distribution.
    http_requests_total: IntCounterVec,

    /// Gauge showing current active requests by location.
    /// Useful for monitoring concurrent load and detecting potential bottlenecks.
    http_requests_current: IntGaugeVec,

    /// Histogram of request payload sizes in KB.
    /// Helps identify unusual request patterns and potential DoS attempts.
    http_received: HistogramVec,

    /// Total bytes received from clients, labeled by location
    http_received_bytes: IntCounterVec,

    /// Count of HTTP response codes grouped by category (2xx, 3xx, etc.), labeled by location and code
    http_responses_codes: IntCounterVec,

    /// Histogram of HTTP request processing times in seconds, labeled by location
    http_response_time: HistogramVec,

    /// Histogram of response payload sizes sent to clients in KB, labeled by location
    http_sent: HistogramVec,

    /// Total bytes sent to clients, labeled by location
    http_sent_bytes: IntCounterVec,

    /// Count of TCP connection reuses
    connection_reuses: IntCounter,

    /// Histogram of TLS handshake durations in seconds
    tls_handshake_time: ShardedHistogram,

    /// Total number of connections to upstream servers, labeled by upstream
    upstream_connections: IntGaugeVec,

    /// Current number of active upstream connections, labeled by upstream
    upstream_connections_current: IntGaugeVec,

    /// Histogram of TCP connection times to upstream servers in seconds, labeled by upstream
    upstream_tcp_connect_time: HistogramVec,

    /// Histogram of TLS handshake times with upstream servers in seconds, labeled by upstream
    upstream_tls_handshake_time: HistogramVec,

    /// Count of upstream connection reuses, labeled by upstream
    upstream_reuses: IntCounterVec,

    /// Histogram of upstream request processing times in seconds, labeled by upstream
    upstream_processing_time: HistogramVec,

    /// Histogram of upstream response times in seconds, labeled by upstream
    upstream_response_time: HistogramVec,

    /// Histogram of the times from the upstream connection to the first
    /// chunk of the response body in seconds, labeled by upstream
    upstream_first_body_time: HistogramVec,

    /// Histogram of cache lookup times in seconds
    cache_lookup_time: ShardedHistogram,

    /// Histogram of cache lock acquisition times in seconds
    cache_lock_time: ShardedHistogram,

    /// Current number of cache read operations in progress
    cache_reading: IntGauge,

    /// Current number of cache write operations in progress
    cache_writing: IntGauge,

    /// Histogram of response compression ratios
    compression_ratio: ShardedHistogram,

    /// Current memory usage in megabytes
    memory: IntGauge,

    /// Current number of open file descriptors
    fd_count: IntGauge,

    /// Current number of IPv4 TCP connections
    tcp_count: IntGauge,

    /// Current number of IPv6 TCP connections
    tcp6_count: IntGauge,

    /// Sliding-window failure rate percent per upstream backend (0–100)
    upstream_backend_failure_rate: GaugeVec,

    /// Sliding-window request count per upstream backend
    upstream_backend_requests: IntGaugeVec,

    /// Circuit breaker state per upstream backend: 0 closed, 1 open, 2 half-open
    upstream_backend_circuit_state: IntGaugeVec,
    /// Backend readiness per upstream backend: 1 healthy, 0 unhealthy
    upstream_backend_healthy: IntGaugeVec,
    /// Healthy vs cooled API key counts per `credential_pool`
    credential_pool_keys: IntGaugeVec,
    /// Certificate expiration unix timestamp in seconds, per certificate name
    certificate_not_after_seconds: IntGaugeVec,
    /// Remaining lifetime in seconds before certificate expiry, per certificate name
    certificate_remaining_seconds: IntGaugeVec,
    /// Seconds the latest backend refresh spent in service discovery, per upstream
    upstream_discovery_time: GaugeVec,
    /// Seconds the latest backend refresh spent rebuilding the selector, per upstream
    upstream_selector_build_time: GaugeVec,
    /// Histogram of how long upstream connections had been idle when the
    /// keep-alive pool evicted them to make room, in seconds; the count is
    /// the number of evictions
    upstream_pool_eviction_idle_time: ShardedHistogram,

    /// Count of responses by their exact status code, labeled by location
    /// and status
    http_responses_status: IntCounterVec,
    /// Count of the requests a cache was asked about, by what it had for
    /// them, labeled by location and status
    cache_responses: IntCounterVec,
    /// Count of requests whose upstream failed: it could not be connected
    /// to, or the connection broke or timed out
    upstream_errors: IntCounterVec,
    /// Count of the times a request was sent to an upstream again after a
    /// failed connection
    upstream_retries: IntCounterVec,
    /// Count of access log lines dropped because the logger was behind
    access_log_dropped: IntCounter,
    /// Objects the memory cache evicted to stay within its size
    cache_memory_evictions: Mirrored,
    /// Reloads of the configuration, by result
    config_reload_success: Mirrored,
    config_reload_failure: Mirrored,
    /// Whether the last reload of the configuration was applied
    config_last_reload_successful: IntGauge,
    /// Unix time of the last reload that was applied
    config_last_reload_success_time: IntGauge,
    /// Current number of active Layer 4 connections per stream listener
    stream_active_connections: IntGaugeVec,
    /// Total Layer 4 connections handled per stream, upstream, and result
    stream_connections_total: IntCounterVec,
    /// Total Layer 4 bytes transferred per stream and direction (`tx` / `rx`)
    stream_bytes_total: IntCounterVec,
    /// Total LLM prompt and completion tokens processed by location, upstream, and kind
    llm_tokens_total: IntCounterVec,
    stream_connections_seen: Mutex<HashMap<(String, String, String), u64>>,
    stream_bytes_seen: Mutex<HashMap<(String, &'static str), u64>>,
    stream_generations_seen: Mutex<HashMap<String, u64>>,
}

/// A counter of this registry that follows a count kept for the whole
/// process, by adding what the count has grown by since it was last
/// looked at.
struct Mirrored {
    counter: IntCounter,
    seen: AtomicU64,
}

impl Mirrored {
    fn new(counter: IntCounter) -> Self {
        Self {
            counter,
            seen: AtomicU64::new(0),
        }
    }
    fn follow(&self, value: u64) {
        // The largest that was seen, not the last: two scrapes at once
        // read the count one after the other and may get here the other
        // way round, and with the smaller value put back the difference
        // was added a second time by the next.
        let seen = self.seen.fetch_max(value, Ordering::Relaxed);
        if value > seen {
            self.counter.inc_by(value - seen);
        }
    }
}

/// What a cache had for a request, as the `status` label of
/// `cache_responses`, in the order [`cache_class`] indexes them.
const CACHE_LABELS: [&str; 7] = [
    "hit",
    "miss",
    "expired",
    "stale",
    "revalidated",
    "bypass",
    "uncacheable",
];

/// Index of a cache phase in [`CACHE_LABELS`]; `None` for a request no
/// cache was asked about, or one that never got as far as an answer.
#[inline]
fn cache_class(phase: CachePhase) -> Option<usize> {
    Some(match phase {
        CachePhase::Hit => 0,
        CachePhase::Miss => 1,
        CachePhase::Expired => 2,
        CachePhase::Stale | CachePhase::StaleUpdating => 3,
        CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_) => 4,
        CachePhase::Bypass => 5,
        // Never asked, or not as far as an answer.
        CachePhase::Disabled(NoCacheReason::NeverEnabled)
        | CachePhase::Uninit
        | CachePhase::CacheKey => return None,
        // Asked, had nothing, and what the upstream answered with is not
        // kept: no `Cache-Control` that allows it, a status that is not
        // cached, a body over the limit. pingora switches the cache off
        // for the request then, and left out these were missing from the
        // total a hit ratio is taken of.
        CachePhase::Disabled(_) => 6,
    })
}

/// The counters of the exact status codes of one location, each found in
/// the vector when its code is first answered and kept. A location answers
/// with a handful of codes, so they are a short list that is gone through:
/// no hash of the labels and no lock per request.
#[derive(Default)]
struct StatusSeries(ArcSwap<Vec<(u16, IntCounter)>>);

impl StatusSeries {
    #[inline]
    fn inc(&self, code: u16, new: impl FnOnce() -> IntCounter) {
        let current = self.0.load();
        if let Some((_, counter)) =
            current.iter().find(|(known, _)| *known == code)
        {
            counter.inc();
            return;
        }
        drop(current);
        let created = new();
        self.0.rcu(|current| {
            let mut next = current.as_ref().clone();
            if !next.iter().any(|(known, _)| *known == code) {
                next.push((code, created.clone()));
            }
            next
        });
        created.inc();
    }
}

/// The per-request metrics of one `location` label value.
struct LocationMetrics {
    requests_total: IntCounter,
    requests_current: IntGauge,
    received: ShardedHistogram,
    received_bytes: IntCounter,
    response_time: ShardedHistogram,
    sent: ShardedHistogram,
    sent_bytes: IntCounter,
}

impl LocationMetrics {
    /// The children of `location`, resolved once.
    fn new(p: &PrometheusVecs<'_>, location: &str) -> Self {
        let labels = [location];
        Self {
            requests_total: p.requests_total.with_label_values(&labels),
            requests_current: p.requests_current.with_label_values(&labels),
            received: ShardedHistogram::new(
                p.received.with_label_values(&labels),
            ),
            received_bytes: p.received_bytes.with_label_values(&labels),
            response_time: ShardedHistogram::new(
                p.response_time.with_label_values(&labels),
            ),
            sent: ShardedHistogram::new(p.sent.with_label_values(&labels)),
            sent_bytes: p.sent_bytes.with_label_values(&labels),
        }
    }

    fn flush(&self) {
        self.received.flush();
        self.response_time.flush();
        self.sent.flush();
    }
}

/// The vectors [`LocationMetrics::new`] resolves its children from.
struct PrometheusVecs<'a> {
    requests_total: &'a IntCounterVec,
    requests_current: &'a IntGaugeVec,
    received: &'a HistogramVec,
    received_bytes: &'a IntCounterVec,
    response_time: &'a HistogramVec,
    sent: &'a HistogramVec,
    sent_bytes: &'a IntCounterVec,
}

/// Status classes of `http_responses_codes`, in the order [`code_class`]
/// indexes them.
const CODE_LABELS: [&str; 6] = ["1xx", "2xx", "3xx", "4xx", "5xx", "unknown"];

/// The series of one location. Those every request touches are found when
/// the location is first seen; the others when they first have something
/// to count, so a series still appears only once it has a value.
struct LocationSeries {
    requests_total: IntCounter,
    requests_current: IntGauge,
    received: ShardedHistogram,
    received_bytes: IntCounter,
    response_time: ShardedHistogram,
    sent: ShardedHistogram,
    sent_bytes: OnceLock<IntCounter>,
    codes: [OnceLock<IntCounter>; CODE_LABELS.len()],
    status: StatusSeries,
    cache: [OnceLock<IntCounter>; CACHE_LABELS.len()],
}

impl LocationSeries {
    fn flush(&self) {
        self.received.flush();
        self.response_time.flush();
        self.sent.flush();
    }
}

/// The children of one `(location, upstream)` pair for `pingap_llm_tokens_total`.
#[derive(Default)]
struct LlmTokenCounters {
    prompt: OnceLock<IntCounter>,
    completion: OnceLock<IntCounter>,
}

/// Per-location map of upstream LLM token counters.
#[derive(Default)]
struct LlmLocationSeries {
    by_upstream: ArcSwap<AHashMap<String, Arc<LlmTokenCounters>>>,
}

/// The series of one upstream, each found when it first has a value.
#[derive(Default)]
struct UpstreamSeries {
    connections: OnceLock<IntGauge>,
    connections_current: OnceLock<IntGauge>,
    tcp_connect_time: OnceLock<ShardedHistogram>,
    tls_handshake_time: OnceLock<ShardedHistogram>,
    reuses: OnceLock<IntCounter>,
    processing_time: OnceLock<ShardedHistogram>,
    response_time: OnceLock<ShardedHistogram>,
    first_body_time: OnceLock<ShardedHistogram>,
    errors: OnceLock<IntCounter>,
    retries: OnceLock<IntCounter>,
}

impl UpstreamSeries {
    fn flush(&self) {
        if let Some(h) = self.tcp_connect_time.get() {
            h.flush();
        }
        if let Some(h) = self.tls_handshake_time.get() {
            h.flush();
        }
        if let Some(h) = self.processing_time.get() {
            h.flush();
        }
        if let Some(h) = self.response_time.get() {
            h.flush();
        }
        if let Some(h) = self.first_body_time.get() {
            h.flush();
        }
    }
}

/// Runs `f` on the entry of `name` in a map of series; the entry is made
/// with `new` and added when there is none. Two threads that miss together
/// both make one; one of the two is kept, and both read back the canonical
/// winner entry so writes never land on a losing `Arc`.
///
/// The entry is used where it is, without taking a reference to it: that
/// would be a count every worker thread writes to, per request.
#[inline]
fn with_series<T, R>(
    map: &ArcSwap<AHashMap<String, Arc<T>>>,
    name: &str,
    new: impl FnOnce() -> T,
    f: impl FnOnce(&T) -> R,
) -> R {
    let current = map.load();
    if let Some(found) = current.get(name) {
        return f(found);
    }
    drop(current);
    let created = Arc::new(new());
    map.rcu(|current| {
        let mut next = current.as_ref().clone();
        next.entry(name.to_string())
            .or_insert_with(|| created.clone());
        next
    });
    let updated = map.load();
    if let Some(winner) = updated.get(name) {
        return f(winner);
    }
    f(&created)
}

/// Index of a status code in [`CODE_LABELS`].
#[inline]
fn code_class(code: u16) -> usize {
    match code {
        100..=199 => 0,
        200..=299 => 1,
        300..=399 => 2,
        400..=499 => 3,
        500..=599 => 4,
        _ => 5,
    }
}

/// Milliseconds to seconds conversion factor
const SECOND: f64 = 1000.0;

impl Prometheus {
    /// Counts a request as accepted, before any location has been matched.
    ///
    /// Called for every request, so the empty-`location` series really is
    /// the total: requests that match no location (a 404), the admin
    /// endpoints, ACME challenges and the metrics endpoint itself used to
    /// be missing from it entirely, because counting only started once a
    /// location had been matched.
    ///
    /// Paired with [`Prometheus::after`], which runs for every request.
    pub fn on_request_start(&self) {
        self.all.requests_total.inc();
        self.all.requests_current.inc();
    }

    /// Counts the request against the location it was routed to. A request
    /// that matched none is only counted by [`Prometheus::on_request_start`].
    pub fn on_location_matched(&self, location: &str) {
        if location.is_empty() {
            return;
        }
        self.with_location(location, |series| {
            series.requests_total.inc();
            series.requests_current.inc();
        });
    }

    /// Runs `f` on the series of `location`.
    #[inline]
    fn with_location<R>(
        &self,
        location: &str,
        f: impl FnOnce(&LocationSeries) -> R,
    ) -> R {
        with_series(
            &self.location_series,
            location,
            || {
                let labels = [location];
                LocationSeries {
                    requests_total: self
                        .http_requests_total
                        .with_label_values(&labels),
                    requests_current: self
                        .http_requests_current
                        .with_label_values(&labels),
                    received: ShardedHistogram::new(
                        self.http_received.with_label_values(&labels),
                    ),
                    received_bytes: self
                        .http_received_bytes
                        .with_label_values(&labels),
                    response_time: ShardedHistogram::new(
                        self.http_response_time.with_label_values(&labels),
                    ),
                    sent: ShardedHistogram::new(
                        self.http_sent.with_label_values(&labels),
                    ),
                    sent_bytes: OnceLock::new(),
                    codes: Default::default(),
                    status: Default::default(),
                    cache: Default::default(),
                }
            },
            f,
        )
    }

    /// Records comprehensive metrics at request completion.
    ///
    /// # Arguments
    /// * `session` - The HTTP session containing request/response details
    /// * `ctx` - Request context with timing and state information
    ///
    /// # Metrics Updated
    /// - Response timing and size metrics
    /// - HTTP status code distribution
    /// - Connection reuse statistics
    /// - TLS handshake timing
    /// - Upstream server performance metrics
    /// - Cache operation statistics
    /// - Compression effectiveness
    ///
    /// # Performance Impact
    /// This method performs multiple metric updates but uses efficient
    /// atomic operations to minimize overhead.
    pub fn after(&self, session: &Session, ctx: &Ctx) {
        // `location` is an `Arc<str>`; bind it as `&str` so the prometheus 0.14
        // generic `with_label_values<V: AsRef<str>>` infers `V = &str` uniformly
        // when it is mixed with `&str` literals in multi-label arrays below.
        let location: &str = &ctx.upstream.location;
        let upstream = &ctx.upstream.name;
        let elapsed = ctx.timing.elapsed().as_millis();
        let response_time = elapsed as f64 / SECOND;
        let payload_bytes = ctx.state.payload_size as u64;
        // payload size(kb)
        let payload_size = payload_bytes as f64 / 1024.0;
        let code = ctx.state.status.map(|status| status.as_u16()).unwrap_or(0);
        let class = code_class(code);
        let sent_bytes = session.body_bytes_sent() as u64;
        let sent = sent_bytes as f64 / 1024.0;

        // Every request, through the children resolved at construction.
        self.all.requests_current.dec();
        self.all.received.observe(payload_size);
        self.all.received_bytes.inc_by(payload_bytes);
        // response time x second
        self.all.response_time.observe(response_time);
        // response body size(kb)
        self.all.sent.observe(sent);
        if sent_bytes > 0 {
            self.all.sent_bytes.inc_by(sent_bytes);
        }
        self.all_codes[class].inc();
        // The status itself: `4xx` does not tell a `404` from a `429`. A
        // request that ended without one has none to count, and a code
        // outside what HTTP defines is left to its class: the list of a
        // location stays as short as the codes there are. The label is
        // only written out the first time a code is seen.
        let has_status = (100..=599).contains(&code);
        if has_status {
            self.all_status.inc(code, || {
                self.http_responses_status
                    .with_label_values(&["", code.to_string().as_str()])
            });
        }
        // What the cache had for the request, where one was asked.
        let cache = cache_class(session.cache.phase());
        if let Some(cache) = cache {
            self.all_cache[cache]
                .get_or_init(|| {
                    self.cache_responses
                        .with_label_values(&["", CACHE_LABELS[cache]])
                })
                .inc();
        }

        if !location.is_empty() {
            self.with_location(location, |series| {
                series.received.observe(payload_size);
                series.received_bytes.inc_by(payload_bytes);
                series.response_time.observe(response_time);
                series.sent.observe(sent);
                if sent_bytes > 0 {
                    series
                        .sent_bytes
                        .get_or_init(|| {
                            self.http_sent_bytes.with_label_values(&[location])
                        })
                        .inc_by(sent_bytes);
                }
                series.codes[class]
                    .get_or_init(|| {
                        self.http_responses_codes
                            .with_label_values(&[location, CODE_LABELS[class]])
                    })
                    .inc();
                if has_status {
                    series.status.inc(code, || {
                        self.http_responses_status.with_label_values(&[
                            location,
                            code.to_string().as_str(),
                        ])
                    });
                }
                if let Some(cache) = cache {
                    series.cache[cache]
                        .get_or_init(|| {
                            self.cache_responses.with_label_values(&[
                                location,
                                CACHE_LABELS[cache],
                            ])
                        })
                        .inc();
                }
                // Last: while a request is in flight the series of a
                // location that is gone are kept
                // (`forget_removed_locations`), and what is made above
                // for the first time is made in that time.
                series.requests_current.dec();
            });
        }

        // reused connection
        if ctx.conn.reused {
            self.connection_reuses.inc();
        }

        if let Some(tls_handshake_time) = ctx.timing.tls_handshake {
            self.tls_handshake_time
                .observe(tls_handshake_time as f64 / SECOND);
        }

        // upstream
        if !upstream.is_empty() {
            let upstream_labels = &[upstream.as_ref()];
            with_series(
                &self.upstream_series,
                upstream,
                UpstreamSeries::default,
                |series| self.count_upstream(series, upstream_labels, ctx),
            );
        }

        // cache stats
        if let Some(cache_lookup_time) = ctx.timing.cache_lookup {
            self.cache_lookup_time
                .observe(cache_lookup_time as f64 / SECOND);
        }
        if let Some(cache_lock_time) = ctx.timing.cache_lock {
            self.cache_lock_time
                .observe(cache_lock_time as f64 / SECOND);
        }
        if let Some(cache_info) = &ctx.cache {
            if let Some(cache_reading) = cache_info.reading_count {
                self.cache_reading.set(cache_reading as i64);
            }
            if let Some(cache_writing) = cache_info.writing_count {
                self.cache_writing.set(cache_writing as i64);
            }
        }

        // compression stats
        if let Some(features) = &ctx.features
            && let Some(compression_stat) = &features.compression_stat
        {
            self.compression_ratio.observe(compression_stat.ratio());
        }

        if let Some(usage) = ctx.features.as_ref().and_then(|f| f.llm_usage) {
            self.record_llm_tokens(location, upstream, usage);
        }
    }

    #[inline]
    fn record_llm_tokens(
        &self,
        location: &str,
        upstream: &str,
        usage: pingap_core::LlmTokenUsage,
    ) {
        let prompt = usage.prompt_tokens.unwrap_or(0);
        let completion = usage.completion_tokens.unwrap_or(0);
        if prompt == 0 && completion == 0 {
            return;
        }
        with_series(
            &self.llm_tokens_series,
            location,
            LlmLocationSeries::default,
            |loc_series| {
                with_series(
                    &loc_series.by_upstream,
                    upstream,
                    LlmTokenCounters::default,
                    |counters| {
                        self.add_llm_token_counters(
                            counters, location, upstream, prompt, completion,
                        );
                    },
                );
            },
        );
    }

    #[inline]
    fn add_llm_token_counters(
        &self,
        counters: &LlmTokenCounters,
        location: &str,
        upstream: &str,
        prompt: u64,
        completion: u64,
    ) {
        if prompt > 0 {
            counters
                .prompt
                .get_or_init(|| {
                    self.llm_tokens_total
                        .with_label_values(&[location, upstream, "prompt"])
                })
                .inc_by(prompt);
        }
        if completion > 0 {
            counters
                .completion
                .get_or_init(|| {
                    self.llm_tokens_total.with_label_values(&[
                        location,
                        upstream,
                        "completion",
                    ])
                })
                .inc_by(completion);
        }
    }

    /// Counts a finished request against the series of its upstream.
    #[inline]
    fn count_upstream(
        &self,
        series: &UpstreamSeries,
        upstream_labels: &[&str; 1],
        ctx: &Ctx,
    ) {
        if let Some(count) = ctx.upstream.connected_count {
            series
                .connections
                .get_or_init(|| {
                    self.upstream_connections.with_label_values(upstream_labels)
                })
                .set(count as i64);
        }
        if let Some(count) = ctx.upstream.processing_count {
            series
                .connections_current
                .get_or_init(|| {
                    self.upstream_connections_current
                        .with_label_values(upstream_labels)
                })
                .set(count as i64);
        }
        // upstream stats
        if let Some(upstream_tcp_connect_time) = ctx.timing.upstream_tcp_connect
        {
            series
                .tcp_connect_time
                .get_or_init(|| {
                    ShardedHistogram::new(
                        self.upstream_tcp_connect_time
                            .with_label_values(upstream_labels),
                    )
                })
                .observe(upstream_tcp_connect_time as f64 / SECOND);
        }
        if let Some(upstream_tls_handshake_time) =
            ctx.timing.upstream_tls_handshake
        {
            series
                .tls_handshake_time
                .get_or_init(|| {
                    ShardedHistogram::new(
                        self.upstream_tls_handshake_time
                            .with_label_values(upstream_labels),
                    )
                })
                .observe(upstream_tls_handshake_time as f64 / SECOND);
        }
        if ctx.upstream.reused {
            series
                .reuses
                .get_or_init(|| {
                    self.upstream_reuses.with_label_values(upstream_labels)
                })
                .inc();
        }
        if ctx.upstream.retries > 0 {
            series
                .retries
                .get_or_init(|| {
                    self.upstream_retries.with_label_values(upstream_labels)
                })
                .inc_by(u64::from(ctx.upstream.retries));
        }
        // Through the getters, which leave out a phase that never
        // finished. Its field still holds the start marker, a negative
        // number: a HEAD or a 204 has no body to end the response phase,
        // an upstream that never answers none to end the processing one,
        // and each took its marker off the histogram's sum and landed in
        // the fastest bucket.
        if let Some(upstream_processing_time) =
            ctx.get_upstream_processing_time()
        {
            series
                .processing_time
                .get_or_init(|| {
                    ShardedHistogram::new(
                        self.upstream_processing_time
                            .with_label_values(upstream_labels),
                    )
                })
                .observe(upstream_processing_time as f64 / SECOND);
        }
        if let Some(upstream_response_time) = ctx.get_upstream_response_time() {
            series
                .response_time
                .get_or_init(|| {
                    ShardedHistogram::new(
                        self.upstream_response_time
                            .with_label_values(upstream_labels),
                    )
                })
                .observe(upstream_response_time as f64 / SECOND);
        }
        if let Some(first_body_time) = ctx.get_upstream_first_body_time() {
            series
                .first_body_time
                .get_or_init(|| {
                    ShardedHistogram::new(
                        self.upstream_first_body_time
                            .with_label_values(upstream_labels),
                    )
                })
                .observe(first_body_time as f64 / SECOND);
        }
    }

    /// Counts a request that failed because of its upstream: no connection
    /// could be made, or the one it had broke or timed out. Called where
    /// the proxy learns of it, with the error at hand: by the end of the
    /// request all that is left of it is a `502` or `504`, which a plugin
    /// or the upstream itself answers with as well.
    pub fn on_upstream_error(&self, upstream: &str) {
        if upstream.is_empty() {
            return;
        }
        with_series(
            &self.upstream_series,
            upstream,
            UpstreamSeries::default,
            |series| {
                series
                    .errors
                    .get_or_init(|| {
                        self.upstream_errors.with_label_values(&[upstream])
                    })
                    .inc();
            },
        );
    }

    /// Counts an access log line that was dropped because the logger was
    /// behind and its channel full.
    pub fn on_access_log_dropped(&self) {
        self.access_log_dropped.inc();
    }

    /// Flushes all shard-local histogram buffers into the registered metrics.
    fn flush_histograms(&self) {
        self.tls_handshake_time.flush();
        self.cache_lookup_time.flush();
        self.cache_lock_time.flush();
        self.compression_ratio.flush();
        self.upstream_pool_eviction_idle_time.flush();
        self.all.flush();
        for series in self.location_series.load().values() {
            series.flush();
        }
        for series in self.upstream_series.load().values() {
            series.flush();
        }
    }

    /// Collects all registered metrics and updates system resource gauges.
    ///
    /// Updates the following system metrics before collection:
    /// - Memory usage in MB
    /// - Open file descriptor count
    /// - IPv4 and IPv6 TCP connection counts
    fn gather(&self) -> Vec<prometheus::proto::MetricFamily> {
        self.flush_histograms();
        let info = get_process_system_info();
        self.memory.set(info.memory_mb as i64);
        self.fd_count.set(info.fd_count as i64);
        self.tcp_count.set(info.tcp_count as i64);
        self.tcp6_count.set(info.tcp6_count as i64);
        self.refresh_upstream_backend_metrics();
        self.refresh_credential_pool_metrics();
        self.refresh_certificate_metrics();
        if let Some(provider) = METRICS_LOCATION_PROVIDER.get() {
            self.forget_removed_locations(
                |name| provider.get(name).is_some(),
                LOCATION_GONE_GRACE,
            );
        }
        // What is counted for the process as a whole.
        self.cache_memory_evictions
            .follow(pingap_cache::memory_cache_evictions());
        let reloads = super::config_reloads();
        self.config_reload_success.follow(reloads.success);
        self.config_reload_failure.follow(reloads.failure);
        self.config_last_reload_successful
            .set(i64::from(reloads.last_successful));
        if reloads.last_success_at > 0 {
            self.config_last_reload_success_time
                .set(reloads.last_success_at as i64);
        }
        self.refresh_stream_metrics();
        self.r.gather()
    }

    fn refresh_stream_metrics(&self) {
        let mut generations_seen = self.stream_generations_seen.lock();
        let snapshot = super::stream_metrics_snapshot();
        self.refresh_stream_metrics_locked(&mut generations_seen, &snapshot);
    }

    #[cfg(test)]
    fn refresh_stream_metrics_from(
        &self,
        snapshot: &super::StreamMetricsSnapshot,
    ) {
        let mut generations_seen = self.stream_generations_seen.lock();
        self.refresh_stream_metrics_locked(&mut generations_seen, snapshot);
    }

    fn refresh_stream_metrics_locked(
        &self,
        generations_seen: &mut HashMap<String, u64>,
        snapshot: &super::StreamMetricsSnapshot,
    ) {
        let active_streams: HashSet<&str> = snapshot
            .active
            .iter()
            .map(|(stream, _)| stream.as_str())
            .collect();
        let (changed_streams, stale_streams) = Self::sync_stream_generations(
            generations_seen,
            &active_streams,
            snapshot,
        );

        self.stream_active_connections.reset();
        for (stream, active) in &snapshot.active {
            if stale_streams.contains(stream.as_str()) {
                continue;
            }
            self.stream_active_connections
                .with_label_values(&[stream.as_str()])
                .set(*active);
        }

        self.refresh_stream_connections(
            snapshot,
            &active_streams,
            &changed_streams,
            &stale_streams,
        );
        self.refresh_stream_bytes(
            snapshot,
            &active_streams,
            &changed_streams,
            &stale_streams,
        );
    }

    fn sync_stream_generations<'a>(
        generations_seen: &mut HashMap<String, u64>,
        active_streams: &HashSet<&str>,
        snapshot: &'a super::StreamMetricsSnapshot,
    ) -> (HashSet<&'a str>, HashSet<&'a str>) {
        generations_seen
            .retain(|stream, _| active_streams.contains(stream.as_str()));
        let mut changed_streams = HashSet::new();
        let mut stale_streams = HashSet::new();
        for (stream, generation) in &snapshot.generations {
            if !active_streams.contains(stream.as_str()) {
                continue;
            }
            match generations_seen.get_mut(stream) {
                Some(prev) if *generation > *prev => {
                    *prev = *generation;
                    changed_streams.insert(stream.as_str());
                },
                Some(prev) if *generation < *prev => {
                    stale_streams.insert(stream.as_str());
                },
                Some(_) => {},
                None => {
                    generations_seen.insert(stream.clone(), *generation);
                },
            }
        }
        (changed_streams, stale_streams)
    }

    fn prune_stream_seen<K>(
        seen: &mut HashMap<K, u64>,
        active_streams: &HashSet<&str>,
        changed_streams: &HashSet<&str>,
        stream_of: impl Fn(&K) -> &str,
        is_current: impl Fn(&K) -> bool,
        remove_series: impl Fn(&K),
    ) {
        seen.retain(|key, _| {
            let stream = stream_of(key);
            if !active_streams.contains(stream) {
                remove_series(key);
                return false;
            }
            if changed_streams.contains(stream) {
                if !is_current(key) {
                    remove_series(key);
                }
                return false;
            }
            true
        });
    }

    fn refresh_stream_connections(
        &self,
        snapshot: &super::StreamMetricsSnapshot,
        active_streams: &HashSet<&str>,
        changed_streams: &HashSet<&str>,
        stale_streams: &HashSet<&str>,
    ) {
        let mut seen = self.stream_connections_seen.lock();
        let current_keys: HashSet<(&str, &str, &str)> = snapshot
            .connections
            .iter()
            .map(|((s, u, r), _)| (s.as_str(), u.as_str(), r.as_str()))
            .collect();
        Self::prune_stream_seen(
            &mut seen,
            active_streams,
            changed_streams,
            |(s, _, _)| s.as_str(),
            |(s, u, r)| {
                current_keys.contains(&(s.as_str(), u.as_str(), r.as_str()))
            },
            |(s, u, r)| {
                let _ = self.stream_connections_total.remove_label_values(&[
                    s.as_str(),
                    u.as_str(),
                    r.as_str(),
                ]);
            },
        );
        for ((stream, upstream, result), total) in &snapshot.connections {
            if stale_streams.contains(stream.as_str()) {
                continue;
            }
            let key = (stream.clone(), upstream.clone(), result.clone());
            let prev = seen.get(&key).copied().unwrap_or(0);
            if *total > prev {
                self.stream_connections_total
                    .with_label_values(&[
                        stream.as_str(),
                        upstream.as_str(),
                        result.as_str(),
                    ])
                    .inc_by(*total - prev);
                seen.insert(key, *total);
            }
        }
    }

    fn refresh_stream_bytes(
        &self,
        snapshot: &super::StreamMetricsSnapshot,
        active_streams: &HashSet<&str>,
        changed_streams: &HashSet<&str>,
        stale_streams: &HashSet<&str>,
    ) {
        let mut seen = self.stream_bytes_seen.lock();
        let current_keys: HashSet<(&str, &str)> = snapshot
            .bytes
            .iter()
            .map(|((s, d), _)| (s.as_str(), *d))
            .collect();
        Self::prune_stream_seen(
            &mut seen,
            active_streams,
            changed_streams,
            |(s, _)| s.as_str(),
            |(s, d)| current_keys.contains(&(s.as_str(), *d)),
            |(s, d)| {
                let _ = self
                    .stream_bytes_total
                    .remove_label_values(&[s.as_str(), *d]);
            },
        );
        for ((stream, direction), total) in &snapshot.bytes {
            if stale_streams.contains(stream.as_str()) {
                continue;
            }
            let key = (stream.clone(), *direction);
            let prev = seen.get(&key).copied().unwrap_or(0);
            if *total > prev {
                self.stream_bytes_total
                    .with_label_values(&[stream.as_str(), *direction])
                    .inc_by(*total - prev);
                seen.insert(key, *total);
            }
        }
    }

    /// Push current per-backend stats/circuit/health state into the gauge vectors.
    fn refresh_upstream_backend_metrics(&self) {
        let Some(provider) = METRICS_UPSTREAM_PROVIDER.get() else {
            return;
        };
        self.refresh_upstream_backend_metrics_from(provider.as_ref());
    }

    fn refresh_upstream_backend_metrics_from(
        &self,
        provider: &dyn UpstreamProvider,
    ) {
        let upstreams = provider.list();
        let all_stats: HashMap<String, pingap_upstream::UpstreamStats> =
            upstreams
                .iter()
                .map(|(name, upstream)| (name.clone(), upstream.stats()))
                .collect();
        // These gauges describe the state as of this scrape and every one of
        // them is written again below, so clearing them first is what drops
        // the label sets of backends that no longer exist. Without it a
        // backend address that came from DNS or docker discovery keeps being
        // exported with its last value forever: prometheus holds a child
        // until it is removed, and those addresses churn.
        self.upstream_backend_failure_rate.reset();
        self.upstream_backend_requests.reset();
        self.upstream_backend_circuit_state.reset();
        self.upstream_backend_healthy.reset();
        self.upstream_discovery_time.reset();
        self.upstream_selector_build_time.reset();
        // The per-upstream series are written on the request path instead, so
        // they cannot be rebuilt here; drop the ones whose upstream is gone.
        self.forget_removed_upstreams(&all_stats);

        for (upstream_name, upstream) in &upstreams {
            self.refresh_upstream_backend_health(upstream_name, upstream);
        }

        for (upstream_name, stats) in all_stats {
            self.refresh_upstream_update_timing(&upstream_name, &stats);
            // Union of backends that have window stats and/or a circuit state.
            let mut backends: HashSet<&str> =
                stats.backend_stats.keys().map(|s| s.as_str()).collect();
            backends.extend(stats.circuit_states.keys().map(|s| s.as_str()));
            for backend in backends {
                let labels = [upstream_name.as_str(), backend];
                if let Some(window) = stats.backend_stats.get(backend) {
                    self.upstream_backend_failure_rate
                        .with_label_values(&labels)
                        .set(window.failure_rate_percent);
                    self.upstream_backend_requests
                        .with_label_values(&labels)
                        .set(window.total_requests as i64);
                }
                let state =
                    stats.circuit_states.get(backend).copied().unwrap_or(0);
                self.upstream_backend_circuit_state
                    .with_label_values(&labels)
                    .set(state as i64);
            }
        }
    }

    fn refresh_upstream_backend_health(
        &self,
        upstream_name: &str,
        upstream: &pingap_upstream::Upstream,
    ) {
        let Some(backends) = upstream.get_backends() else {
            return;
        };
        for backend in backends.get_backend().iter() {
            let addr = backend.addr.to_string();
            self.upstream_backend_healthy
                .with_label_values(&[upstream_name, addr.as_str()])
                .set(i64::from(backends.ready(backend)));
        }
    }

    fn refresh_credential_pool_metrics(&self) {
        let snapshots = pingap_core::credential_pool_health_snapshots();
        self.refresh_credential_pool_metrics_from(&snapshots);
    }

    fn refresh_credential_pool_metrics_from(
        &self,
        snapshots: &[(String, pingap_core::CredentialPoolHealthSnapshot)],
    ) {
        self.credential_pool_keys.reset();
        for (pool, counts) in snapshots {
            self.credential_pool_keys
                .with_label_values(&[pool.as_str(), "healthy"])
                .set(i64::try_from(counts.healthy).unwrap_or(i64::MAX));
            self.credential_pool_keys
                .with_label_values(&[pool.as_str(), "cooled"])
                .set(i64::try_from(counts.cooled).unwrap_or(i64::MAX));
        }
    }

    fn refresh_certificate_metrics(&self) {
        let Some(provider) = METRICS_CERTIFICATE_PROVIDER.get() else {
            return;
        };
        let certs = provider.list();
        let now = i64::try_from(pingap_core::now_sec()).unwrap_or(i64::MAX);
        self.refresh_certificate_metrics_from(&certs, now);
    }

    fn refresh_certificate_metrics_from(
        &self,
        certs: &DynamicCertificates,
        now: i64,
    ) {
        self.certificate_not_after_seconds.reset();
        self.certificate_remaining_seconds.reset();
        let mut by_name: HashMap<&str, i64> =
            HashMap::with_capacity(certs.len());
        for (key, cert) in certs.iter() {
            let Some(info) = cert.info.as_ref() else {
                continue;
            };
            let name = cert.name.as_deref().unwrap_or(key.as_str());
            by_name
                .entry(name)
                .and_modify(|existing| {
                    *existing = (*existing).min(info.not_after);
                })
                .or_insert(info.not_after);
        }
        for (name, not_after) in by_name {
            let remaining = not_after.saturating_sub(now);
            let labels = [name];
            self.certificate_not_after_seconds
                .with_label_values(&labels)
                .set(not_after);
            self.certificate_remaining_seconds
                .with_label_values(&labels)
                .set(remaining);
        }
    }

    /// Removes the per-upstream series of every upstream that was present at
    /// the previous refresh but is no longer configured, and remembers the
    /// current set for the next one.
    fn forget_removed_upstreams(
        &self,
        live: &HashMap<String, pingap_upstream::UpstreamStats>,
    ) {
        let previous = self.known_upstreams.load();
        for name in previous.iter() {
            if live.contains_key(name) {
                continue;
            }
            let labels = [name.as_str()];
            let _ = self.upstream_connections.remove_label_values(&labels);
            let _ = self
                .upstream_connections_current
                .remove_label_values(&labels);
            let _ = self.upstream_tcp_connect_time.remove_label_values(&labels);
            let _ = self
                .upstream_tls_handshake_time
                .remove_label_values(&labels);
            let _ = self.upstream_reuses.remove_label_values(&labels);
            let _ = self.upstream_processing_time.remove_label_values(&labels);
            let _ = self.upstream_response_time.remove_label_values(&labels);
            let _ = self.upstream_first_body_time.remove_label_values(&labels);
            let _ = self.upstream_errors.remove_label_values(&labels);
            let _ = self.upstream_retries.remove_label_values(&labels);
            self.forget_removed_llm_upstream(name);
            // After the series, not before: what is kept here points at
            // them, and an upstream of this name that comes back has to
            // find its series anew.
            if self.upstream_series.load().contains_key(name) {
                self.upstream_series.rcu(|current| {
                    let mut next = current.as_ref().clone();
                    next.remove(name);
                    next
                });
            }
        }
        // Equal length plus every old name still live means the same set.
        let unchanged = previous.len() == live.len()
            && previous.iter().all(|name| live.contains_key(name));
        if !unchanged {
            self.known_upstreams
                .store(Arc::new(live.keys().cloned().collect()));
        }
    }

    fn forget_removed_llm_upstream(&self, upstream: &str) {
        for (location, loc_series) in self.llm_tokens_series.load().iter() {
            if !loc_series.by_upstream.load().contains_key(upstream) {
                continue;
            }
            for kind in ["prompt", "completion"] {
                let _ = self.llm_tokens_total.remove_label_values(&[
                    location.as_str(),
                    upstream,
                    kind,
                ]);
            }
            loc_series.by_upstream.rcu(|current| {
                let mut next = current.as_ref().clone();
                next.remove(upstream);
                next
            });
        }
    }

    fn forget_removed_llm_location(&self, location: &str) {
        let Some(loc_series) =
            self.llm_tokens_series.load().get(location).cloned()
        else {
            return;
        };
        for upstream in loc_series.by_upstream.load().keys() {
            for kind in ["prompt", "completion"] {
                let _ = self.llm_tokens_total.remove_label_values(&[
                    location,
                    upstream.as_str(),
                    kind,
                ]);
            }
        }
    }

    /// Removes the series of every location that is no longer configured.
    ///
    /// They are written on the request path and kept by name, so a
    /// location that was removed or renamed went on being exported with
    /// its last values for as long as the process ran: one more set of
    /// series - some forty of them - with every rename.
    ///
    /// Not while a request of the location is still on its way, which may
    /// be a long one: counted when it ends, it would find the series gone
    /// and make new ones, with `-1` requests in flight.
    ///
    /// And not before the location has been gone for `grace`, by which
    /// time no route leads to it: see [`LOCATION_GONE_GRACE`]. A request
    /// that gets there all the same, counted between this look at the
    /// series and their removal, makes them anew and leaves them below
    /// zero when it ends; those are dropped by a later scrape, "none in
    /// flight" being zero or less.
    fn forget_removed_locations(
        &self,
        is_configured: impl Fn(&str) -> bool,
        grace: Duration,
    ) {
        let series = self.location_series.load();
        let is_gone = |name: &str, series: &LocationSeries| {
            !is_configured(name) && series.requests_current.get() <= 0
        };
        let now = Instant::now();
        let mut since = self.locations_gone_since.lock();
        // One that is configured again, or has a request on its way
        // again, is gone anew the next time it is.
        since.retain(|name, _| {
            series.get(name).is_some_and(|series| is_gone(name, series))
        });
        let gone: Vec<&String> = series
            .iter()
            .filter(|(name, series)| is_gone(name, series))
            .filter(|(name, _)| {
                let at = *since.entry((*name).clone()).or_insert(now);
                now.duration_since(at) >= grace
            })
            .map(|(name, _)| name)
            .collect();
        if gone.is_empty() {
            return;
        }
        for name in gone.iter() {
            let labels = [name.as_str()];
            let _ = self.http_requests_total.remove_label_values(&labels);
            let _ = self.http_requests_current.remove_label_values(&labels);
            let _ = self.http_received.remove_label_values(&labels);
            let _ = self.http_received_bytes.remove_label_values(&labels);
            let _ = self.http_response_time.remove_label_values(&labels);
            let _ = self.http_sent.remove_label_values(&labels);
            let _ = self.http_sent_bytes.remove_label_values(&labels);
            for code in CODE_LABELS {
                let _ = self
                    .http_responses_codes
                    .remove_label_values(&[name.as_str(), code]);
            }
            // Every status there may be a series of, not the ones that
            // are known of at this moment: one that is made while this
            // goes on would be left behind for good.
            for status in 100..=599_u16 {
                let _ = self.http_responses_status.remove_label_values(&[
                    name.as_str(),
                    status.to_string().as_str(),
                ]);
            }
            for status in CACHE_LABELS {
                let _ = self
                    .cache_responses
                    .remove_label_values(&[name.as_str(), status]);
            }
            self.forget_removed_llm_location(name.as_str());
        }
        // After the series, not before: what is kept here points at them,
        // and a location of this name that comes back has to find its
        // series anew.
        self.location_series.rcu(|current| {
            let mut next = current.as_ref().clone();
            for name in gone.iter() {
                next.remove(*name);
            }
            next
        });
        if gone.iter().any(|name| {
            self.llm_tokens_series.load().contains_key(name.as_str())
        }) {
            self.llm_tokens_series.rcu(|current| {
                let mut next = current.as_ref().clone();
                for name in gone.iter() {
                    next.remove(*name);
                }
                next
            });
        }
        for name in gone.iter() {
            since.remove(*name);
        }
    }

    /// Push the discovery/selector-build durations of the latest backend
    /// refresh into the per-upstream gauges.
    fn refresh_upstream_update_timing(
        &self,
        upstream_name: &str,
        stats: &pingap_upstream::UpstreamStats,
    ) {
        let labels = [upstream_name];
        if let Some(duration) = stats.discovery_duration {
            self.upstream_discovery_time
                .with_label_values(&labels)
                .set(duration.as_secs_f64());
        }
        if let Some(duration) = stats.selector_build_duration {
            self.upstream_selector_build_time
                .with_label_values(&labels)
                .set(duration.as_secs_f64());
        }
    }

    /// Records how long an upstream connection had been idle when the
    /// keep-alive pool evicted it to make room for a newer one (pingora only
    /// reports evictions, not idle timeouts or peer closes). The proxy server
    /// wires this into the connector's `keepalive_pool_callback`; a growing
    /// count means `upstream_keepalive_pool_size` is too small.
    pub fn observe_upstream_pool_eviction(&self, idle: Duration) {
        self.upstream_pool_eviction_idle_time
            .observe(idle.as_secs_f64());
    }

    /// Formats all metrics in Prometheus text format for scraping.
    ///
    /// # Returns
    /// - `Ok(Vec<u8>)` containing UTF-8 encoded metrics in Prometheus format
    /// - `Err(Error)` if metric encoding fails
    pub fn metrics(&self) -> Result<Vec<u8>> {
        let mut buffer = vec![];
        let encoder = TextEncoder::new();
        let metrics = self.gather();
        encoder.encode(&metrics, &mut buffer).map_err(|e| {
            Error::Prometheus {
                message: e.to_string(),
            }
        })?;
        Ok(buffer)
    }
}

/// Parsed push-mode Prometheus gateway target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushMetricsTarget {
    /// Push gateway URL with credentials stripped and `{{HOSTNAME}}` resolved.
    pub url: String,
    /// Optional HTTP Basic auth username.
    pub username: String,
    /// Optional HTTP Basic auth password.
    pub password: Option<String>,
    /// Push cadence configured by `?interval=...`, defaulting to 60s.
    pub interval: Duration,
}

/// Validates and parses a push-mode `prometheus_metrics` URL string.
pub fn parse_push_metrics_target(raw: &str) -> Result<PushMetricsTarget> {
    let mut info =
        Url::parse(raw.trim()).map_err(|e| Error::Url { source: e })?;
    if !matches!(info.scheme(), "http" | "https") {
        return Err(Error::Prometheus {
            message: format!(
                "unsupported prometheus push scheme: {}",
                info.scheme()
            ),
        });
    }

    let username = info.username().to_string();
    let password = info.password().map(|value| value.to_string());
    let _ = info.set_username("");
    let _ = info.set_password(None);
    let mut interval = Duration::from_secs(60);
    for (key, value) in info.query_pairs() {
        if key == "interval"
            && let Ok(v) = parse_duration(&value)
        {
            interval = v;
        }
    }
    let mut url = info.to_string();
    if url.contains(HOST_NAME_TAG) {
        url = url.replace(HOST_NAME_TAG, get_hostname());
    }

    Ok(PushMetricsTarget {
        url,
        username,
        password,
        interval,
    })
}

/// Shared handle updating push-mode Prometheus delivery for a server.
#[derive(Clone, Default)]
pub struct PrometheusPushHandle {
    target: Arc<ArcSwapOption<PushMetricsTarget>>,
    notify: Arc<Notify>,
    version: Arc<AtomicU64>,
}

impl PrometheusPushHandle {
    /// Creates a handle initialized with `initial`.
    pub fn new(initial: Option<PushMetricsTarget>) -> Self {
        Self {
            target: Arc::new(ArcSwapOption::new(initial.map(Arc::new))),
            notify: Arc::new(Notify::new()),
            version: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Replaces the active push target and wakes the push background service if changed.
    pub fn update(&self, next: Option<PushMetricsTarget>) {
        let prev = self.target.load_full();
        if prev.as_deref() == next.as_ref() {
            return;
        }
        self.target.store(next.map(Arc::new));
        self.version.fetch_add(1, Ordering::Release);
        self.notify.notify_one();
    }
}

/// Per-server background service that sleeps dormantly when push metrics are
/// disabled and pushes on schedule whenever [`PrometheusPushHandle`] holds a
/// [`PushMetricsTarget`].
pub struct PrometheusPushService {
    name: String,
    prometheus: Arc<OnceLock<Arc<Prometheus>>>,
    handle: PrometheusPushHandle,
    client: reqwest::Client,
}

impl PrometheusPushService {
    /// Creates a dynamic push service reading targets from `handle`.
    pub fn new(
        name: impl Into<String>,
        prometheus: Arc<OnceLock<Arc<Prometheus>>>,
        handle: PrometheusPushHandle,
    ) -> Self {
        Self {
            name: name.into(),
            prometheus,
            handle,
            client: reqwest::Client::new(),
        }
    }

    async fn wait_for_change(&self, shutdown: &mut ShutdownWatch) -> bool {
        tokio::select! {
            _ = shutdown.changed() => false,
            _ = self.handle.notify.notified() => true,
        }
    }

    async fn wait_interval_or_change(
        &self,
        shutdown: &mut ShutdownWatch,
        interval: Duration,
    ) -> bool {
        tokio::select! {
            _ = shutdown.changed() => false,
            _ = self.handle.notify.notified() => true,
            _ = tokio::time::sleep(interval) => true,
        }
    }
}

#[async_trait]
impl BackgroundService for PrometheusPushService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let version = self.handle.version.load(Ordering::Acquire);
            let Some(target) = self.handle.target.load_full() else {
                if self.handle.version.load(Ordering::Acquire) != version {
                    continue;
                }
                if !self.wait_for_change(&mut shutdown).await {
                    break;
                }
                continue;
            };
            let Some(p) = self.prometheus.get() else {
                if !self.wait_for_change(&mut shutdown).await {
                    break;
                }
                continue;
            };
            push_metrics_once(&self.name, &target, p, &self.client).await;
            if self.handle.version.load(Ordering::Acquire) != version {
                continue;
            }
            let interval = target.interval.max(Duration::from_millis(10));
            if !self.wait_interval_or_change(&mut shutdown, interval).await {
                break;
            }
        }
    }
}

/// Configuration for Prometheus push gateway integration
#[derive(Clone)]
struct PrometheusPushParams {
    /// Service identifier
    name: String,
    /// Parsed push target
    target: PushMetricsTarget,
    /// Reference to metrics collector
    p: Arc<Prometheus>,
    /// Reused across pushes so the connection to the gateway is kept.
    client: reqwest::Client,
}

async fn push_metrics_once(
    name: &str,
    target: &PushMetricsTarget,
    p: &Prometheus,
    client: &reqwest::Client,
) {
    let encoder = ProtobufEncoder::new();
    let mut buf = Vec::new();
    if let Err(e) = encoder.encode(&p.gather(), &mut buf) {
        error!(
            target: LOG_TARGET,
            name,
            error = %e,
            "encode prometheus metrics fail"
        );
        return;
    }
    let mut builder = client
        .post(&target.url)
        .header(http::header::CONTENT_TYPE, encoder.format_type())
        .body(buf);

    if !target.username.is_empty() {
        builder = builder.basic_auth(&target.username, target.password.clone());
    }

    match builder.timeout(Duration::from_secs(60)).send().await {
        Ok(res) => {
            if res.status().as_u16() >= 400 {
                error!(
                    target: LOG_TARGET,
                    name,
                    status = res.status().to_string(),
                    "push prometheus fail"
                );
            }
        },
        Err(e) => {
            // Without the url, which may carry a token in its query.
            error!(
                target: LOG_TARGET,
                name,
                error = %e.without_url(),
                "push prometheus fail"
            );
        },
    }
}

/// Pushes metrics to Prometheus pushgateway
///
/// # Arguments
/// * `count` - Current iteration count
/// * `offset` - Push frequency control
/// * `params` - Push configuration parameters
///
/// # Returns
/// * `Ok(true)` if push was attempted
/// * `Ok(false)` if skipped due to offset
/// * `Err` if push failed
async fn do_push(
    count: u32,
    offset: u32,
    params: &PrometheusPushParams,
) -> Result<bool, ServiceError> {
    if !count.is_multiple_of(offset) {
        return Ok(false);
    }
    push_metrics_once(&params.name, &params.target, &params.p, &params.client)
        .await;
    Ok(true)
}

struct PrometheusPushTask {
    offset: u32,
    params: PrometheusPushParams,
}

#[async_trait]
impl BackgroundTask for PrometheusPushTask {
    async fn execute(&self, count: u32) -> Result<bool, ServiceError> {
        do_push(count, self.offset, &self.params).await?;
        Ok(true)
    }
}

/// Create a new prometheus push service
pub fn new_prometheus_push_service(
    name: &str,
    url: &str,
    p: Arc<Prometheus>,
) -> Result<Box<dyn BackgroundTask>> {
    let target = parse_push_metrics_target(url)?;
    let interval = target.interval;
    let params = PrometheusPushParams {
        name: name.to_string(),
        target,
        p,
        client: reqwest::Client::new(),
    };
    // The push runs as a task of the shared background service, which ticks
    // once a minute, so the interval can only be a whole number of minutes.
    let offset = ((interval.as_secs() / 60) as u32).max(1);
    let effective = Duration::from_secs(offset as u64 * 60);
    if effective != interval {
        warn!(
            target: LOG_TARGET,
            name,
            requested = format_duration(interval).to_string(),
            effective = format_duration(effective).to_string(),
            "prometheus push interval is rounded to whole minutes"
        );
    }

    let task = Box::new(PrometheusPushTask { offset, params });
    Ok(task)
}

fn new_int_counter(server: &str, name: &str, help: &str) -> Result<IntCounter> {
    let mut opts = Opts::new(name, help);
    opts = opts.const_label("server", server);
    let counter =
        IntCounter::with_opts(opts).map_err(|e| Error::Prometheus {
            message: e.to_string(),
        })?;
    Ok(counter)
}

fn new_int_gauge(server: &str, name: &str, help: &str) -> Result<IntGauge> {
    let mut opts = Opts::new(name, help);
    opts = opts.const_label("server", server);
    let gauge = IntGauge::with_opts(opts).map_err(|e| Error::Prometheus {
        message: e.to_string(),
    })?;
    Ok(gauge)
}

fn new_int_counter_vec(
    server: &str,
    name: &str,
    help: &str,
    label_names: &[&str],
) -> Result<IntCounterVec> {
    let mut opts = Opts::new(name, help);
    opts = opts.const_label("server", server);
    let counter = IntCounterVec::new(opts, label_names).map_err(|e| {
        Error::Prometheus {
            message: e.to_string(),
        }
    })?;
    Ok(counter)
}

fn new_int_gauge_vec(
    server: &str,
    name: &str,
    help: &str,
    label_names: &[&str],
) -> Result<IntGaugeVec> {
    let mut opts = Opts::new(name, help);
    opts = opts.const_label("server", server);
    let gauge =
        IntGaugeVec::new(opts, label_names).map_err(|e| Error::Prometheus {
            message: e.to_string(),
        })?;
    Ok(gauge)
}

fn new_gauge_vec(
    server: &str,
    name: &str,
    help: &str,
    label_names: &[&str],
) -> Result<GaugeVec> {
    let mut opts = Opts::new(name, help);
    opts = opts.const_label("server", server);
    let gauge =
        GaugeVec::new(opts, label_names).map_err(|e| Error::Prometheus {
            message: e.to_string(),
        })?;
    Ok(gauge)
}

fn new_histogram(
    server: &str,
    name: &str,
    help: &str,
    buckets: &[f64],
) -> Result<Histogram> {
    let mut opts = Opts::new(name, help);
    if !server.is_empty() {
        opts = opts.const_label("server", server);
    }
    let histogram = Histogram::with_opts(HistogramOpts {
        common_opts: opts,
        buckets: Vec::from(buckets),
    })
    .map_err(|e| Error::Prometheus {
        message: e.to_string(),
    })?;
    Ok(histogram)
}
fn new_histogram_vec(
    server: &str,
    name: &str,
    help: &str,
    label_names: &[&str],
    buckets: &[f64],
) -> Result<HistogramVec> {
    let mut opts = HistogramOpts::new(name, help);
    if !server.is_empty() {
        opts = opts.const_label("server", server);
    }
    opts = opts.buckets(buckets.into());

    let histogram = HistogramVec::new(opts, label_names).map_err(|e| {
        Error::Prometheus {
            message: e.to_string(),
        }
    })?;

    Ok(histogram)
}

macro_rules! register_metric {
    ($r:expr, $constructor:ident, $($args:expr),*) => {{
        // call the constructor to create the metric
        let metric = $constructor($($args),*)?;
        $r.register(Box::new(metric.clone())).map_err(|e| Error::Prometheus {
            message: e.to_string(),
        })?;
        Ok(metric)
    }};
}

/// Create a prometheus metrics for server
pub fn new_prometheus(server: &str) -> Result<Prometheus> {
    let r = Registry::new();
    let http_requests_total = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_http_requests_total",
        "pingap total http requests",
        &["location"]
    )?;

    let http_requests_current = register_metric!(
        r,
        new_int_gauge_vec,
        server,
        "pingap_http_requests_current",
        "pingap current http requests",
        &["location"]
    )?;

    let http_received = register_metric!(
        r,
        new_histogram_vec,
        server,
        "pingap_http_received",
        "pingap http received from clients(KB)",
        &["location"],
        &[1.0, 5.0, 10.0, 50.0, 100.0, 1000.0]
    )?;
    let http_received_bytes = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_http_received_bytes",
        "pingap http received from clients(bytes)",
        &["location"]
    )?;
    let http_responses_codes = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_http_responses_codes",
        "pingap total responses sent to clients by code",
        &["location", "code"]
    )?;
    let http_response_time = register_metric!(
        r,
        new_histogram_vec,
        server,
        "pingap_http_response_time",
        "pingap http response time(second)",
        &["location"],
        &[
            0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0
        ]
    )?;
    let http_sent = register_metric!(
        r,
        new_histogram_vec,
        server,
        "pingap_http_sent",
        "pingap http sent to clients(KB)",
        &["location"],
        &[1.0, 5.0, 10.0, 50.0, 100.0, 1000.0, 10000.0]
    )?;
    let http_sent_bytes = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_http_sent_bytes",
        "pingap http sent to clients(bytes)",
        &["location"]
    )?;
    let connection_reuses = register_metric!(
        r,
        new_int_counter,
        server,
        "pingap_connection_reuses",
        "pingap connection reuses during tcp connect"
    )?;
    let tls_handshake_time = register_metric!(
        r,
        new_histogram,
        server,
        "pingap_tls_handshake_time",
        "pingap tls handshake time(second)",
        &[0.01, 0.05, 0.1, 0.5, 1.0]
    )?;

    let upstream_connections = register_metric!(
        r,
        new_int_gauge_vec,
        server,
        "pingap_upstream_connections",
        "pingap connected connections of upstream",
        &["upstream"]
    )?;
    let upstream_connections_current = register_metric!(
        r,
        new_int_gauge_vec,
        server,
        "pingap_upstream_connections_current",
        "pingap current connections of upstream",
        &["upstream"]
    )?;
    let upstream_tcp_connect_time = register_metric!(
        r,
        new_histogram_vec,
        server,
        "pingap_upstream_tcp_connect_time",
        "pingap upstream tcp connect time(second)",
        &["upstream"],
        &[0.005, 0.01, 0.05, 0.1, 0.5, 1.0]
    )?;
    let upstream_tls_handshake_time = register_metric!(
        r,
        new_histogram_vec,
        server,
        "pingap_upstream_tls_handshake_time",
        "pingap upstream tsl handshake time(second)",
        &["upstream"],
        &[0.01, 0.05, 0.1, 0.5, 1.0]
    )?;
    let upstream_reuses = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_upstream_reuses",
        "pingap connection reuse during connect to upstream",
        &["upstream"]
    )?;
    let upstream_processing_time = register_metric!(
        r,
        new_histogram_vec,
        server,
        "pingap_upstream_processing_time",
        "pingap upstream processing time(second)",
        &["upstream"],
        &[0.01, 0.02, 0.1, 0.5, 1.0, 5.0, 10.0]
    )?;
    let upstream_response_time = register_metric!(
        r,
        new_histogram_vec,
        server,
        "pingap_upstream_response_time",
        "pingap upstream response time(second)",
        &["upstream"],
        &[0.005, 0.01, 0.05, 0.1, 0.5, 1.0]
    )?;
    // The first token of a model takes seconds, the first byte of a page
    // milliseconds: buckets for both.
    let upstream_first_body_time = register_metric!(
        r,
        new_histogram_vec,
        server,
        "pingap_upstream_first_body_time",
        "pingap time from the upstream connection to the first chunk of the response body(second)",
        &["upstream"],
        &[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0]
    )?;
    let cache_lookup_time = register_metric!(
        r,
        new_histogram,
        server,
        "pingap_cache_lookup_time",
        "pingap cache lookup time(second)",
        &[0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0]
    )?;
    let cache_lock_time = register_metric!(
        r,
        new_histogram,
        server,
        "pingap_cache_lock_time",
        "pingap cache lock time(second)",
        &[0.01, 0.05, 0.1, 1.0, 3.0]
    )?;
    let cache_reading = register_metric!(
        r,
        new_int_gauge,
        server,
        "pingap_cache_reading",
        "pingap cache reading count"
    )?;
    let cache_writing = register_metric!(
        r,
        new_int_gauge,
        server,
        "pingap_cache_writing",
        "pingap cache writing count"
    )?;
    let compression_ratio = register_metric!(
        r,
        new_histogram,
        server,
        "pingap_compression_ratio",
        "pingap response compression ratio",
        &[1.0, 2.0, 3.0, 5.0, 10.0]
    )?;

    let memory = register_metric!(
        r,
        new_int_gauge,
        server,
        "pingap_memory",
        "pingap memory size(mb)"
    )?;
    let fd_count = register_metric!(
        r,
        new_int_gauge,
        server,
        "pingap_fd_count",
        "pingap open file count"
    )?;
    let tcp_count = register_metric!(
        r,
        new_int_gauge,
        server,
        "pingap_tcp_count",
        "pingap ipv4 tcp sockets in the network namespace"
    )?;
    let tcp6_count = register_metric!(
        r,
        new_int_gauge,
        server,
        "pingap_tcp6_count",
        "pingap ipv6 tcp sockets in the network namespace"
    )?;
    let upstream_backend_failure_rate = register_metric!(
        r,
        new_gauge_vec,
        server,
        "pingap_upstream_backend_failure_rate",
        "pingap sliding-window backend failure rate percent (0-100)",
        &["upstream", "backend"]
    )?;
    let upstream_backend_requests = register_metric!(
        r,
        new_int_gauge_vec,
        server,
        "pingap_upstream_backend_requests",
        "pingap sliding-window backend request count",
        &["upstream", "backend"]
    )?;
    let upstream_backend_circuit_state = register_metric!(
        r,
        new_int_gauge_vec,
        server,
        "pingap_upstream_backend_circuit_state",
        "pingap backend circuit state (0=closed,1=open,2=half-open)",
        &["upstream", "backend"]
    )?;
    let upstream_backend_healthy = register_metric!(
        r,
        new_int_gauge_vec,
        server,
        "pingap_upstream_backend_healthy",
        "pingap upstream backend health status (1=healthy,0=unhealthy)",
        &["upstream", "backend"]
    )?;
    let credential_pool_keys = register_metric!(
        r,
        new_int_gauge_vec,
        server,
        "pingap_credential_pool_keys",
        "pingap credential pool key count by pool and health state",
        &["pool", "state"]
    )?;
    let certificate_not_after_seconds = register_metric!(
        r,
        new_int_gauge_vec,
        server,
        "pingap_certificate_not_after_seconds",
        "pingap tls certificate expiration unix timestamp in seconds",
        &["name"]
    )?;
    let certificate_remaining_seconds = register_metric!(
        r,
        new_int_gauge_vec,
        server,
        "pingap_certificate_remaining_seconds",
        "pingap tls certificate remaining lifetime in seconds",
        &["name"]
    )?;

    let collectors: Vec<Box<dyn Collector>> =
        [CACHE_READING_TIME.as_ref(), CACHE_WRITING_TIME.as_ref()]
            .into_iter()
            .flatten()
            .map(|c| c.clone() as Box<dyn Collector>)
            .collect();
    for c in collectors {
        r.register(c).map_err(|e| Error::Prometheus {
            message: e.to_string(),
        })?;
    }

    let upstream_discovery_time = register_metric!(
        r,
        new_gauge_vec,
        server,
        "pingap_upstream_discovery_time",
        "pingap service discovery time of the latest backend refresh(second)",
        &["upstream"]
    )?;
    let upstream_selector_build_time = register_metric!(
        r,
        new_gauge_vec,
        server,
        "pingap_upstream_selector_build_time",
        "pingap selector build time of the latest backend refresh(second)",
        &["upstream"]
    )?;
    let upstream_pool_eviction_idle_time = register_metric!(
        r,
        new_histogram,
        server,
        "pingap_upstream_pool_eviction_idle_time",
        "pingap idle time of upstream keepalive connections when evicted from the pool(second)",
        &[0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0]
    )?;

    let http_responses_status = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_http_responses_status",
        "pingap http responses by exact status code",
        &["location", "status"]
    )?;
    let cache_responses = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_cache_responses",
        "pingap requests a cache was asked about, by what it had for them",
        &["location", "status"]
    )?;
    let upstream_errors = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_upstream_errors",
        "pingap requests that failed because of their upstream",
        &["upstream"]
    )?;
    let upstream_retries = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_upstream_retries",
        "pingap retries of requests after a failed upstream connection",
        &["upstream"]
    )?;
    let access_log_dropped = register_metric!(
        r,
        new_int_counter,
        server,
        "pingap_access_log_dropped",
        "pingap access log lines dropped because the logger was behind"
    )?;
    let cache_memory_evictions = register_metric!(
        r,
        new_int_counter,
        server,
        "pingap_cache_memory_evictions",
        "pingap objects evicted from the memory cache to stay within its size"
    )?;
    let config_reloads = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_config_reloads",
        "pingap reloads of the configuration by result",
        &["result"]
    )?;
    let config_last_reload_successful = register_metric!(
        r,
        new_int_gauge,
        server,
        "pingap_config_last_reload_successful",
        "pingap whether the last reload of the configuration was applied"
    )?;
    let config_last_reload_success_time = register_metric!(
        r,
        new_int_gauge,
        server,
        "pingap_config_last_reload_success_timestamp_seconds",
        "pingap unix time the configuration was last loaded or reloaded"
    )?;
    let stream_active_connections = register_metric!(
        r,
        new_int_gauge_vec,
        server,
        "pingap_stream_active_connections",
        "pingap current active layer 4 connections per stream",
        &["stream"]
    )?;
    let stream_connections_total = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_stream_connections_total",
        "pingap layer 4 connections by stream, upstream, and result",
        &["stream", "upstream", "result"]
    )?;
    let stream_bytes_total = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_stream_bytes_total",
        "pingap layer 4 bytes transferred by stream and direction",
        &["stream", "direction"]
    )?;
    let llm_tokens_total = register_metric!(
        r,
        new_int_counter_vec,
        server,
        "pingap_llm_tokens_total",
        "pingap total llm tokens processed by location, upstream, and kind",
        &["location", "upstream", "kind"]
    )?;
    // The configuration this process runs was loaded when it started.
    config_last_reload_successful.set(1);
    config_last_reload_success_time.set(pingap_core::now_sec() as i64);
    let build_info = register_metric!(
        r,
        new_int_gauge_vec,
        server,
        "pingap_build_info",
        "pingap build information, the value is always 1",
        &["version", "rustc_version"]
    )?;
    build_info
        .with_label_values(&[
            pingap_util::get_pkg_version(),
            pingap_util::get_rustc_version(),
        ])
        .set(1);
    let start_time = register_metric!(
        r,
        new_int_gauge,
        server,
        "pingap_start_time_seconds",
        "pingap unix time this server was started"
    )?;
    start_time.set(pingap_core::now_sec() as i64);
    // What was counted before this registry was there is not its to
    // report: a server made by a restart starts from the count as it is.
    let mirrored = |counter: IntCounter, value: u64| {
        let mirrored = Mirrored::new(counter);
        mirrored.seen.store(value, Ordering::Relaxed);
        mirrored
    };
    let reloads = super::config_reloads();

    let all = LocationMetrics::new(
        &PrometheusVecs {
            requests_total: &http_requests_total,
            requests_current: &http_requests_current,
            received: &http_received,
            received_bytes: &http_received_bytes,
            response_time: &http_response_time,
            sent: &http_sent,
            sent_bytes: &http_sent_bytes,
        },
        "",
    );
    let all_codes = CODE_LABELS
        .map(|code| http_responses_codes.with_label_values(&["", code]));

    Ok(Prometheus {
        r,
        all,
        all_codes,
        all_status: Default::default(),
        all_cache: Default::default(),
        cache_memory_evictions: mirrored(
            cache_memory_evictions,
            pingap_cache::memory_cache_evictions(),
        ),
        config_reload_success: mirrored(
            config_reloads.with_label_values(&["success"]),
            reloads.success,
        ),
        config_reload_failure: mirrored(
            config_reloads.with_label_values(&["failure"]),
            reloads.failure,
        ),
        config_last_reload_successful,
        config_last_reload_success_time,
        stream_active_connections,
        stream_connections_total,
        stream_bytes_total,
        llm_tokens_total,
        stream_connections_seen: Mutex::new(HashMap::new()),
        stream_bytes_seen: Mutex::new(HashMap::new()),
        stream_generations_seen: Mutex::new(HashMap::new()),
        http_responses_status,
        cache_responses,
        upstream_errors,
        upstream_retries,
        access_log_dropped,
        location_series: ArcSwap::from_pointee(AHashMap::new()),
        upstream_series: ArcSwap::from_pointee(AHashMap::new()),
        llm_tokens_series: ArcSwap::from_pointee(AHashMap::new()),
        known_upstreams: ArcSwap::from_pointee(Vec::new()),
        locations_gone_since: Mutex::new(HashMap::new()),
        http_requests_total,
        http_requests_current,
        http_received,
        http_received_bytes,
        http_responses_codes,
        http_response_time,
        http_sent,
        http_sent_bytes,
        connection_reuses,
        tls_handshake_time: ShardedHistogram::new(tls_handshake_time),
        upstream_connections,
        upstream_connections_current,
        upstream_tcp_connect_time,
        upstream_tls_handshake_time,
        upstream_reuses,
        upstream_processing_time,
        upstream_response_time,
        upstream_first_body_time,
        cache_lookup_time: ShardedHistogram::new(cache_lookup_time),
        cache_lock_time: ShardedHistogram::new(cache_lock_time),
        cache_reading,
        cache_writing,
        compression_ratio: ShardedHistogram::new(compression_ratio),
        memory,
        fd_count,
        tcp_count,
        tcp6_count,
        upstream_backend_failure_rate,
        upstream_backend_requests,
        upstream_backend_circuit_state,
        upstream_backend_healthy,
        credential_pool_keys,
        certificate_not_after_seconds,
        certificate_remaining_seconds,
        upstream_discovery_time,
        upstream_selector_build_time,
        upstream_pool_eviction_idle_time: ShardedHistogram::new(
            upstream_pool_eviction_idle_time,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::StatusCode;
    use pingap_core::{
        CompressionStat, ConnectionInfo, Ctx, Features, RequestState, Timing,
    };
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use std::time::{Duration, Instant};
    use tokio_test::io::Builder;

    /// The value of the exported series whose name starts with `name` and
    /// whose line carries every fragment of `labels`. Order-independent, so
    /// it does not depend on how the encoder sorts label pairs.
    fn metric_value(buf: &str, name: &str, labels: &[&str]) -> Option<String> {
        buf.lines()
            .filter(|line| line.starts_with(name))
            .find(|line| labels.iter().all(|label| line.contains(label)))
            .and_then(|line| line.split_whitespace().next_back())
            .map(str::to_string)
    }

    #[test]
    fn test_code_class() {
        for (code, label) in [
            (100, "1xx"),
            (204, "2xx"),
            (302, "3xx"),
            (404, "4xx"),
            (502, "5xx"),
            (0, "unknown"),
            (999, "unknown"),
        ] {
            assert_eq!(label, CODE_LABELS[code_class(code)], "{code}");
        }
    }

    #[test]
    fn test_upstream_pool_eviction_idle_time() {
        let p = new_prometheus("pingap").unwrap();
        p.observe_upstream_pool_eviction(Duration::from_secs(3));
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            true,
            buf.contains(
                "pingap_upstream_pool_eviction_idle_time_count{server=\"pingap\"} 1"
            ),
            "{buf}"
        );
        assert_eq!(
            true,
            buf.contains(
                "pingap_upstream_pool_eviction_idle_time_sum{server=\"pingap\"} 3"
            ),
            "{buf}"
        );
    }

    #[tokio::test]
    async fn test_new_prometheus() {
        let headers = [
            "Host: github.com",
            "Referer: https://github.com/",
            "user-agent: pingap/0.1.1",
            "Cookie: deviceId=abc",
            "Accept: application/json",
            "X-Forwarded-For: 1.1.1.1, 2.2.2.2",
        ]
        .join("\r\n");
        let input_header =
            format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
        let mock_io = Builder::new().read(input_header.as_bytes()).build();

        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let p = new_prometheus("pingap").unwrap();
        p.on_request_start();
        p.on_location_matched("lo");

        p.after(
            &session,
            &Ctx {
                timing: Timing {
                    created_at: Instant::now(),
                    tls_handshake: Some(1),
                    upstream_tcp_connect: Some(2),
                    upstream_tls_handshake: Some(3),
                    upstream_processing: Some(10),
                    upstream_response: Some(5),
                    upstream_first_body: Some(1200),
                    cache_lookup: Some(11),
                    cache_lock: Some(12),
                    ..Default::default()
                },
                state: RequestState {
                    status: Some(StatusCode::from_u16(200).unwrap()),
                    payload_size: 1024,
                    ..Default::default()
                },
                conn: ConnectionInfo {
                    reused: true,
                    ..Default::default()
                },
                features: Some(Box::new(Features {
                    compression_stat: Some(CompressionStat {
                        in_bytes: 1024,
                        out_bytes: 512,
                        duration: Duration::from_millis(20),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
                upstream: pingap_core::UpstreamInfo {
                    name: "upstream".into(),
                    location: "lo".into(),
                    reused: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        // Counted once for the total and once for the matched location, and
        // the in-flight gauge is back to zero on both.
        for labels in ["location=\"\"", "location=\"lo\""] {
            assert_eq!(
                Some("1".to_string()),
                metric_value(&buf, "pingap_http_requests_total{", &[labels]),
                "{labels}: {buf}"
            );
            assert_eq!(
                Some("0".to_string()),
                metric_value(&buf, "pingap_http_requests_current{", &[labels]),
                "{labels}: {buf}"
            );
            assert_eq!(
                Some("1".to_string()),
                metric_value(
                    &buf,
                    "pingap_http_responses_codes{",
                    &[labels, "code=\"2xx\""]
                ),
                "{labels}: {buf}"
            );
            assert_eq!(
                Some("1024".to_string()),
                metric_value(&buf, "pingap_http_received_bytes{", &[labels]),
                "{labels}: {buf}"
            );
        }
        // Upstream and cache timings reached their histograms.
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_upstream_response_time_count{",
                &["upstream=\"upstream\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("1.2".to_string()),
            metric_value(
                &buf,
                "pingap_upstream_first_body_time_sum{",
                &["upstream=\"upstream\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("1".to_string()),
            metric_value(&buf, "pingap_cache_lookup_time_count{", &[]),
            "{buf}"
        );
    }

    /// A request that matches no location still counts towards the totals;
    /// it used to be invisible, so a flood of 404s showed up nowhere.
    #[tokio::test]
    async fn test_request_without_location_is_counted() {
        let input_header = "GET /nope HTTP/1.1\r\nHost: github.com\r\n\r\n";
        let mock_io = Builder::new().read(input_header.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let p = new_prometheus("pingap").unwrap();
        p.on_request_start();
        p.on_location_matched("");
        p.after(&session, &Ctx::default());

        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            Some("1".to_string()),
            metric_value(&buf, "pingap_http_requests_total{", &[]),
            "{buf}"
        );
        assert_eq!(
            Some("0".to_string()),
            metric_value(&buf, "pingap_http_requests_current{", &[]),
            "{buf}"
        );
        // No status was set, so it lands in the unknown class.
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_http_responses_codes{",
                &["code=\"unknown\""]
            ),
            "{buf}"
        );
        // And no per-location series was created.
        assert_eq!(false, buf.contains("location=\"lo\""), "{buf}");
    }

    /// Regression: a phase that never finished still holds its start
    /// marker, a negative number - a HEAD or a 204 has no body to end the
    /// response phase, an upstream that never answers nothing to end the
    /// processing one. The histograms took the marker for a duration: it
    /// came off their sum and counted in the fastest bucket.
    #[tokio::test]
    async fn test_unfinished_upstream_phases_are_not_observed() {
        let mock_io = Builder::new()
            .read(b"HEAD / HTTP/1.1\r\nHost: github.com\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let p = new_prometheus("pingap").unwrap();
        let request = |processing: i32, response: i32| {
            p.on_request_start();
            p.on_location_matched("lo");
            p.after(
                &session,
                &Ctx {
                    timing: Timing {
                        created_at: Instant::now(),
                        upstream_processing: Some(processing),
                        upstream_response: Some(response),
                        upstream_first_body: Some(response),
                        ..Default::default()
                    },
                    state: RequestState {
                        status: Some(StatusCode::OK),
                        ..Default::default()
                    },
                    upstream: pingap_core::UpstreamInfo {
                        name: "markers".into(),
                        location: "lo".into(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
        };
        let value = |name: &str| {
            let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
            metric_value(&buf, name, &["upstream=\"markers\""])
        };

        // Both phases finished: 20ms and 10ms.
        request(20, 10);
        assert_eq!(
            Some("1".to_string()),
            value("pingap_upstream_response_time_count{")
        );
        // Neither did: the markers of a start at 50ms and at 60ms.
        request(-51, -61);
        for name in [
            "pingap_upstream_processing_time",
            "pingap_upstream_response_time",
            "pingap_upstream_first_body_time",
        ] {
            assert_eq!(
                Some("1".to_string()),
                value(&format!("{name}_count{{")),
                "{name}"
            );
            let sum: f64 =
                value(&format!("{name}_sum{{")).unwrap().parse().unwrap();
            assert_eq!(true, sum > 0.0, "{name}: {sum}");
        }
    }

    /// The per-upstream series of an upstream that left the configuration
    /// stop being exported instead of lingering with their last value.
    #[test]
    fn test_cache_class() {
        let label = |phase| cache_class(phase).map(|index| CACHE_LABELS[index]);
        assert_eq!(Some("hit"), label(CachePhase::Hit));
        assert_eq!(Some("miss"), label(CachePhase::Miss));
        assert_eq!(Some("expired"), label(CachePhase::Expired));
        assert_eq!(Some("stale"), label(CachePhase::Stale));
        assert_eq!(Some("stale"), label(CachePhase::StaleUpdating));
        assert_eq!(Some("revalidated"), label(CachePhase::Revalidated));
        assert_eq!(
            Some("revalidated"),
            label(CachePhase::RevalidatedNoCache(NoCacheReason::Custom("x")))
        );
        assert_eq!(Some("bypass"), label(CachePhase::Bypass));
        // Asked, and the response was not one to keep.
        assert_eq!(
            Some("uncacheable"),
            label(CachePhase::Disabled(NoCacheReason::OriginNotCache))
        );
        assert_eq!(
            Some("uncacheable"),
            label(CachePhase::Disabled(NoCacheReason::ResponseTooLarge))
        );
        // No cache was asked, or it never got to an answer.
        assert_eq!(None, label(CachePhase::Uninit));
        assert_eq!(None, label(CachePhase::CacheKey));
        assert_eq!(
            None,
            label(CachePhase::Disabled(NoCacheReason::NeverEnabled))
        );
    }

    /// A counter that follows a count of the process adds what the count
    /// grew by, and nothing of what was there before it.
    #[test]
    fn test_mirrored_counter() {
        let mirrored =
            Mirrored::new(IntCounter::new("mirrored", "help").unwrap());
        mirrored.seen.store(40, Ordering::Relaxed);
        mirrored.follow(40);
        assert_eq!(0, mirrored.counter.get());
        mirrored.follow(43);
        assert_eq!(3, mirrored.counter.get());
        mirrored.follow(43);
        assert_eq!(3, mirrored.counter.get());
        mirrored.follow(50);
        assert_eq!(10, mirrored.counter.get());
        // A count never goes back; if it did, nothing is taken off.
        mirrored.follow(10);
        assert_eq!(10, mirrored.counter.get());
        mirrored.follow(12);
        assert_eq!(10, mirrored.counter.get());
        mirrored.follow(52);
        assert_eq!(12, mirrored.counter.get());
    }

    /// The exact status, the retries and the errors of an upstream, the
    /// dropped access log lines, and what says which build this is.
    #[tokio::test]
    async fn test_status_upstream_and_process_metrics() {
        let mock_io = Builder::new()
            .read(b"GET / HTTP/1.1\r\nHost: github.com\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let p = new_prometheus("pingap").unwrap();
        let request = |status: u16, location: &str, retries: u8| {
            p.on_request_start();
            p.on_location_matched(location);
            p.after(
                &session,
                &Ctx {
                    state: RequestState {
                        status: StatusCode::from_u16(status).ok(),
                        ..Default::default()
                    },
                    upstream: pingap_core::UpstreamInfo {
                        name: if location.is_empty() { "" } else { "up" }
                            .into(),
                        location: location.into(),
                        retries,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
        };
        request(200, "lo", 0);
        request(200, "lo", 2);
        request(404, "lo", 0);
        request(429, "other", 1);
        // Matched no location: counted for the total alone.
        request(404, "", 0);
        // Ended without a status: none to count.
        request(0, "lo", 0);
        p.on_upstream_error("up");
        p.on_upstream_error("up");
        p.on_upstream_error("");
        p.on_access_log_dropped();

        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        let value = |name: &str, labels: &[&str]| {
            metric_value(&buf, name, labels).unwrap_or_else(|| "-".to_string())
        };
        for (location, status, expected) in [
            ("lo", "200", "2"),
            ("lo", "404", "1"),
            ("other", "429", "1"),
            ("", "200", "2"),
            ("", "404", "2"),
            ("", "429", "1"),
            // Not answered there: no series, not one that reads 0.
            ("lo", "429", "-"),
            ("other", "200", "-"),
        ] {
            assert_eq!(
                expected,
                value(
                    "pingap_http_responses_status{",
                    &[
                        &format!("location=\"{location}\""),
                        &format!("status=\"{status}\"")
                    ]
                ),
                "{location} {status}: {buf}"
            );
        }
        // The classes go on as before, the request without a status in
        // `unknown`.
        assert_eq!(
            "2",
            value(
                "pingap_http_responses_codes{",
                &["location=\"lo\"", "code=\"2xx\""]
            )
        );
        assert_eq!(
            "1",
            value(
                "pingap_http_responses_codes{",
                &["location=\"lo\"", "code=\"unknown\""]
            )
        );
        assert_eq!(
            "3",
            value("pingap_upstream_retries{", &["upstream=\"up\""])
        );
        assert_eq!("2", value("pingap_upstream_errors{", &["upstream=\"up\""]));
        assert_eq!("1", value("pingap_access_log_dropped{", &[]));
        // No cache was asked about any of these.
        assert_eq!("-", value("pingap_cache_responses{", &[]));
        assert_eq!(
            "1",
            value(
                "pingap_build_info{",
                &[&format!("version=\"{}\"", pingap_util::get_pkg_version())]
            )
        );
        let started: u64 =
            value("pingap_start_time_seconds{", &[]).parse().unwrap();
        assert_eq!(true, started + 60 > pingap_core::now_sec());
        // There from the first scrape on, whatever the reloads were.
        for name in [
            "pingap_config_last_reload_successful{",
            "pingap_config_last_reload_success_timestamp_seconds{",
            "pingap_cache_memory_evictions{",
        ] {
            assert_eq!(false, "-" == value(name, &[]), "{name}: {buf}");
        }

        // An upstream that is gone takes its errors and retries with it.
        let stats = |names: &[&str]| -> HashMap<String, pingap_upstream::UpstreamStats> {
            names
                .iter()
                .map(|name| (name.to_string(), Default::default()))
                .collect()
        };
        p.forget_removed_upstreams(&stats(&["up"]));
        p.forget_removed_upstreams(&stats(&[]));
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        for name in ["pingap_upstream_retries{", "pingap_upstream_errors{"] {
            assert_eq!(None, metric_value(&buf, name, &[]), "{name}: {buf}");
        }
    }

    /// Regression: the series of a location were kept by name for as long
    /// as the process ran, whatever became of the location.
    #[test]
    fn test_forget_removed_locations() {
        let p = new_prometheus("pingap").unwrap();
        let count = |p: &Prometheus, location: &str| {
            let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
            buf.lines()
                .filter(|line| {
                    line.contains(&format!("location=\"{location}\""))
                })
                .count()
        };
        for location in ["kept", "gone"] {
            p.on_location_matched(location);
            p.http_sent_bytes.with_label_values(&[location]).inc();
            p.http_responses_codes
                .with_label_values(&[location, "4xx"])
                .inc();
            p.http_responses_status
                .with_label_values(&[location, "404"])
                .inc();
            p.cache_responses
                .with_label_values(&[location, "hit"])
                .inc();
        }
        let kept = count(&p, "kept");
        assert_eq!(true, kept > 10, "{kept}");
        assert_eq!(kept, count(&p, "gone"));

        // A request of it is still on its way: counted when it ends, it
        // is to find the series it was counted in when it came.
        let is_configured = |name: &str| name == "kept";
        p.forget_removed_locations(is_configured, Duration::ZERO);
        assert_eq!(kept, count(&p, "gone"));
        p.with_location("gone", |series| series.requests_current.dec());
        p.forget_removed_locations(is_configured, Duration::ZERO);
        assert_eq!(0, count(&p, "gone"));
        assert_eq!(kept, count(&p, "kept"));
        assert_eq!(false, p.location_series.load().contains_key("gone"));
        // The requests of all locations are counted as before.
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_http_requests_total{",
                &["location=\"kept\""]
            )
        );

        // One of the name that comes back starts anew.
        p.on_location_matched("gone");
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_http_requests_total{",
                &["location=\"gone\""]
            )
        );
        // Nothing is gone while every location is configured.
        p.with_location("gone", |series| series.requests_current.dec());
        p.forget_removed_locations(|_| true, Duration::ZERO);
        assert_eq!(true, count(&p, "gone") > 0);

        // Not before it has been gone for a while: a request may still
        // be matched to it, by a route that is about to be replaced.
        let hour = Duration::from_secs(3600);
        p.forget_removed_locations(is_configured, hour);
        p.forget_removed_locations(is_configured, hour);
        assert_eq!(true, count(&p, "gone") > 0);
        assert_eq!(true, p.locations_gone_since.lock().contains_key("gone"));
        // Configured again meanwhile, it is not on its way out any more.
        p.forget_removed_locations(|_| true, hour);
        assert_eq!(true, p.locations_gone_since.lock().is_empty());

        // A request that was counted in series which were dropped before
        // it ended makes them anew, and leaves them below zero: dropped
        // as well.
        p.forget_removed_locations(is_configured, Duration::ZERO);
        assert_eq!(0, count(&p, "gone"));
        p.with_location("gone", |series| series.requests_current.dec());
        assert_eq!(true, count(&p, "gone") > 0);
        p.forget_removed_locations(is_configured, Duration::ZERO);
        assert_eq!(0, count(&p, "gone"));
    }

    #[test]
    fn test_forget_removed_upstreams() {
        let p = new_prometheus("pingap").unwrap();
        p.upstream_connections.with_label_values(&["kept"]).set(1);
        p.upstream_connections.with_label_values(&["gone"]).set(2);
        p.upstream_reuses.with_label_values(&["gone"]).inc();

        let live: HashMap<String, pingap_upstream::UpstreamStats> =
            ["kept", "gone"]
                .into_iter()
                .map(|name| (name.to_string(), Default::default()))
                .collect();
        p.forget_removed_upstreams(&live);
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(true, buf.contains("upstream=\"gone\""), "{buf}");

        let live: HashMap<String, pingap_upstream::UpstreamStats> =
            HashMap::from([("kept".to_string(), Default::default())]);
        p.forget_removed_upstreams(&live);
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(false, buf.contains("upstream=\"gone\""), "{buf}");
        assert_eq!(true, buf.contains("upstream=\"kept\""), "{buf}");
    }

    /// The series of a location and of an upstream are found once and kept.
    /// What is kept for an upstream goes when the upstream does: one that
    /// comes back under its name is counted in its new series, not in ones
    /// that are no longer exported. And a series still only appears once
    /// it has a value.
    #[tokio::test]
    async fn test_series_are_kept_and_follow_removal() {
        let mock_io = Builder::new()
            .read(b"GET / HTTP/1.1\r\nHost: github.com\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let p = new_prometheus("pingap").unwrap();
        let ctx = Ctx {
            state: RequestState {
                status: Some(StatusCode::OK),
                ..Default::default()
            },
            upstream: pingap_core::UpstreamInfo {
                name: "up".into(),
                location: "lo".into(),
                reused: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let request = || {
            p.on_request_start();
            p.on_location_matched("lo");
            p.after(&session, &ctx);
        };
        let metrics = || String::from_utf8(p.metrics().unwrap()).unwrap();
        let reuses = |buf: &str| {
            metric_value(buf, "pingap_upstream_reuses{", &["upstream=\"up\""])
        };

        request();
        request();
        let buf = metrics();
        assert_eq!(
            Some("2".to_string()),
            metric_value(
                &buf,
                "pingap_http_requests_total{",
                &["location=\"lo\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("2".to_string()),
            metric_value(
                &buf,
                "pingap_http_responses_codes{",
                &["location=\"lo\"", "code=\"2xx\""]
            ),
            "{buf}"
        );
        assert_eq!(Some("2".to_string()), reuses(&buf), "{buf}");
        // Nothing was sent and nothing failed: no series for either.
        assert_eq!(
            None,
            metric_value(&buf, "pingap_http_sent_bytes{", &["location=\"lo\""]),
            "{buf}"
        );
        assert_eq!(false, buf.contains("code=\"5xx\",location=\"lo\""));
        assert_eq!(
            false,
            buf.contains("pingap_upstream_tls_handshake_time"),
            "{buf}"
        );

        // The upstream leaves the configuration, and comes back.
        let live: HashMap<String, pingap_upstream::UpstreamStats> =
            HashMap::from([("up".to_string(), Default::default())]);
        p.forget_removed_upstreams(&live);
        p.forget_removed_upstreams(&HashMap::new());
        assert_eq!(None, reuses(&metrics()));
        assert_eq!(true, p.upstream_series.load().is_empty());
        request();
        assert_eq!(Some("1".to_string()), reuses(&metrics()));
    }

    #[test]
    fn test_stream_prometheus_metrics() {
        let p = new_prometheus("pingap").unwrap();
        let name = format!("prom-stream-{}", std::process::id());
        super::super::stream_connection_open(&name);
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_stream_active_connections{",
                &[&format!("stream=\"{name}\"")]
            ),
            "{buf}"
        );

        super::super::stream_connection_close(&name, "tcp_up", "ok", 512, 1024);
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            Some("0".to_string()),
            metric_value(
                &buf,
                "pingap_stream_active_connections{",
                &[&format!("stream=\"{name}\"")]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &[
                    "result=\"ok\"",
                    &format!("stream=\"{name}\""),
                    "upstream=\"tcp_up\"",
                ]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("512".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["direction=\"tx\"", &format!("stream=\"{name}\"")]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("1024".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["direction=\"rx\"", &format!("stream=\"{name}\"")]
            ),
            "{buf}"
        );
    }

    fn gather_text(p: &Prometheus) -> String {
        let encoder = TextEncoder::new();
        let mut out = Vec::new();
        encoder.encode(&p.r.gather(), &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn test_stream_prometheus_prunes_removed_streams() {
        let p = new_prometheus("pingap").unwrap();
        let metrics = crate::stream_metrics::StreamMetrics::new();

        metrics.open("kept");
        metrics.close("kept", "up_kept", "ok", 100, 200);
        metrics.open("gone");
        metrics.close("gone", "up_gone", "ok", 300, 400);

        p.refresh_stream_metrics_from(&metrics.snapshot());
        let buf = gather_text(&p);
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &["stream=\"gone\"", "upstream=\"up_gone\"", "result=\"ok\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("300".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["stream=\"gone\"", "direction=\"tx\""]
            ),
            "{buf}"
        );

        metrics.forget_removed(&["kept"]);
        p.refresh_stream_metrics_from(&metrics.snapshot());
        let buf = gather_text(&p);
        assert_eq!(false, buf.contains("stream=\"gone\""), "{buf}");
        assert_eq!(
            false,
            p.stream_connections_seen
                .lock()
                .keys()
                .any(|(s, _, _)| s == "gone")
        );
        assert_eq!(
            false,
            p.stream_bytes_seen.lock().keys().any(|(s, _)| s == "gone")
        );
        assert_eq!(
            false,
            p.stream_generations_seen.lock().contains_key("gone")
        );

        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &["stream=\"kept\"", "upstream=\"up_kept\"", "result=\"ok\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("100".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["stream=\"kept\"", "direction=\"tx\""]
            ),
            "{buf}"
        );
    }

    #[test]
    fn test_stream_prometheus_recreate_same_name_across_and_between_scrapes() {
        let p = new_prometheus("pingap").unwrap();
        let metrics = crate::stream_metrics::StreamMetrics::new();

        // Part A: recreate across an intervening scrape.
        for _ in 0..3 {
            metrics.open("echo");
            metrics.close("echo", "up", "ok", 512, 1024);
        }
        p.refresh_stream_metrics_from(&metrics.snapshot());
        let buf = gather_text(&p);
        assert_eq!(
            Some("3".to_string()),
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &["stream=\"echo\"", "upstream=\"up\"", "result=\"ok\""]
            )
        );
        assert_eq!(
            Some("1536".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["stream=\"echo\"", "direction=\"tx\""]
            )
        );

        // Remove and scrape once while absent: series and seen maps are pruned.
        metrics.forget_removed(&[]);
        p.refresh_stream_metrics_from(&metrics.snapshot());
        let buf = gather_text(&p);
        assert_eq!(false, buf.contains("stream=\"echo\""), "{buf}");
        assert_eq!(true, p.stream_connections_seen.lock().is_empty());
        assert_eq!(true, p.stream_bytes_seen.lock().is_empty());

        // Recreate with the same name and record counts starting from 1.
        metrics.open("echo");
        metrics.close("echo", "up", "ok", 64, 128);
        p.refresh_stream_metrics_from(&metrics.snapshot());
        let buf = gather_text(&p);
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &["stream=\"echo\"", "upstream=\"up\"", "result=\"ok\""]
            )
        );
        assert_eq!(
            Some("64".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["stream=\"echo\"", "direction=\"tx\""]
            )
        );

        // Part B: delete and recreate between two scrapes (no intervening scrape).
        for _ in 0..4 {
            metrics.open("echo");
            metrics.close("echo", "up", "ok", 109, 218);
        }
        metrics.open("echo");
        metrics.close("echo", "old_up", "err", 0, 0);
        p.refresh_stream_metrics_from(&metrics.snapshot());
        let buf = gather_text(&p);
        assert_eq!(
            Some("5".to_string()),
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &["stream=\"echo\"", "upstream=\"up\"", "result=\"ok\""]
            )
        );
        assert_eq!(
            Some("500".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["stream=\"echo\"", "direction=\"tx\""]
            )
        );

        // Forget and recreate "echo" before the next scrape; new counts start at 1
        // and must increment immediately rather than stalling on `total > prev`.
        metrics.forget_removed(&[]);
        metrics.open("echo");
        metrics.close("echo", "up", "ok", 100, 200);
        p.refresh_stream_metrics_from(&metrics.snapshot());
        let buf = gather_text(&p);
        assert_eq!(
            Some("6".to_string()),
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &["stream=\"echo\"", "upstream=\"up\"", "result=\"ok\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("600".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["stream=\"echo\"", "direction=\"tx\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("1200".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["stream=\"echo\"", "direction=\"rx\""]
            ),
            "{buf}"
        );
        // Orphaned label from the previous generation is pruned too.
        assert_eq!(
            None,
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &["stream=\"echo\"", "upstream=\"old_up\""]
            ),
            "{buf}"
        );

        // Subsequent connections in the new generation continue incrementing.
        metrics.open("echo");
        metrics.close("echo", "up", "ok", 50, 50);
        p.refresh_stream_metrics_from(&metrics.snapshot());
        let buf = gather_text(&p);
        assert_eq!(
            Some("7".to_string()),
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &["stream=\"echo\"", "upstream=\"up\"", "result=\"ok\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("650".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["stream=\"echo\"", "direction=\"tx\""]
            ),
            "{buf}"
        );
    }

    #[test]
    fn test_stream_prometheus_recreated_open_conn_and_stale_generation() {
        let p = new_prometheus("pingap").unwrap();

        // First connection is open before any closed-connection or byte counters arrive.
        p.refresh_stream_metrics_from(&crate::StreamMetricsSnapshot {
            active: vec![("edge".to_string(), 1)],
            connections: vec![],
            bytes: vec![],
            generations: vec![("edge".to_string(), 2)],
        });
        let buf = gather_text(&p);
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_stream_active_connections{",
                &["stream=\"edge\""]
            ),
            "{buf}"
        );
        assert_eq!(
            None,
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &["stream=\"edge\""]
            ),
            "{buf}"
        );
        assert_eq!(
            None,
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["stream=\"edge\""]
            ),
            "{buf}"
        );

        // Current generation 2 records traffic.
        p.refresh_stream_metrics_from(&crate::StreamMetricsSnapshot {
            active: vec![("edge".to_string(), 2)],
            connections: vec![(
                ("edge".to_string(), "up1".to_string(), "ok".to_string()),
                3,
            )],
            bytes: vec![(("edge".to_string(), "tx"), 42)],
            generations: vec![("edge".to_string(), 2)],
        });
        let buf = gather_text(&p);
        assert_eq!(
            Some("2".to_string()),
            metric_value(
                &buf,
                "pingap_stream_active_connections{",
                &["stream=\"edge\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("3".to_string()),
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &["stream=\"edge\"", "upstream=\"up1\"", "result=\"ok\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("42".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["stream=\"edge\"", "direction=\"tx\""]
            ),
            "{buf}"
        );

        // Stale snapshot (generation 1 < seen 2) is ignored for active, connections, and bytes.
        p.refresh_stream_metrics_from(&crate::StreamMetricsSnapshot {
            active: vec![("edge".to_string(), 99)],
            connections: vec![(
                ("edge".to_string(), "up1".to_string(), "ok".to_string()),
                500,
            )],
            bytes: vec![(("edge".to_string(), "tx"), 999)],
            generations: vec![("edge".to_string(), 1)],
        });
        let buf = gather_text(&p);
        assert_eq!(
            None,
            metric_value(
                &buf,
                "pingap_stream_active_connections{",
                &["stream=\"edge\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("3".to_string()),
            metric_value(
                &buf,
                "pingap_stream_connections_total{",
                &["stream=\"edge\"", "upstream=\"up1\"", "result=\"ok\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("42".to_string()),
            metric_value(
                &buf,
                "pingap_stream_bytes_total{",
                &["stream=\"edge\"", "direction=\"tx\""]
            ),
            "{buf}"
        );
    }

    #[test]
    fn test_upstream_backend_healthy_metrics() {
        type UpstreamEntryList = Vec<(String, Arc<pingap_upstream::Upstream>)>;
        struct TestUpstreams(Arc<Mutex<UpstreamEntryList>>);
        impl UpstreamProvider for TestUpstreams {
            fn get(
                &self,
                name: &str,
            ) -> Option<Arc<pingap_upstream::Upstream>> {
                self.0
                    .lock()
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
            }
            fn list(&self) -> Vec<(String, Arc<pingap_upstream::Upstream>)> {
                self.0.lock().clone()
            }
        }

        let conf = pingap_config::UpstreamConf {
            addrs: vec![
                "127.0.0.1:9001".to_string(),
                "127.0.0.1:9002".to_string(),
            ],
            ..Default::default()
        };
        let up = Arc::new(
            pingap_upstream::Upstream::new("api", &conf, None).unwrap(),
        );
        let backends = up.get_backends().unwrap();
        for backend in backends.get_backend().iter() {
            if backend.addr.to_string() == "127.0.0.1:9002" {
                backends.set_enable(backend, false);
            }
        }
        let provider =
            TestUpstreams(Arc::new(Mutex::new(vec![("api".to_string(), up)])));
        let p = new_prometheus("pingap").unwrap();
        p.refresh_upstream_backend_metrics_from(&provider);

        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_upstream_backend_healthy{",
                &["upstream=\"api\"", "backend=\"127.0.0.1:9001\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("0".to_string()),
            metric_value(
                &buf,
                "pingap_upstream_backend_healthy{",
                &["upstream=\"api\"", "backend=\"127.0.0.1:9002\""]
            ),
            "{buf}"
        );

        // Removing the upstream drops its backend health series.
        provider.0.lock().clear();
        p.refresh_upstream_backend_metrics_from(&provider);
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            None,
            metric_value(
                &buf,
                "pingap_upstream_backend_healthy{",
                &["upstream=\"api\""]
            ),
            "{buf}"
        );
    }

    #[test]
    fn test_certificate_expiry_metrics() {
        struct TestCertProvider(Arc<ArcSwap<DynamicCertificates>>);
        impl CertificateProvider for TestCertProvider {
            fn get(
                &self,
                sni: &str,
            ) -> Option<Arc<pingap_certificate::TlsCertificate>> {
                self.0.load().get(sni).cloned()
            }
            fn list(&self) -> Arc<DynamicCertificates> {
                self.0.load().clone()
            }
            fn store(&self, data: DynamicCertificates) {
                self.0.store(Arc::new(data));
            }
        }

        let make_cert = |name: Option<&str>, not_after: i64| {
            Arc::new(pingap_certificate::TlsCertificate {
                name: name.map(str::to_string),
                info: Some(pingap_certificate::Certificate {
                    not_after,
                    ..Default::default()
                }),
                ..Default::default()
            })
        };

        let p = new_prometheus("pingap").unwrap();
        let now = 2_000_000_000_i64;
        let mut certs = DynamicCertificates::new();
        // Same certificate name serving two domains is deduplicated.
        let valid_cert = make_cert(Some("site"), now + 3600);
        certs.insert("a.example.com".to_string(), valid_cert.clone());
        certs.insert("b.example.com".to_string(), valid_cert);
        // Expired certificate yields negative remaining seconds.
        certs.insert(
            "expired.example.com".to_string(),
            make_cert(Some("old"), now - 120),
        );
        // Unparsed entry without `info` is skipped.
        certs.insert(
            "broken.example.com".to_string(),
            Arc::new(pingap_certificate::TlsCertificate::default()),
        );

        p.refresh_certificate_metrics_from(&certs, now);
        let encoder = TextEncoder::new();
        let mut out = Vec::new();
        encoder.encode(&p.r.gather(), &mut out).unwrap();
        let buf = String::from_utf8(out).unwrap();
        assert_eq!(
            Some((now + 3600).to_string()),
            metric_value(
                &buf,
                "pingap_certificate_not_after_seconds{",
                &["name=\"site\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("3600".to_string()),
            metric_value(
                &buf,
                "pingap_certificate_remaining_seconds{",
                &["name=\"site\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some((now - 120).to_string()),
            metric_value(
                &buf,
                "pingap_certificate_not_after_seconds{",
                &["name=\"old\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("-120".to_string()),
            metric_value(
                &buf,
                "pingap_certificate_remaining_seconds{",
                &["name=\"old\""]
            ),
            "{buf}"
        );
        assert_eq!(false, buf.contains("broken.example.com"), "{buf}");

        // Removed certificates are cleared on the next refresh, and provider registration works via gather().
        let provider_store =
            Arc::new(ArcSwap::from_pointee(DynamicCertificates::new()));
        let provider = Arc::new(TestCertProvider(provider_store.clone()));
        set_metrics_certificate_provider(provider.clone());
        let mut live = DynamicCertificates::new();
        live.insert(
            "live.example.com".to_string(),
            make_cert(Some("live"), pingap_core::now_sec() as i64 + 600),
        );
        provider.store(live);
        let scraped = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            None,
            metric_value(
                &scraped,
                "pingap_certificate_not_after_seconds{",
                &["name=\"old\""]
            ),
            "{scraped}"
        );
        assert_eq!(
            true,
            metric_value(
                &scraped,
                "pingap_certificate_not_after_seconds{",
                &["name=\"live\""]
            )
            .is_some(),
            "{scraped}"
        );
        provider.store(DynamicCertificates::new());
    }

    #[test]
    fn test_sharded_histograms_flush_exact_counts() {
        let p = Arc::new(new_prometheus("pingap").unwrap());
        let threads = 8usize;
        let per_thread = 500usize;
        let barrier = Arc::new(std::sync::Barrier::new(threads));

        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let p = p.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let session = rt.block_on(async {
                    let mock_io = Builder::new()
                        .read(b"GET / HTTP/1.1\r\nHost: github.com\r\n\r\n")
                        .build();
                    let mut session = Session::new_h1(Box::new(mock_io));
                    session.read_request().await.unwrap();
                    session
                });
                let ctx = Ctx {
                    timing: Timing {
                        created_at: Instant::now(),
                        tls_handshake: Some(10),
                        upstream_tcp_connect: Some(20),
                        upstream_tls_handshake: Some(30),
                        upstream_processing: Some(40),
                        upstream_response: Some(50),
                        upstream_first_body: Some(60),
                        cache_lookup: Some(5),
                        cache_lock: Some(15),
                        ..Default::default()
                    },
                    state: RequestState {
                        status: Some(StatusCode::OK),
                        payload_size: 2048,
                        ..Default::default()
                    },
                    features: Some(Box::new(Features {
                        compression_stat: Some(CompressionStat {
                            in_bytes: 2048,
                            out_bytes: 1024,
                            duration: Duration::from_millis(1),
                            ..Default::default()
                        }),
                        ..Default::default()
                    })),
                    upstream: pingap_core::UpstreamInfo {
                        name: "up".into(),
                        location: "lo".into(),
                        ..Default::default()
                    },
                    ..Default::default()
                };
                barrier.wait();
                for _ in 0..per_thread {
                    p.on_request_start();
                    p.on_location_matched("lo");
                    p.after(&session, &ctx);
                    p.observe_upstream_pool_eviction(Duration::from_millis(
                        100,
                    ));
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        let total = threads * per_thread;
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        let assert_hist = |name: &str, labels: &[&str], expected_sum: f64| {
            let count = metric_value(&buf, &format!("{name}_count{{"), labels)
                .unwrap_or_else(|| {
                    panic!("missing {name}_count {labels:?}: {buf}")
                })
                .parse::<usize>()
                .unwrap();
            assert_eq!(total, count, "{name} {labels:?}");
            let sum = metric_value(&buf, &format!("{name}_sum{{"), labels)
                .unwrap_or_else(|| {
                    panic!("missing {name}_sum {labels:?}: {buf}")
                })
                .parse::<f64>()
                .unwrap();
            assert!(
                (sum - expected_sum).abs() < 1e-6,
                "{name} {labels:?}: got {sum}, expected {expected_sum}"
            );
        };

        for loc in ["location=\"\"", "location=\"lo\""] {
            assert_hist("pingap_http_received", &[loc], total as f64 * 2.0);
            assert_eq!(
                Some(total.to_string()),
                metric_value(&buf, "pingap_http_sent_count{", &[loc]),
                "{loc}: {buf}"
            );
            assert_eq!(
                Some(total.to_string()),
                metric_value(&buf, "pingap_http_response_time_count{", &[loc]),
                "{loc}: {buf}"
            );
        }
        assert_hist(
            "pingap_upstream_tcp_connect_time",
            &["upstream=\"up\""],
            total as f64 * 0.02,
        );
        assert_hist(
            "pingap_upstream_tls_handshake_time",
            &["upstream=\"up\""],
            total as f64 * 0.03,
        );
        assert_hist(
            "pingap_upstream_processing_time",
            &["upstream=\"up\""],
            total as f64 * 0.04,
        );
        assert_hist(
            "pingap_upstream_response_time",
            &["upstream=\"up\""],
            total as f64 * 0.05,
        );
        assert_hist(
            "pingap_upstream_first_body_time",
            &["upstream=\"up\""],
            total as f64 * 0.06,
        );
        assert_hist("pingap_tls_handshake_time", &[], total as f64 * 0.01);
        assert_hist("pingap_cache_lookup_time", &[], total as f64 * 0.005);
        assert_hist("pingap_cache_lock_time", &[], total as f64 * 0.015);
        assert_hist("pingap_compression_ratio", &[], total as f64 * 2.0);
        assert_hist(
            "pingap_upstream_pool_eviction_idle_time",
            &[],
            total as f64 * 0.1,
        );

        // Dropping a `ShardedHistogram` flushes remaining observations too.
        let drop_hist =
            new_histogram("drop", "test_drop_flush", "help", &[1.0]).unwrap();
        let sharded = ShardedHistogram::new(drop_hist.clone());
        sharded.observe(0.5);
        assert_eq!(0, drop_hist.get_sample_count());
        drop(sharded);
        assert_eq!(1, drop_hist.get_sample_count());
    }

    #[tokio::test]
    async fn test_prometheus_push_service_and_metric_error_paths() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let p = Arc::new(new_prometheus("push-srv").unwrap());

        assert_eq!(
            true,
            new_prometheus_push_service("bad", "not a valid url", p.clone())
                .is_err()
        );
        assert_eq!(true, new_int_counter("s", "", "h").is_err());
        assert_eq!(true, new_int_gauge("s", "", "h").is_err());
        assert_eq!(true, new_int_counter_vec("s", "", "h", &["k"]).is_err());
        assert_eq!(true, new_int_gauge_vec("s", "", "h", &["k"]).is_err());
        assert_eq!(true, new_gauge_vec("s", "", "h", &["k"]).is_err());
        assert_eq!(true, new_histogram("s", "", "h", &[1.0]).is_err());
        assert_eq!(
            true,
            new_histogram_vec("s", "", "h", &["k"], &[1.0]).is_err()
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::<(String, usize)>::new()));
        let reqs_bg = requests.clone();

        let server = std::thread::spawn(move || {
            for (idx, stream) in listener.incoming().take(2).enumerate() {
                let mut stream = stream.unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) =
                            raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&raw[..pos + 4]);
                        for line in head.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_len
                    {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(
                    &raw[..header_end.unwrap_or(raw.len())],
                )
                .to_string();
                let body_len =
                    raw.len().saturating_sub(header_end.unwrap_or(raw.len()));
                reqs_bg.lock().unwrap().push((head, body_len));
                let status = if idx == 0 {
                    "200 OK"
                } else {
                    "500 Internal Server Error"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let push_url = format!(
            "http://alice:s3cret@{addr}/metrics/job/{HOST_NAME_TAG}?interval=120s"
        );
        let task = new_prometheus_push_service("push-ok", &push_url, p.clone())
            .unwrap();
        // count=1 does not match offset=2: skipped without HTTP push.
        assert_eq!(true, task.execute(1).await.unwrap());
        assert_eq!(0, requests.lock().unwrap().len());
        // count=2 pushes 200 OK; count=4 pushes 500 Internal Server Error.
        assert_eq!(true, task.execute(2).await.unwrap());
        assert_eq!(true, task.execute(4).await.unwrap());
        server.join().unwrap();

        {
            let captured = requests.lock().unwrap();
            assert_eq!(2, captured.len());
            let expected_path = format!("/metrics/job/{}", get_hostname());
            assert_eq!(true, captured[0].0.contains(&expected_path));
            assert_eq!(
                true,
                captured[0]
                    .0
                    .to_ascii_lowercase()
                    .contains("authorization: basic ")
            );
            assert_eq!(true, captured[0].1 > 0);
        }

        // Connection-refused error path is logged and still returns Ok(true).
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let closed_task = new_prometheus_push_service(
            "push-err",
            &format!("http://{closed_addr}/metrics"),
            p,
        )
        .unwrap();
        assert_eq!(true, closed_task.execute(0).await.unwrap());

        assert!(parse_push_metrics_target("ftp://prom.test/metrics").is_err());

        // Dynamic PrometheusPushService: dormant -> push A -> retarget push B -> dormant.
        let spawn_capture_server = || {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_bg = hits.clone();
            let (stop_flag, stop_rx) = std::sync::mpsc::channel::<()>();
            let handle = std::thread::spawn(move || {
                listener.set_nonblocking(true).unwrap();
                loop {
                    if stop_rx.try_recv().is_ok() {
                        break;
                    }
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf);
                            hits_bg.fetch_add(1, Ordering::Relaxed);
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            let _ = stream.flush();
                        },
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock =>
                        {
                            std::thread::sleep(Duration::from_millis(5));
                        },
                        Err(_) => break,
                    }
                }
            });
            (addr, hits, stop_flag, handle)
        };

        let (addr_a, hits_a, stop_a, th_a) = spawn_capture_server();
        let (addr_b, hits_b, stop_b, th_b) = spawn_capture_server();

        let prom_cell = Arc::new(OnceLock::new());
        let handle = PrometheusPushHandle::new(None);
        let svc = PrometheusPushService::new(
            "dyn",
            prom_cell.clone(),
            handle.clone(),
        );
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let svc_task = tokio::spawn(async move {
            svc.start(sd_rx).await;
        });

        // Dormant: initialize metrics cell but keep target=None -> zero pushes.
        let _ = prom_cell.set(Arc::new(new_prometheus("dyn").unwrap()));
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(0, hits_a.load(Ordering::Relaxed));

        // Activate push target A with a long interval; Notify wakes and pushes right away.
        let target_a = parse_push_metrics_target(&format!(
            "http://{addr_a}/metrics/job/a?interval=30s"
        ))
        .unwrap();
        handle.update(Some(target_a));
        let deadline = Instant::now() + Duration::from_secs(2);
        while hits_a.load(Ordering::Relaxed) == 0 {
            assert!(Instant::now() < deadline, "timed out waiting push A");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Retarget to B while A was sleeping its 30s interval.
        let target_b = parse_push_metrics_target(&format!(
            "http://{addr_b}/metrics/job/b?interval=30s"
        ))
        .unwrap();
        handle.update(Some(target_b));
        let deadline = Instant::now() + Duration::from_secs(2);
        while hits_b.load(Ordering::Relaxed) == 0 {
            assert!(Instant::now() < deadline, "timed out waiting push B");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let a_before_pause = hits_a.load(Ordering::Relaxed);

        // Disable push again and confirm clean shutdown.
        handle.update(None);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(a_before_pause, hits_a.load(Ordering::Relaxed));
        let _ = sd_tx.send(true);
        let _ = svc_task.await;
        let _ = stop_a.send(());
        let _ = stop_b.send(());
        let _ = th_a.join();
        let _ = th_b.join();
    }

    #[test]
    fn test_parse_push_metrics_target_auth_hostname_and_handle_noop() {
        let target = parse_push_metrics_target(
            " https://prom_u:s3cr3t@127.0.0.1:9443/metrics/job/$HOSTNAME?interval=15s ",
        )
        .unwrap();
        assert_eq!("prom_u", target.username);
        assert_eq!(Some("s3cr3t".to_string()), target.password);
        assert_eq!(Duration::from_secs(15), target.interval);
        assert_eq!(
            true,
            target
                .url
                .starts_with("https://127.0.0.1:9443/metrics/job/")
        );
        assert_eq!(false, target.url.contains("prom_u"));
        assert_eq!(false, target.url.contains("s3cr3t"));
        assert_eq!(false, target.url.contains("$HOSTNAME"));
        assert_eq!(true, target.url.contains(pingap_core::get_hostname()));

        let handle = PrometheusPushHandle::new(None);
        handle.update(None);
        assert_eq!(0, handle.version.load(Ordering::Acquire));

        handle.update(Some(target.clone()));
        assert_eq!(1, handle.version.load(Ordering::Acquire));

        // Re-applying an equal PushMetricsTarget must be a no-op.
        handle.update(Some(target));
        assert_eq!(1, handle.version.load(Ordering::Acquire));

        let other = parse_push_metrics_target(
            "https://127.0.0.1:9444/metrics/job/other?interval=30s",
        )
        .unwrap();
        handle.update(Some(other));
        assert_eq!(2, handle.version.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn test_llm_token_counters_and_cleanup() {
        let mock_io = Builder::new()
            .read(b"POST /v1/chat HTTP/1.1\r\nHost: api.example\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let p = new_prometheus("pingap").unwrap();
        let send_usage = |loc: &str, up: &str, prompt: u64, comp: u64| {
            p.on_request_start();
            p.on_location_matched(loc);
            p.after(
                &session,
                &Ctx {
                    state: RequestState {
                        status: Some(StatusCode::OK),
                        ..Default::default()
                    },
                    upstream: pingap_core::UpstreamInfo {
                        name: up.into(),
                        location: loc.into(),
                        ..Default::default()
                    },
                    features: Some(Box::new(Features {
                        llm_usage: Some(pingap_core::LlmTokenUsage {
                            prompt_tokens: Some(prompt),
                            completion_tokens: Some(comp),
                            total_tokens: Some(prompt + comp),
                        }),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            );
        };

        send_usage("chat_kept", "openai_kept", 120, 45);
        send_usage("chat_kept", "openai_kept", 30, 15);
        send_usage("chat_kept", "openai_gone", 10, 5);
        send_usage("chat_gone", "openai_kept", 70, 20);

        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            Some("150".to_string()),
            metric_value(
                &buf,
                "pingap_llm_tokens_total{",
                &[
                    "location=\"chat_kept\"",
                    "upstream=\"openai_kept\"",
                    "kind=\"prompt\""
                ]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("60".to_string()),
            metric_value(
                &buf,
                "pingap_llm_tokens_total{",
                &[
                    "location=\"chat_kept\"",
                    "upstream=\"openai_kept\"",
                    "kind=\"completion\""
                ]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("10".to_string()),
            metric_value(
                &buf,
                "pingap_llm_tokens_total{",
                &[
                    "location=\"chat_kept\"",
                    "upstream=\"openai_gone\"",
                    "kind=\"prompt\""
                ]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("70".to_string()),
            metric_value(
                &buf,
                "pingap_llm_tokens_total{",
                &[
                    "location=\"chat_gone\"",
                    "upstream=\"openai_kept\"",
                    "kind=\"prompt\""
                ]
            ),
            "{buf}"
        );

        // Removing a location drops its LLM token series.
        p.forget_removed_locations(|loc| loc == "chat_kept", Duration::ZERO);
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            None,
            metric_value(
                &buf,
                "pingap_llm_tokens_total{",
                &["location=\"chat_gone\""]
            ),
            "{buf}"
        );
        assert_eq!(false, p.llm_tokens_series.load().contains_key("chat_gone"));

        // Removing an upstream drops its LLM token series across kept locations.
        let both: HashMap<String, pingap_upstream::UpstreamStats> = [
            ("openai_kept".to_string(), Default::default()),
            ("openai_gone".to_string(), Default::default()),
        ]
        .into_iter()
        .collect();
        p.forget_removed_upstreams(&both);
        let only_kept: HashMap<String, pingap_upstream::UpstreamStats> =
            [("openai_kept".to_string(), Default::default())]
                .into_iter()
                .collect();
        p.forget_removed_upstreams(&only_kept);

        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            None,
            metric_value(
                &buf,
                "pingap_llm_tokens_total{",
                &["upstream=\"openai_gone\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("150".to_string()),
            metric_value(
                &buf,
                "pingap_llm_tokens_total{",
                &[
                    "location=\"chat_kept\"",
                    "upstream=\"openai_kept\"",
                    "kind=\"prompt\""
                ]
            ),
            "{buf}"
        );
    }

    #[tokio::test]
    async fn test_record_llm_tokens_partial_and_zero_counts() {
        let input = b"GET / HTTP/1.1\r\nHost: ai.test\r\n\r\n";
        let mock_io = Builder::new().read(input).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();

        let p = new_prometheus("pingap").unwrap();
        let send = |usage: pingap_core::LlmTokenUsage| {
            p.on_request_start();
            p.on_location_matched("loc");
            p.after(
                &session,
                &Ctx {
                    state: RequestState {
                        status: Some(StatusCode::OK),
                        ..Default::default()
                    },
                    upstream: pingap_core::UpstreamInfo {
                        name: "up".into(),
                        location: "loc".into(),
                        ..Default::default()
                    },
                    features: Some(Box::new(Features {
                        llm_usage: Some(usage),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            );
        };

        send(pingap_core::LlmTokenUsage {
            prompt_tokens: None,
            completion_tokens: None,
            total_tokens: None,
        });
        send(pingap_core::LlmTokenUsage {
            prompt_tokens: Some(0),
            completion_tokens: Some(0),
            total_tokens: Some(0),
        });
        let empty = gather_text(&p);
        assert_eq!(
            None,
            metric_value(&empty, "pingap_llm_tokens_total{", &[]),
            "{empty}"
        );

        send(pingap_core::LlmTokenUsage {
            prompt_tokens: Some(40),
            completion_tokens: None,
            total_tokens: Some(40),
        });
        let prompt_only = gather_text(&p);
        assert_eq!(
            Some("40".to_string()),
            metric_value(
                &prompt_only,
                "pingap_llm_tokens_total{",
                &["location=\"loc\"", "upstream=\"up\"", "kind=\"prompt\""]
            ),
            "{prompt_only}"
        );
        assert_eq!(
            None,
            metric_value(
                &prompt_only,
                "pingap_llm_tokens_total{",
                &["location=\"loc\"", "upstream=\"up\"", "kind=\"completion\""]
            ),
            "{prompt_only}"
        );

        send(pingap_core::LlmTokenUsage {
            prompt_tokens: None,
            completion_tokens: Some(12),
            total_tokens: Some(12),
        });
        let both = gather_text(&p);
        assert_eq!(
            Some("40".to_string()),
            metric_value(
                &both,
                "pingap_llm_tokens_total{",
                &["location=\"loc\"", "upstream=\"up\"", "kind=\"prompt\""]
            ),
            "{both}"
        );
        assert_eq!(
            Some("12".to_string()),
            metric_value(
                &both,
                "pingap_llm_tokens_total{",
                &["location=\"loc\"", "upstream=\"up\"", "kind=\"completion\""]
            ),
            "{both}"
        );
    }

    #[test]
    fn test_credential_pool_prometheus_keys_and_reset() {
        struct MockPool {
            healthy: AtomicU64,
            cooled: AtomicU64,
        }
        impl pingap_core::CredentialPoolMetricsSource for MockPool {
            fn snapshot(
                &self,
                _now_ms: u64,
            ) -> pingap_core::CredentialPoolHealthSnapshot {
                pingap_core::CredentialPoolHealthSnapshot {
                    healthy: self.healthy.load(Ordering::Relaxed),
                    cooled: self.cooled.load(Ordering::Relaxed),
                }
            }
        }

        let p = new_prometheus("pingap").unwrap();
        p.refresh_credential_pool_metrics_from(&[(
            "openai_pool".to_string(),
            pingap_core::CredentialPoolHealthSnapshot {
                healthy: 3,
                cooled: 1,
            },
        )]);
        let buf = gather_text(&p);
        assert_eq!(
            Some("3".to_string()),
            metric_value(
                &buf,
                "pingap_credential_pool_keys{",
                &["pool=\"openai_pool\"", "state=\"healthy\""]
            ),
            "{buf}"
        );
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_credential_pool_keys{",
                &["pool=\"openai_pool\"", "state=\"cooled\""]
            ),
            "{buf}"
        );

        // Scrape reset drops pools that disappear.
        p.refresh_credential_pool_metrics_from(&[]);
        let buf = gather_text(&p);
        assert_eq!(
            None,
            metric_value(
                &buf,
                "pingap_credential_pool_keys{",
                &["pool=\"openai_pool\""]
            ),
            "{buf}"
        );

        // Live global registry + Weak pruning path via gather() / metrics().
        let pool_id = format!("prom_live_pool_{}", std::process::id());
        let live_pool = Arc::new(MockPool {
            healthy: AtomicU64::new(2),
            cooled: AtomicU64::new(1),
        });
        pingap_core::register_credential_pool_metrics(
            pool_id.clone(),
            Arc::downgrade(&live_pool)
                as std::sync::Weak<
                    dyn pingap_core::CredentialPoolMetricsSource,
                >,
        );
        let scraped = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            Some("2".to_string()),
            metric_value(
                &scraped,
                "pingap_credential_pool_keys{",
                &[&format!("pool=\"{pool_id}\""), "state=\"healthy\""]
            ),
            "{scraped}"
        );
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &scraped,
                "pingap_credential_pool_keys{",
                &[&format!("pool=\"{pool_id}\""), "state=\"cooled\""]
            ),
            "{scraped}"
        );

        drop(live_pool);
        let scraped_after = String::from_utf8(p.metrics().unwrap()).unwrap();
        assert_eq!(
            None,
            metric_value(
                &scraped_after,
                "pingap_credential_pool_keys{",
                &[&format!("pool=\"{pool_id}\""), "state=\"healthy\""]
            ),
            "{scraped_after}"
        );
    }
}
