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

mod push;
mod registry;
mod scrape;
mod series;
#[cfg(test)]
mod tests;

use ahash::AHashMap;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use pingap_certificate::CertificateProvider;
use pingap_core::Ctx;
use pingap_location::LocationProvider;
use pingap_upstream::UpstreamProvider;
use pingora::proxy::Session;
use prometheus::{
    GaugeVec, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec,
    Registry,
};
use series::{
    CACHE_LABELS, CODE_LABELS, LlmLocationSeries, LlmTokenCounters,
    LocationMetrics, LocationSeries, Mirrored, ShardedHistogram, StatusSeries,
    UpstreamSeries, cache_class, code_class, with_series,
};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

pub use push::{
    PrometheusPushHandle, PrometheusPushService, PushMetricsTarget,
    new_prometheus_push_service, parse_push_metrics_target,
};
pub use registry::new_prometheus;

/// Optional upstream provider used to refresh per-backend gauges on scrape.
pub(in crate::prom) static METRICS_UPSTREAM_PROVIDER: OnceLock<
    Arc<dyn UpstreamProvider>,
> = OnceLock::new();

/// Registers the process-wide upstream provider so Prometheus scrapes can
/// export per-backend failure rate and circuit-breaker state.
pub fn set_metrics_upstream_provider(provider: Arc<dyn UpstreamProvider>) {
    let _ = METRICS_UPSTREAM_PROVIDER.set(provider);
}

/// Optional location provider: what a scrape goes by to tell the
/// locations that are configured from the ones that are gone.
pub(in crate::prom) static METRICS_LOCATION_PROVIDER: OnceLock<
    Arc<dyn LocationProvider>,
> = OnceLock::new();

/// Registers the process-wide location provider, so that the series of a
/// location that was removed or renamed are dropped instead of exported
/// with their last values for as long as the process runs.
pub fn set_metrics_location_provider(provider: Arc<dyn LocationProvider>) {
    let _ = METRICS_LOCATION_PROVIDER.set(provider);
}

/// Optional certificate provider used to refresh certificate expiry gauges on scrape.
pub(in crate::prom) static METRICS_CERTIFICATE_PROVIDER: OnceLock<
    Arc<dyn CertificateProvider>,
> = OnceLock::new();

/// Registers the process-wide certificate provider so Prometheus scrapes can
/// export certificate expiration timestamps and remaining lifetimes.
pub fn set_metrics_certificate_provider(
    provider: Arc<dyn CertificateProvider>,
) {
    let _ = METRICS_CERTIFICATE_PROVIDER.set(provider);
}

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
    pub(in crate::prom) r: Registry,

    /// The children of the empty `location` label - the "every request"
    /// series - resolved once at construction. They are touched by every
    /// request, and looking them up means hashing the label set inside
    /// prometheus' `MetricVec` each time.
    pub(in crate::prom) all: LocationMetrics,

    /// `http_responses_codes` children of the empty `location` label, one
    /// per status class, indexed by [`code_class`].
    pub(in crate::prom) all_codes: [IntCounter; CODE_LABELS.len()],

    /// The exact status codes and the cache results of every request, the
    /// children of the empty `location` label.
    pub(in crate::prom) all_status: StatusSeries,
    pub(in crate::prom) all_cache: [OnceLock<IntCounter>; CACHE_LABELS.len()],

    /// The children of each location a request was counted against, found
    /// in the vectors once and kept. A request used to look every one of
    /// them up again - nine lookups for its location and five for its
    /// upstream, each a hash of the labels, a read lock on the vector and a
    /// reference count taken and given back - on state all worker threads
    /// share.
    pub(in crate::prom) location_series:
        ArcSwap<AHashMap<String, Arc<LocationSeries>>>,

    /// The same for each upstream. An upstream that is removed is dropped
    /// from here together with its series.
    pub(in crate::prom) upstream_series:
        ArcSwap<AHashMap<String, Arc<UpstreamSeries>>>,

    /// Per-`(location, upstream)` children for `pingap_llm_tokens_total`.
    pub(in crate::prom) llm_tokens_series:
        ArcSwap<AHashMap<String, Arc<LlmLocationSeries>>>,

    /// Upstream names seen by the previous metrics refresh, so the
    /// per-upstream series of an upstream that has since been removed from
    /// the configuration can be dropped rather than exported forever.
    pub(in crate::prom) known_upstreams: ArcSwap<Vec<String>>,

    /// The locations a scrape found gone, with when it first did. Their
    /// series are dropped once that is long enough ago, see
    /// `forget_removed_locations`.
    pub(in crate::prom) locations_gone_since: Mutex<HashMap<String, Instant>>,

    /// Counter tracking total HTTP requests by location.
    /// Helps understand traffic patterns and load distribution.
    pub(in crate::prom) http_requests_total: IntCounterVec,

    /// Gauge showing current active requests by location.
    /// Useful for monitoring concurrent load and detecting potential bottlenecks.
    pub(in crate::prom) http_requests_current: IntGaugeVec,

    /// Histogram of request payload sizes in KB.
    /// Helps identify unusual request patterns and potential DoS attempts.
    pub(in crate::prom) http_received: HistogramVec,

    /// Total bytes received from clients, labeled by location
    pub(in crate::prom) http_received_bytes: IntCounterVec,

    /// Count of HTTP response codes grouped by category (2xx, 3xx, etc.), labeled by location and code
    pub(in crate::prom) http_responses_codes: IntCounterVec,

    /// Histogram of HTTP request processing times in seconds, labeled by location
    pub(in crate::prom) http_response_time: HistogramVec,

    /// Histogram of response payload sizes sent to clients in KB, labeled by location
    pub(in crate::prom) http_sent: HistogramVec,

    /// Total bytes sent to clients, labeled by location
    pub(in crate::prom) http_sent_bytes: IntCounterVec,

    /// Count of TCP connection reuses
    pub(in crate::prom) connection_reuses: IntCounter,

    /// Histogram of TLS handshake durations in seconds
    pub(in crate::prom) tls_handshake_time: ShardedHistogram,

    /// Total number of connections to upstream servers, labeled by upstream
    pub(in crate::prom) upstream_connections: IntGaugeVec,

    /// Current number of active upstream connections, labeled by upstream
    pub(in crate::prom) upstream_connections_current: IntGaugeVec,

    /// Histogram of TCP connection times to upstream servers in seconds, labeled by upstream
    pub(in crate::prom) upstream_tcp_connect_time: HistogramVec,

    /// Histogram of TLS handshake times with upstream servers in seconds, labeled by upstream
    pub(in crate::prom) upstream_tls_handshake_time: HistogramVec,

    /// Count of upstream connection reuses, labeled by upstream
    pub(in crate::prom) upstream_reuses: IntCounterVec,

    /// Histogram of upstream request processing times in seconds, labeled by upstream
    pub(in crate::prom) upstream_processing_time: HistogramVec,

    /// Histogram of upstream response times in seconds, labeled by upstream
    pub(in crate::prom) upstream_response_time: HistogramVec,

    /// Histogram of the times from the upstream connection to the first
    /// chunk of the response body in seconds, labeled by upstream
    pub(in crate::prom) upstream_first_body_time: HistogramVec,

    /// Histogram of cache lookup times in seconds
    pub(in crate::prom) cache_lookup_time: ShardedHistogram,

    /// Histogram of cache lock acquisition times in seconds
    pub(in crate::prom) cache_lock_time: ShardedHistogram,

    /// Current number of cache read operations in progress
    pub(in crate::prom) cache_reading: IntGauge,

    /// Current number of cache write operations in progress
    pub(in crate::prom) cache_writing: IntGauge,

    /// Histogram of response compression ratios
    pub(in crate::prom) compression_ratio: ShardedHistogram,

    /// Current memory usage in megabytes
    pub(in crate::prom) memory: IntGauge,

    /// Current number of open file descriptors
    pub(in crate::prom) fd_count: IntGauge,

    /// Current number of IPv4 TCP connections
    pub(in crate::prom) tcp_count: IntGauge,

    /// Current number of IPv6 TCP connections
    pub(in crate::prom) tcp6_count: IntGauge,

    /// Sliding-window failure rate percent per upstream backend (0–100)
    pub(in crate::prom) upstream_backend_failure_rate: GaugeVec,

    /// Sliding-window request count per upstream backend
    pub(in crate::prom) upstream_backend_requests: IntGaugeVec,

    /// Circuit breaker state per upstream backend: 0 closed, 1 open, 2 half-open
    pub(in crate::prom) upstream_backend_circuit_state: IntGaugeVec,
    /// Backend readiness per upstream backend: 1 healthy, 0 unhealthy
    pub(in crate::prom) upstream_backend_healthy: IntGaugeVec,
    /// Healthy vs cooled API key counts per `credential_pool`
    pub(in crate::prom) credential_pool_keys: IntGaugeVec,
    /// Certificate expiration unix timestamp in seconds, per certificate name
    pub(in crate::prom) certificate_not_after_seconds: IntGaugeVec,
    /// Remaining lifetime in seconds before certificate expiry, per certificate name
    pub(in crate::prom) certificate_remaining_seconds: IntGaugeVec,
    /// Seconds the latest backend refresh spent in service discovery, per upstream
    pub(in crate::prom) upstream_discovery_time: GaugeVec,
    /// Seconds the latest backend refresh spent rebuilding the selector, per upstream
    pub(in crate::prom) upstream_selector_build_time: GaugeVec,
    /// Histogram of how long upstream connections had been idle when the
    /// keep-alive pool evicted them to make room, in seconds; the count is
    /// the number of evictions
    pub(in crate::prom) upstream_pool_eviction_idle_time: ShardedHistogram,

    /// Count of responses by their exact status code, labeled by location
    /// and status
    pub(in crate::prom) http_responses_status: IntCounterVec,
    /// Count of the requests a cache was asked about, by what it had for
    /// them, labeled by location and status
    pub(in crate::prom) cache_responses: IntCounterVec,
    /// Count of requests whose upstream failed: it could not be connected
    /// to, or the connection broke or timed out
    pub(in crate::prom) upstream_errors: IntCounterVec,
    /// Count of the times a request was sent to an upstream again after a
    /// failed connection
    pub(in crate::prom) upstream_retries: IntCounterVec,
    /// Count of access log lines dropped because the logger was behind
    pub(in crate::prom) access_log_dropped: IntCounter,
    /// Objects the memory cache evicted to stay within its size
    pub(in crate::prom) cache_memory_evictions: Mirrored,
    /// Reloads of the configuration, by result
    pub(in crate::prom) config_reload_success: Mirrored,
    pub(in crate::prom) config_reload_failure: Mirrored,
    /// Whether the last reload of the configuration was applied
    pub(in crate::prom) config_last_reload_successful: IntGauge,
    /// Unix time of the last reload that was applied
    pub(in crate::prom) config_last_reload_success_time: IntGauge,
    /// Current number of active Layer 4 connections per stream listener
    pub(in crate::prom) stream_active_connections: IntGaugeVec,
    /// Total Layer 4 connections handled per stream, upstream, and result
    pub(in crate::prom) stream_connections_total: IntCounterVec,
    /// Total Layer 4 bytes transferred per stream and direction (`tx` / `rx`)
    pub(in crate::prom) stream_bytes_total: IntCounterVec,
    /// Total LLM prompt and completion tokens processed by location, upstream, and kind
    pub(in crate::prom) llm_tokens_total: IntCounterVec,
    pub(in crate::prom) stream_connections_seen:
        Mutex<HashMap<(String, String, String), u64>>,
    pub(in crate::prom) stream_bytes_seen:
        Mutex<HashMap<(String, &'static str), u64>>,
    pub(in crate::prom) stream_generations_seen: Mutex<HashMap<String, u64>>,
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
    pub(in crate::prom) fn with_location<R>(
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

    /// Records how long an upstream connection had been idle when the
    /// keep-alive pool evicted it to make room for a newer one (pingora only
    /// reports evictions, not idle timeouts or peer closes). The proxy server
    /// wires this into the connector's `keepalive_pool_callback`; a growing
    /// count means `upstream_keepalive_pool_size` is too small.
    pub fn observe_upstream_pool_eviction(&self, idle: Duration) {
        self.upstream_pool_eviction_idle_time
            .observe(idle.as_secs_f64());
    }
}
