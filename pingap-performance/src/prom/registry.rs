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

use super::Prometheus;
use super::series::{
    CODE_LABELS, LocationMetrics, Mirrored, PrometheusVecs, ShardedHistogram,
};
use crate::{Error, Result};
use ahash::AHashMap;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use pingap_cache::{CACHE_READING_TIME, CACHE_WRITING_TIME};
use prometheus::core::Collector;
use prometheus::{
    GaugeVec, Histogram, HistogramOpts, HistogramVec, IntCounter,
    IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry,
};
use std::collections::HashMap;
use std::sync::atomic::Ordering;

pub(super) fn new_int_counter(
    server: &str,
    name: &str,
    help: &str,
) -> Result<IntCounter> {
    let mut opts = Opts::new(name, help);
    opts = opts.const_label("server", server);
    let counter =
        IntCounter::with_opts(opts).map_err(|e| Error::Prometheus {
            message: e.to_string(),
        })?;
    Ok(counter)
}

pub(super) fn new_int_gauge(
    server: &str,
    name: &str,
    help: &str,
) -> Result<IntGauge> {
    let mut opts = Opts::new(name, help);
    opts = opts.const_label("server", server);
    let gauge = IntGauge::with_opts(opts).map_err(|e| Error::Prometheus {
        message: e.to_string(),
    })?;
    Ok(gauge)
}

pub(super) fn new_int_counter_vec(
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

pub(super) fn new_int_gauge_vec(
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

pub(super) fn new_gauge_vec(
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

pub(super) fn new_histogram(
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

pub(super) fn new_histogram_vec(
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
    let reloads = crate::config_reloads();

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
