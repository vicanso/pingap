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

use super::series::{CACHE_LABELS, CODE_LABELS, LocationSeries};
use super::{
    METRICS_CERTIFICATE_PROVIDER, METRICS_LOCATION_PROVIDER,
    METRICS_UPSTREAM_PROVIDER, Prometheus,
};
use crate::{
    Error, Result, StreamMetricsSnapshot, config_reloads,
    get_process_system_info, stream_metrics_snapshot,
};
use pingap_certificate::DynamicCertificates;
use pingap_upstream::UpstreamProvider;
use prometheus::{Encoder, TextEncoder};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long a location has to be gone before its series are dropped.
///
/// A reload takes the location out of the configuration first and out of
/// the routes a moment later, with the reloads of other things and their
/// notifications in between; a request is still matched to it meanwhile.
/// Counted while the series were being dropped, it left some of them
/// behind for good. A minute later no route has the location any more.
const LOCATION_GONE_GRACE: Duration = Duration::from_secs(60);

impl Prometheus {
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
    pub(super) fn gather(&self) -> Vec<prometheus::proto::MetricFamily> {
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
        let reloads = config_reloads();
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
        let snapshot = stream_metrics_snapshot();
        self.refresh_stream_metrics_locked(&mut generations_seen, &snapshot);
    }

    #[cfg(test)]
    pub(super) fn refresh_stream_metrics_from(
        &self,
        snapshot: &StreamMetricsSnapshot,
    ) {
        let mut generations_seen = self.stream_generations_seen.lock();
        self.refresh_stream_metrics_locked(&mut generations_seen, snapshot);
    }

    fn refresh_stream_metrics_locked(
        &self,
        generations_seen: &mut HashMap<String, u64>,
        snapshot: &StreamMetricsSnapshot,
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
        snapshot: &'a StreamMetricsSnapshot,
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
        snapshot: &StreamMetricsSnapshot,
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
        snapshot: &StreamMetricsSnapshot,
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

    pub(super) fn refresh_upstream_backend_metrics_from(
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

    pub(super) fn refresh_credential_pool_metrics_from(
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

    pub(super) fn refresh_certificate_metrics_from(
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
    pub(super) fn forget_removed_upstreams(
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
    pub(super) fn forget_removed_locations(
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
