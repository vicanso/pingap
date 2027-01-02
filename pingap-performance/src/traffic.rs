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

//! Multi-window in-memory traffic analytics for the admin dashboard:
//! 15m (`10s × 90`), 1h (`1m × 60`), 24h (`10m × 144`), and 7d (`1h × 168`).
//!
//! Concurrent request threads write into 16 cache-line-aligned mutex shards
//! over a small hot ring (`HOT_SLOTS = 8`, 80s). On epoch wrap or snapshot
//! read/persist, hot deltas fold into four compact unsharded history rings so
//! memory remains strictly bounded even with 7 days of per-host, per-location,
//! and per-upstream history.

mod collectors;
mod ring;
#[cfg(test)]
mod tests;
mod types;

use crate::top_n::{
    TopNCollector, TopNRecord, TrafficRequestMeta, UaCategory,
    classify_user_agent, normalize_client_ip, normalize_country,
    normalize_path, normalize_referer,
};
use arc_swap::ArcSwapOption;
use collectors::{EntityMap, GlobalCollector};
use pingap_core::Ctx;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

pub(crate) use collectors::current_shard;
pub(crate) use types::{
    EMPTY_EPOCH, SHARDS, TIER_BUCKETS, TIER_COUNT, TIER_INTERVALS,
    normalize_host, tier_epoch, window_bounds,
};
pub use types::{
    EntityTraffic, MAX_TRACKED_HOSTS, OTHER_KEY, PersistedEntityBucket,
    PersistedEntityState, PersistedGlobalBucket, StreamTrafficSummary,
    TRAFFIC_INTERVAL, TrafficPersistedState, TrafficSnapshot, TrafficWindow,
    UNMATCHED_KEY, UpstreamTraffic,
};

struct Traffic {
    enabled: AtomicBool,
    global: ArcSwapOption<GlobalCollector>,
    hosts: EntityMap,
    locations: EntityMap,
    upstreams: EntityMap,
    top_n: ArcSwapOption<TopNCollector>,
}

static TRAFFIC: LazyLock<Traffic> = LazyLock::new(Traffic::new);

impl Traffic {
    fn new() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            global: ArcSwapOption::from_pointee(GlobalCollector::new()),
            hosts: EntityMap::new(Some(MAX_TRACKED_HOSTS)),
            locations: EntityMap::new(None),
            upstreams: EntityMap::new(None),
            top_n: ArcSwapOption::from_pointee(TopNCollector::new()),
        }
    }

    fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    fn set_enabled(&self, enabled: bool) {
        let was = self.enabled.swap(enabled, Ordering::AcqRel);
        if enabled {
            if !was || self.global.load().is_none() {
                self.global.store(Some(Arc::new(GlobalCollector::new())));
            }
            if !was || self.top_n.load().is_none() {
                self.top_n.store(Some(Arc::new(TopNCollector::new())));
            }
        } else {
            self.global.store(None);
            self.hosts.clear();
            self.locations.clear();
            self.upstreams.clear();
            self.top_n.store(None);
        }
    }

    fn clear(&self) {
        if self.is_enabled() {
            self.global.store(Some(Arc::new(GlobalCollector::new())));
            self.top_n.store(Some(Arc::new(TopNCollector::new())));
        } else {
            self.global.store(None);
            self.top_n.store(None);
        }
        self.hosts.clear();
        self.locations.clear();
        self.upstreams.clear();
    }

    fn is_persist_dirty(&self) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let guard = self.global.load();
        guard
            .as_deref()
            .is_some_and(GlobalCollector::has_unflushed_data)
    }

    fn mark_persist_dirty(&self) {
        if !self.is_enabled() {
            return;
        }
        let guard = self.global.load();
        if let Some(global) = guard.as_deref() {
            global.mark_persist_dirty();
        }
    }

    fn memory_bytes(&self) -> usize {
        if !self.is_enabled() {
            return 0;
        }
        let guard = self.global.load();
        let Some(global) = guard.as_deref() else {
            return 0;
        };
        let top_n_bytes = self
            .top_n
            .load()
            .as_deref()
            .map_or(0, TopNCollector::memory_bytes);
        global.memory_bytes()
            + self.hosts.memory_bytes()
            + self.locations.memory_bytes()
            + self.upstreams.memory_bytes()
            + top_n_bytes
    }

    fn record(&self, now: u64, request: &Request<'_>) {
        if !self.is_enabled() {
            return;
        }
        let guard = self.global.load();
        let Some(global) = guard.as_deref() else {
            return;
        };
        let epoch10 = now / TRAFFIC_INTERVAL;
        global.record(epoch10, request);

        if let Some(top_n) = self.top_n.load().as_deref() {
            top_n.record(
                epoch10,
                &TopNRecord {
                    path: request.path,
                    client_ip: request.client_ip,
                    referer: Cow::Borrowed(request.referer.as_ref()),
                    country: request.country,
                    is_error: request.is_error,
                    bytes: request.tx_bytes,
                },
            );
        }

        let err_4xx =
            u64::from(request.status.is_some_and(|s| (400..500).contains(&s)));
        let err_5xx =
            u64::from(request.status.is_some_and(|s| (500..600).contains(&s)));

        let host_key = request.host_key();
        self.hosts.with_key(host_key.as_ref(), now, |ring| {
            ring.record(
                now,
                epoch10,
                err_4xx,
                err_5xx,
                request.rx_bytes,
                request.tx_bytes,
                request.latency,
                0,
                0,
            );
        });

        let loc_key = if request.location.is_empty() {
            UNMATCHED_KEY
        } else {
            request.location
        };
        self.locations.with_key(loc_key, now, |ring| {
            ring.record(
                now,
                epoch10,
                err_4xx,
                err_5xx,
                request.rx_bytes,
                request.tx_bytes,
                request.latency,
                0,
                0,
            );
        });

        if let Some(name) = request.fallback_from {
            self.upstreams.with_key(name, now, |ring| {
                ring.record(now, epoch10, 1, 0, 0, 0, None, 0, 0);
            });
        }
        if let Some((name, upstream)) = &request.upstream {
            self.upstreams.with_key(name, now, |ring| {
                ring.record(
                    now,
                    epoch10,
                    u64::from(upstream.error),
                    0,
                    request.rx_bytes,
                    request.tx_bytes,
                    upstream.latency,
                    request.llm_prompt_tokens,
                    request.llm_completion_tokens,
                );
            });
        }
    }

    fn snapshot_for(&self, now: u64, window: TrafficWindow) -> TrafficSnapshot {
        self.snapshot_with(
            now,
            window,
            super::stream_metrics_snapshot(),
            pingap_cache::memory_cache_evictions(),
        )
    }

    #[cfg(test)]
    fn snapshot(&self, now: u64) -> TrafficSnapshot {
        self.snapshot_for(now, TrafficWindow::FifteenMinutes)
    }

    fn snapshot_with(
        &self,
        now: u64,
        window: TrafficWindow,
        stream_snap: super::StreamMetricsSnapshot,
        cache_memory_evictions: u64,
    ) -> TrafficSnapshot {
        let enabled = self.is_enabled();
        let mut snapshot = TrafficSnapshot {
            enabled,
            window: window.as_str().to_string(),
            interval: window.interval(),
            memory_bytes: self.memory_bytes(),
            streams: summarize_streams(stream_snap),
            cache_memory_evictions,
            ..Default::default()
        };
        if !enabled {
            return snapshot;
        }
        let guard = self.global.load();
        let Some(global) = guard.as_deref() else {
            return snapshot;
        };
        global.fill_snapshot(now, window, &mut snapshot);
        snapshot.hosts = self.hosts.collect_entities(now, window);
        snapshot.locations = self.locations.collect_entities(now, window);
        snapshot.upstreams = self.upstreams.collect_upstreams(now, window);
        if let Some(top_n) = self.top_n.load().as_deref() {
            top_n.fill_snapshot(now, window, &mut snapshot);
        }
        snapshot.memory_bytes = self.memory_bytes();
        snapshot
    }

    fn export_persisted_state_at(&self, now: u64) -> TrafficPersistedState {
        if !self.is_enabled() {
            return TrafficPersistedState {
                version: 1,
                saved_at: now,
                ..Default::default()
            };
        }
        let guard = self.global.load();
        let Some(global) = guard.as_deref() else {
            return TrafficPersistedState {
                version: 1,
                saved_at: now,
                ..Default::default()
            };
        };
        let global_export = global.export(now);
        let top_n_export = self
            .top_n
            .load()
            .as_deref()
            .map(|t| t.export(now))
            .unwrap_or_default();
        TrafficPersistedState {
            version: 1,
            saved_at: now,
            global: global_export.global,
            hosts: self.hosts.export(now),
            locations: self.locations.export(now),
            upstreams: self.upstreams.export(now),
            top_client_ips: top_n_export.client_ips,
            top_paths: top_n_export.paths,
            top_ua_categories: global_export.ua_categories,
            // spellchecker:off
            top_referers: top_n_export.referrers,
            // spellchecker:on
            top_countries: top_n_export.countries,
        }
    }

    fn take_persisted_state_if_dirty_at(
        &self,
        now: u64,
    ) -> Option<TrafficPersistedState> {
        if !self.is_enabled() {
            return None;
        }
        let guard = self.global.load();
        let global = guard.as_deref()?;
        let global_export = global.take_export_if_dirty(now)?;
        let top_n_export = self
            .top_n
            .load()
            .as_deref()
            .map(|t| t.export(now))
            .unwrap_or_default();
        Some(TrafficPersistedState {
            version: 1,
            saved_at: now,
            global: global_export.global,
            hosts: self.hosts.export(now),
            locations: self.locations.export(now),
            upstreams: self.upstreams.export(now),
            top_client_ips: top_n_export.client_ips,
            top_paths: top_n_export.paths,
            top_ua_categories: global_export.ua_categories,
            // spellchecker:off
            top_referers: top_n_export.referrers,
            // spellchecker:on
            top_countries: top_n_export.countries,
        })
    }

    fn import_persisted_state_at(
        &self,
        state: &TrafficPersistedState,
        now: u64,
    ) {
        if state.version != 1 || !self.is_enabled() {
            return;
        }
        if self.global.load().is_none() {
            self.global.store(Some(Arc::new(GlobalCollector::new())));
        }
        if self.top_n.load().is_none() {
            self.top_n.store(Some(Arc::new(TopNCollector::new())));
        }
        let guard = self.global.load();
        let Some(global) = guard.as_deref() else {
            return;
        };
        global.import(&state.global, &state.top_ua_categories, now);
        self.hosts.import(&state.hosts, now);
        self.locations.import(&state.locations, now);
        self.upstreams.import(&state.upstreams, now);
        if let Some(top_n) = self.top_n.load().as_deref() {
            // spellchecker:off
            top_n.import(
                now,
                &state.top_client_ips,
                &state.top_paths,
                &state.top_referers,
                &state.top_countries,
            );
            // spellchecker:on
        }
    }
}

pub(super) struct Request<'a> {
    pub(super) status: Option<u16>,
    pub(super) latency: Option<u64>,
    pub(super) host: Option<&'a str>,
    pub(super) location: &'a str,
    pub(super) rx_bytes: u64,
    pub(super) tx_bytes: u64,
    pub(super) upstream: Option<(&'a str, UpstreamRequest)>,
    pub(super) fallback_from: Option<&'a str>,
    pub(super) llm_prompt_tokens: u64,
    pub(super) llm_completion_tokens: u64,
    pub(super) is_error: bool,
    pub(super) ua_category: UaCategory,
    pub(super) path: &'a str,
    pub(super) client_ip: Option<&'a str>,
    pub(super) referer: Cow<'a, str>,
    pub(super) country: Option<&'a str>,
}

impl Default for Request<'_> {
    fn default() -> Self {
        Self {
            status: None,
            latency: None,
            host: None,
            location: "",
            rx_bytes: 0,
            tx_bytes: 0,
            upstream: None,
            fallback_from: None,
            llm_prompt_tokens: 0,
            llm_completion_tokens: 0,
            is_error: false,
            ua_category: UaCategory::Other,
            path: "/",
            client_ip: None,
            referer: Cow::Borrowed("(direct)"),
            country: None,
        }
    }
}

impl<'a> Request<'a> {
    fn host_key(&self) -> Cow<'a, str> {
        if self.location.is_empty() {
            return Cow::Borrowed(UNMATCHED_KEY);
        }
        match self.host {
            Some(raw) => {
                let normalized = normalize_host(raw);
                if normalized.is_empty() {
                    Cow::Borrowed(OTHER_KEY)
                } else {
                    normalized
                }
            },
            None => Cow::Borrowed(OTHER_KEY),
        }
    }

    fn of_meta(
        ctx: &'a Ctx,
        meta: &TrafficRequestMeta<'a>,
        error: Option<&pingora::Error>,
    ) -> Self {
        let client_gone = error.is_some_and(|err| {
            matches!(err.esource(), pingora::ErrorSource::Downstream)
        });
        let upstream = (ctx.state.proxying && !ctx.upstream.name.is_empty())
            .then(|| {
                (
                    ctx.upstream.name.as_ref(),
                    UpstreamRequest {
                        error: ctx
                            .upstream
                            .status
                            .map_or(!client_gone, |s| s.is_server_error()),
                        latency: ctx
                            .get_upstream_processing_time()
                            .map(u64::from),
                    },
                )
            });
        let status = ctx.state.status.map(|status| status.as_u16());
        let usage = ctx.features.as_ref().and_then(|f| f.llm_usage);
        let is_error = status.is_some_and(|code| code >= 500)
            || (error.is_some() && !client_gone);
        let host = (!meta.host.trim().is_empty()).then_some(meta.host);
        Self {
            status,
            latency: (status != Some(101))
                .then(|| ctx.timing.elapsed().as_millis() as u64),
            host,
            location: ctx.upstream.location.as_ref(),
            rx_bytes: ctx.state.payload_size as u64,
            tx_bytes: meta.sent_bytes,
            upstream,
            fallback_from: ctx
                .upstream
                .fallback_from
                .as_deref()
                .filter(|_| ctx.state.proxying),
            llm_prompt_tokens: usage.and_then(|u| u.prompt_tokens).unwrap_or(0),
            llm_completion_tokens: usage
                .and_then(|u| u.completion_tokens)
                .unwrap_or(0),
            is_error,
            ua_category: classify_user_agent(meta.user_agent),
            path: normalize_path(meta.path),
            client_ip: normalize_client_ip(meta.client_ip),
            referer: normalize_referer(meta.referer),
            country: normalize_country(meta.country),
        }
    }

    #[cfg(test)]
    fn of(
        ctx: &'a Ctx,
        host: Option<&'a str>,
        sent_bytes: u64,
        error: Option<&pingora::Error>,
    ) -> Self {
        Self::of_meta(
            ctx,
            &TrafficRequestMeta {
                host: host.unwrap_or_default(),
                sent_bytes,
                ..Default::default()
            },
            error,
        )
    }
}

pub(super) struct UpstreamRequest {
    pub(super) error: bool,
    pub(super) latency: Option<u64>,
}

/// Returns whether in-memory traffic analytics collection is currently enabled.
pub fn is_traffic_enabled() -> bool {
    TRAFFIC.is_enabled()
}

/// Enables or disables traffic analytics collection at runtime. Disabling
/// immediately releases all ring buffers and entity maps (`0 B` footprint).
pub fn set_traffic_enabled(enabled: bool) {
    TRAFFIC.set_enabled(enabled);
}

/// Clears all in-memory traffic buckets and entity maps.
pub fn clear_traffic() {
    TRAFFIC.clear();
}

/// Returns approximate heap memory currently retained by traffic analytics.
pub fn traffic_memory_bytes() -> usize {
    TRAFFIC.memory_bytes()
}

/// Returns whether traffic analytics has recorded requests not yet exported for
/// disk persistence.
pub fn is_traffic_persist_dirty() -> bool {
    TRAFFIC.is_persist_dirty()
}

/// Marks traffic analytics as needing a disk snapshot flush (e.g. to retry
/// after a transient write failure).
pub fn mark_traffic_persist_dirty() {
    TRAFFIC.mark_persist_dirty();
}

/// Records the request of `ctx`, once it has ended with `error` or none.
pub fn record_traffic(ctx: &Ctx, error: Option<&pingora::Error>) {
    record_traffic_request(ctx, None, 0, error);
}

/// Records the request of `ctx` together with its normalized downstream host
/// and sent body byte count for multi-window dashboard analytics.
pub fn record_traffic_request(
    ctx: &Ctx,
    host: Option<&str>,
    sent_bytes: u64,
    error: Option<&pingora::Error>,
) {
    record_traffic_request_with_meta(
        ctx,
        TrafficRequestMeta {
            host: host.unwrap_or_default(),
            sent_bytes,
            ..Default::default()
        },
        error,
    );
}

/// Records the request of `ctx` together with full request metadata (`host`,
/// `path`, `client_ip`, `user_agent`, `referer`, `country`, `sent_bytes`) for
/// multi-window dashboard and Top-N analytics.
pub fn record_traffic_request_with_meta(
    ctx: &Ctx,
    meta: TrafficRequestMeta<'_>,
    err: Option<&pingora::Error>,
) {
    if !TRAFFIC.is_enabled() {
        return;
    }
    TRAFFIC.record(pingap_core::now_sec(), &Request::of_meta(ctx, &meta, err));
}

fn summarize_streams(
    stream_snap: super::StreamMetricsSnapshot,
) -> BTreeMap<String, StreamTrafficSummary> {
    let mut streams: BTreeMap<String, StreamTrafficSummary> = BTreeMap::new();
    for (name, active) in stream_snap.active {
        streams.entry(name).or_default().active_connections = active;
    }
    for ((name, _, _), count) in stream_snap.connections {
        streams.entry(name).or_default().connections_total += count;
    }
    for ((name, direction), bytes) in stream_snap.bytes {
        let entry = streams.entry(name).or_default();
        match direction {
            "tx" => entry.tx_bytes += bytes,
            "rx" => entry.rx_bytes += bytes,
            _ => {},
        }
    }
    streams
}

/// Snapshot for the default 15-minute window.
pub fn traffic_snapshot() -> TrafficSnapshot {
    traffic_snapshot_for(TrafficWindow::FifteenMinutes)
}

/// Snapshot for the requested [`TrafficWindow`].
pub fn traffic_snapshot_for(window: TrafficWindow) -> TrafficSnapshot {
    TRAFFIC.snapshot_for(pingap_core::now_sec(), window)
}

/// Exports non-empty buckets across all 4 tiers for persistence.
pub fn export_traffic_persisted_state() -> TrafficPersistedState {
    TRAFFIC.export_persisted_state_at(pingap_core::now_sec())
}

/// Folds pending shard updates and atomically claims a dirty snapshot for disk
/// persistence, returning `None` if nothing new has been recorded since the
/// last flush or restore.
pub fn take_traffic_persisted_state_if_dirty() -> Option<TrafficPersistedState>
{
    TRAFFIC.take_persisted_state_if_dirty_at(pingap_core::now_sec())
}

/// Restores a previously exported [`TrafficPersistedState`], dropping expired
/// buckets outside each window and enforcing the tracked host cap.
pub fn import_traffic_persisted_state(state: &TrafficPersistedState) {
    TRAFFIC.import_persisted_state_at(state, pingap_core::now_sec());
}
