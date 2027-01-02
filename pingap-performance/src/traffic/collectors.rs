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

use super::Request;
use super::ring::{
    EntityDelta, EntityHistBucket, EntityHotShard, GlobalDelta,
    GlobalHistBucket, GlobalHotShard, HistBucket, TierHistory,
};
use super::types::{
    EMPTY_EPOCH, EntityTraffic, HOT_SLOTS, OTHER_KEY, PersistedEntityBucket,
    PersistedEntityState, PersistedGlobalBucket, SEVEN_DAYS_SECS, SHARDS,
    TIER_BUCKETS, TIER_COUNT, TIER_INTERVALS, TrafficSnapshot, TrafficWindow,
    UpstreamTraffic, average, is_reserved_host_key, percentile, window_bounds,
};
use crate::top_n::{PersistedTopNBucket, TopStat, TopTrafficItem, UaCategory};
use ahash::AHashMap;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static SHARD_INDEX: usize =
        NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (SHARDS - 1);
}

#[inline]
pub(crate) fn current_shard() -> usize {
    SHARD_INDEX.with(|idx| *idx)
}

pub(super) struct GlobalExport {
    pub(super) global: [Vec<PersistedGlobalBucket>; TIER_COUNT],
    pub(super) ua_categories: [Vec<PersistedTopNBucket>; TIER_COUNT],
}

pub(super) struct GlobalCollector {
    shards: Box<[GlobalHotShard]>,
    history: Mutex<TierHistory<GlobalHistBucket>>,
}

impl GlobalCollector {
    pub(super) fn new() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| GlobalHotShard::default()).collect(),
            history: Mutex::new(TierHistory::new()),
        }
    }

    pub(super) fn record(&self, epoch10: u64, req: &Request<'_>) {
        let evicted = {
            let mut slots = self.shards[current_shard()].0.lock();
            let slot = &mut slots[(epoch10 as usize) % HOT_SLOTS];
            let evicted = if slot.epoch != epoch10 {
                let prev = slot.take_if_dirty();
                slot.epoch = epoch10;
                prev
            } else {
                None
            };
            slot.add(req);
            evicted
        };
        if let Some((prev, delta)) = evicted {
            let mut history = self.history.lock();
            history.merge_epoch10(prev, &delta);
            if delta.requests > 0 {
                history.persist_dirty = true;
            }
        }
    }

    pub(super) fn fold(&self) {
        let mut history = self.history.lock();
        for shard in self.shards.iter() {
            let drained = {
                let mut slots = shard.0.lock();
                let mut out = [const { None }; HOT_SLOTS];
                for (dst, slot) in out.iter_mut().zip(slots.iter_mut()) {
                    *dst = slot.take_if_dirty();
                }
                out
            };
            for (epoch10, delta) in drained.into_iter().flatten() {
                history.merge_epoch10(epoch10, &delta);
                if delta.requests > 0 {
                    history.persist_dirty = true;
                }
            }
        }
    }

    pub(super) fn has_unflushed_data(&self) -> bool {
        let any_shard_dirty = self.shards.iter().any(|shard| {
            shard
                .0
                .lock()
                .iter()
                .any(|slot| slot.epoch != EMPTY_EPOCH && slot.dirty)
        });
        any_shard_dirty || self.history.lock().persist_dirty
    }

    pub(super) fn mark_persist_dirty(&self) {
        self.history.lock().persist_dirty = true;
    }

    pub(super) fn fill_snapshot(
        &self,
        now: u64,
        window: TrafficWindow,
        snapshot: &mut TrafficSnapshot,
    ) {
        self.fold();
        let interval = window.interval();
        let (first, last) = window_bounds(now, interval, window.buckets());
        let history = self.history.lock();
        let ring = &history.tiers[window.tier_index()];
        let mut ua_totals = [TopStat::default(); UaCategory::COUNT];
        for epoch in first..=last {
            snapshot.time.push(epoch * interval);
            let Some(b) = ring.get(epoch) else {
                snapshot.push_empty();
                continue;
            };
            snapshot.requests.push(b.requests);
            snapshot.status_2xx.push(b.status[0]);
            snapshot.status_3xx.push(b.status[1]);
            snapshot.status_4xx.push(b.status[2]);
            snapshot.status_5xx.push(b.status[3]);
            snapshot.rx_bytes.push(b.rx_bytes);
            snapshot.tx_bytes.push(b.tx_bytes);
            snapshot.latency_count.push(b.latency_count);
            snapshot
                .latency_avg
                .push(average(b.latency_sum, b.latency_count));
            snapshot.latency_max.push(b.latency_max);
            snapshot.latency_p95.push(percentile(
                &b.histogram,
                95,
                b.latency_max,
            ));
            snapshot.llm_prompt_tokens.push(b.llm_prompt_tokens);
            snapshot.llm_completion_tokens.push(b.llm_completion_tokens);
            for (dst, src) in ua_totals.iter_mut().zip(&b.ua_categories) {
                dst.requests += src.requests;
                dst.errors += src.errors;
                dst.bytes += src.bytes;
            }
        }
        let total_requests: u64 = snapshot.requests.iter().sum();
        let bot_requests = ua_totals[UaCategory::Bot as usize].requests;
        snapshot.bot_requests = bot_requests;
        snapshot.bot_ratio = if total_requests == 0 {
            0.0
        } else {
            bot_requests as f64 / total_requests as f64
        };
        let mut cat_items: Vec<TopTrafficItem> = UaCategory::ALL
            .into_iter()
            .filter_map(|cat| {
                let stat = ua_totals[cat as usize];
                (stat.requests > 0).then(|| TopTrafficItem {
                    key: cat.as_str().to_string(),
                    requests: stat.requests,
                    errors: stat.errors,
                    bytes: stat.bytes,
                })
            })
            .collect();
        cat_items.sort_by(|a, b| {
            b.requests.cmp(&a.requests).then_with(|| a.key.cmp(&b.key))
        });
        snapshot.top_ua_categories = cat_items;
    }

    fn export_from_history(
        history: &TierHistory<GlobalHistBucket>,
        now: u64,
    ) -> GlobalExport {
        let global = std::array::from_fn(|t| {
            let (first, last) =
                window_bounds(now, TIER_INTERVALS[t], TIER_BUCKETS[t]);
            history.tiers[t]
                .iter_valid(first, last)
                .into_iter()
                .map(|b| PersistedGlobalBucket {
                    epoch: b.epoch,
                    requests: b.requests,
                    status: b.status,
                    rx_bytes: b.rx_bytes,
                    tx_bytes: b.tx_bytes,
                    latency_count: b.latency_count,
                    latency_sum: b.latency_sum,
                    latency_max: b.latency_max,
                    histogram: b.histogram,
                    llm_prompt_tokens: b.llm_prompt_tokens,
                    llm_completion_tokens: b.llm_completion_tokens,
                })
                .collect()
        });
        let ua_categories = std::array::from_fn(|t| {
            let (first, last) =
                window_bounds(now, TIER_INTERVALS[t], TIER_BUCKETS[t]);
            history.tiers[t]
                .iter_valid(first, last)
                .into_iter()
                .filter_map(|b| {
                    let mut items: Vec<TopTrafficItem> = UaCategory::ALL
                        .into_iter()
                        .filter_map(|cat| {
                            let stat = b.ua_categories[cat as usize];
                            (stat.requests > 0).then(|| TopTrafficItem {
                                key: cat.as_str().to_string(),
                                requests: stat.requests,
                                errors: stat.errors,
                                bytes: stat.bytes,
                            })
                        })
                        .collect();
                    items.sort_by(|a, b| {
                        b.requests
                            .cmp(&a.requests)
                            .then_with(|| a.key.cmp(&b.key))
                    });
                    (!items.is_empty()).then_some(PersistedTopNBucket {
                        epoch: b.epoch,
                        items,
                    })
                })
                .collect()
        });
        GlobalExport {
            global,
            ua_categories,
        }
    }

    pub(super) fn export(&self, now: u64) -> GlobalExport {
        self.fold();
        let history = self.history.lock();
        Self::export_from_history(&history, now)
    }

    pub(super) fn take_export_if_dirty(
        &self,
        now: u64,
    ) -> Option<GlobalExport> {
        self.fold();
        let mut history = self.history.lock();
        if !history.persist_dirty {
            return None;
        }
        history.persist_dirty = false;
        Some(Self::export_from_history(&history, now))
    }

    pub(super) fn import(
        &self,
        tiers: &[Vec<PersistedGlobalBucket>; TIER_COUNT],
        ua_tiers: &[Vec<PersistedTopNBucket>; TIER_COUNT],
        now: u64,
    ) {
        let mut history = self.history.lock();
        for (t, buckets) in tiers.iter().enumerate() {
            let (first, last) =
                window_bounds(now, TIER_INTERVALS[t], TIER_BUCKETS[t]);
            for b in buckets {
                if b.epoch < first || b.epoch > last + 1 {
                    continue;
                }
                let delta = GlobalDelta {
                    requests: b.requests,
                    status: b.status,
                    rx_bytes: b.rx_bytes,
                    tx_bytes: b.tx_bytes,
                    latency_count: b.latency_count,
                    latency_sum: b.latency_sum,
                    latency_max: b.latency_max,
                    histogram: b.histogram,
                    llm_prompt_tokens: b.llm_prompt_tokens,
                    llm_completion_tokens: b.llm_completion_tokens,
                    ua_categories: [TopStat::default(); UaCategory::COUNT],
                };
                history.tiers[t].merge(b.epoch, &delta);
            }
        }
        for (t, buckets) in ua_tiers.iter().enumerate() {
            let (first, last) =
                window_bounds(now, TIER_INTERVALS[t], TIER_BUCKETS[t]);
            for b in buckets {
                if b.epoch < first || b.epoch > last + 1 {
                    continue;
                }
                let mut ua_categories = [TopStat::default(); UaCategory::COUNT];
                for item in &b.items {
                    if let Some(cat) = UaCategory::parse(&item.key) {
                        let dst = &mut ua_categories[cat as usize];
                        dst.requests += item.requests;
                        dst.errors += item.errors;
                        dst.bytes += item.bytes;
                    }
                }
                let delta = GlobalDelta {
                    ua_categories,
                    ..Default::default()
                };
                history.tiers[t].merge(b.epoch, &delta);
            }
        }
    }

    pub(super) fn memory_bytes(&self) -> usize {
        let history_heap = self.history.lock().heap_bytes();
        size_of::<Self>()
            + std::mem::size_of_val(self.shards.as_ref())
            + history_heap
    }
}

pub(super) struct EntityCollector {
    shards: Box<[EntityHotShard]>,
    history: Mutex<TierHistory<EntityHistBucket>>,
    last_seen: AtomicU64,
}

impl EntityCollector {
    pub(super) fn new(now: u64) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| EntityHotShard::default()).collect(),
            history: Mutex::new(TierHistory::new()),
            last_seen: AtomicU64::new(now),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record(
        &self,
        now: u64,
        epoch10: u64,
        err_a: u64,
        err_b: u64,
        rx_bytes: u64,
        tx_bytes: u64,
        latency: Option<u64>,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) {
        if self.last_seen.load(Ordering::Relaxed) < now {
            self.last_seen.store(now, Ordering::Relaxed);
        }
        let evicted = {
            let mut slots = self.shards[current_shard()].0.lock();
            let slot = &mut slots[(epoch10 as usize) % HOT_SLOTS];
            let evicted = if slot.epoch != epoch10 {
                let prev = slot.take_if_dirty();
                slot.epoch = epoch10;
                prev
            } else {
                None
            };
            slot.add(
                err_a,
                err_b,
                rx_bytes,
                tx_bytes,
                latency,
                prompt_tokens,
                completion_tokens,
            );
            evicted
        };
        if let Some((prev, delta)) = evicted {
            self.history.lock().merge_epoch10(prev, &delta);
        }
    }

    pub(super) fn fold(&self) {
        let mut history = self.history.lock();
        for shard in self.shards.iter() {
            let drained = {
                let mut slots = shard.0.lock();
                let mut out = [const { None }; HOT_SLOTS];
                for (dst, slot) in out.iter_mut().zip(slots.iter_mut()) {
                    *dst = slot.take_if_dirty();
                }
                out
            };
            for (epoch10, delta) in drained.into_iter().flatten() {
                history.merge_epoch10(epoch10, &delta);
            }
        }
    }

    pub(super) fn snapshot_entity(
        &self,
        now: u64,
        window: TrafficWindow,
    ) -> Option<EntityTraffic> {
        self.fold();
        let (first, last) =
            window_bounds(now, window.interval(), window.buckets());
        let history = self.history.lock();
        let ring = &history.tiers[window.tier_index()];
        let mut out = EntityTraffic::default();
        let mut active = false;
        for epoch in first..=last {
            let Some(b) = ring.get(epoch) else {
                out.push_empty();
                continue;
            };
            if !b.is_empty() {
                active = true;
            }
            out.requests.push(b.requests);
            out.status_4xx.push(b.err_a);
            out.status_5xx.push(b.err_b);
            out.rx_bytes.push(b.rx_bytes);
            out.tx_bytes.push(b.tx_bytes);
            out.latency_count.push(b.latency_count);
            out.latency_avg
                .push(average(b.latency_sum, b.latency_count));
            out.latency_max.push(b.latency_max);
        }
        active.then_some(out)
    }

    pub(super) fn snapshot_upstream(
        &self,
        now: u64,
        window: TrafficWindow,
    ) -> Option<UpstreamTraffic> {
        self.fold();
        let (first, last) =
            window_bounds(now, window.interval(), window.buckets());
        let history = self.history.lock();
        let ring = &history.tiers[window.tier_index()];
        let mut out = UpstreamTraffic::default();
        let mut active = false;
        for epoch in first..=last {
            let Some(b) = ring.get(epoch) else {
                out.push_empty();
                continue;
            };
            if !b.is_empty() {
                active = true;
            }
            out.requests.push(b.requests);
            out.errors.push(b.err_a);
            out.rx_bytes.push(b.rx_bytes);
            out.tx_bytes.push(b.tx_bytes);
            out.latency_count.push(b.latency_count);
            out.latency_avg
                .push(average(b.latency_sum, b.latency_count));
            out.latency_max.push(b.latency_max);
            out.llm_prompt_tokens.push(b.llm_prompt_tokens);
            out.llm_completion_tokens.push(b.llm_completion_tokens);
        }
        active.then_some(out)
    }

    pub(super) fn export(&self, now: u64) -> Option<PersistedEntityState> {
        self.fold();
        let history = self.history.lock();
        let tiers: [Vec<PersistedEntityBucket>; TIER_COUNT] =
            std::array::from_fn(|t| {
                let (first, last) =
                    window_bounds(now, TIER_INTERVALS[t], TIER_BUCKETS[t]);
                history.tiers[t]
                    .iter_valid(first, last)
                    .into_iter()
                    .map(|b| PersistedEntityBucket {
                        epoch: b.epoch,
                        requests: b.requests,
                        err_a: b.err_a,
                        err_b: b.err_b,
                        rx_bytes: b.rx_bytes,
                        tx_bytes: b.tx_bytes,
                        latency_count: b.latency_count,
                        latency_sum: b.latency_sum,
                        latency_max: b.latency_max,
                        llm_prompt_tokens: b.llm_prompt_tokens,
                        llm_completion_tokens: b.llm_completion_tokens,
                    })
                    .collect()
            });
        if tiers.iter().all(Vec::is_empty) {
            return None;
        }
        Some(PersistedEntityState {
            last_seen: self.last_seen.load(Ordering::Relaxed),
            tiers,
        })
    }

    pub(super) fn import(&self, state: &PersistedEntityState, now: u64) {
        if state.last_seen > self.last_seen.load(Ordering::Relaxed) {
            self.last_seen
                .store(state.last_seen.min(now), Ordering::Relaxed);
        }
        let mut history = self.history.lock();
        for (t, buckets) in state.tiers.iter().enumerate() {
            let (first, last) =
                window_bounds(now, TIER_INTERVALS[t], TIER_BUCKETS[t]);
            for b in buckets {
                if b.epoch < first || b.epoch > last + 1 {
                    continue;
                }
                let delta = EntityDelta {
                    requests: b.requests,
                    err_a: b.err_a,
                    err_b: b.err_b,
                    rx_bytes: b.rx_bytes,
                    tx_bytes: b.tx_bytes,
                    latency_count: b.latency_count,
                    latency_sum: b.latency_sum,
                    latency_max: b.latency_max,
                    llm_prompt_tokens: b.llm_prompt_tokens,
                    llm_completion_tokens: b.llm_completion_tokens,
                };
                history.tiers[t].merge(b.epoch, &delta);
            }
        }
    }

    pub(super) fn is_stale(&self, cutoff_secs: u64) -> bool {
        self.last_seen.load(Ordering::Relaxed) < cutoff_secs
    }

    pub(super) fn memory_bytes(&self) -> usize {
        let history_heap = self.history.lock().heap_bytes();
        size_of::<Self>()
            + std::mem::size_of_val(self.shards.as_ref())
            + history_heap
    }
}

pub(super) struct EntityMap {
    pub(super) map: ArcSwap<AHashMap<Arc<str>, Arc<EntityCollector>>>,
    tracked_cap: Option<usize>,
}

impl EntityMap {
    pub(super) fn new(tracked_cap: Option<usize>) -> Self {
        Self {
            map: ArcSwap::from_pointee(AHashMap::new()),
            tracked_cap,
        }
    }

    pub(super) fn clear(&self) {
        self.map.store(Arc::new(AHashMap::new()));
    }

    pub(super) fn with_key(
        &self,
        key: &str,
        now: u64,
        f: impl FnOnce(&EntityCollector),
    ) {
        let current = self.map.load();
        if let Some(ring) = current.get(key) {
            f(ring);
            return;
        }
        let cutoff = now.saturating_sub(SEVEN_DAYS_SECS);
        if let Some(cap) = self.tracked_cap
            && !is_reserved_host_key(key)
        {
            let active_non_reserved = current
                .iter()
                .filter(|(k, v)| {
                    !is_reserved_host_key(k) && !v.is_stale(cutoff)
                })
                .count();
            let any_stale = current.values().any(|v| v.is_stale(cutoff));
            if active_non_reserved >= cap
                && !any_stale
                && let Some(other) = current.get(OTHER_KEY)
            {
                f(other);
                return;
            }
        }
        drop(current);
        self.map.rcu(|entries| {
            let mut next = AHashMap::clone(entries);
            next.retain(|_, v| !v.is_stale(cutoff));
            if next.contains_key(key) {
                return next;
            }
            let target_key: Arc<str> = if let Some(cap) = self.tracked_cap
                && !is_reserved_host_key(key)
                && next.keys().filter(|k| !is_reserved_host_key(k)).count()
                    >= cap
            {
                Arc::from(OTHER_KEY)
            } else {
                Arc::from(key)
            };
            next.entry(target_key)
                .or_insert_with(|| Arc::new(EntityCollector::new(now)));
            next
        });
        let loaded = self.map.load();
        let collector = loaded
            .get(key)
            .or_else(|| self.tracked_cap.and_then(|_| loaded.get(OTHER_KEY)));
        if let Some(ring) = collector {
            f(ring);
        }
    }

    fn prune_stale(&self, cutoff: u64) {
        if self.map.load().values().any(|ring| ring.is_stale(cutoff)) {
            self.map.rcu(|entries| {
                let mut next = AHashMap::clone(entries);
                next.retain(|_, ring| !ring.is_stale(cutoff));
                next
            });
        }
    }

    pub(super) fn collect_entities(
        &self,
        now: u64,
        window: TrafficWindow,
    ) -> BTreeMap<String, EntityTraffic> {
        self.prune_stale(now.saturating_sub(SEVEN_DAYS_SECS));
        let mut out = BTreeMap::new();
        for (name, ring) in self.map.load().iter() {
            if let Some(item) = ring.snapshot_entity(now, window) {
                out.insert(name.to_string(), item);
            }
        }
        out
    }

    pub(super) fn collect_upstreams(
        &self,
        now: u64,
        window: TrafficWindow,
    ) -> BTreeMap<String, UpstreamTraffic> {
        self.prune_stale(now.saturating_sub(SEVEN_DAYS_SECS));
        let mut out = BTreeMap::new();
        for (name, ring) in self.map.load().iter() {
            if let Some(item) = ring.snapshot_upstream(now, window) {
                out.insert(name.to_string(), item);
            }
        }
        out
    }

    pub(super) fn export(
        &self,
        now: u64,
    ) -> BTreeMap<String, PersistedEntityState> {
        self.prune_stale(now.saturating_sub(SEVEN_DAYS_SECS));
        let mut out = BTreeMap::new();
        for (name, ring) in self.map.load().iter() {
            if let Some(state) = ring.export(now) {
                out.insert(name.to_string(), state);
            }
        }
        out
    }

    pub(super) fn import(
        &self,
        entries: &BTreeMap<String, PersistedEntityState>,
        now: u64,
    ) {
        let cutoff = now.saturating_sub(SEVEN_DAYS_SECS);
        let mut next: AHashMap<Arc<str>, Arc<EntityCollector>> =
            AHashMap::new();
        let mut non_reserved: Vec<(&String, &PersistedEntityState)> = entries
            .iter()
            .filter(|(k, v)| !is_reserved_host_key(k) && v.last_seen >= cutoff)
            .collect();
        if let Some(cap) = self.tracked_cap {
            // Keep most recently seen hosts within cap; spill excess into (other).
            non_reserved.sort_by(|a, b| {
                b.1.last_seen.cmp(&a.1.last_seen).then_with(|| a.0.cmp(b.0))
            });
            for (name, state) in
                entries.iter().filter(|(k, _)| is_reserved_host_key(k))
            {
                let collector = next
                    .entry(Arc::from(name.as_str()))
                    .or_insert_with(|| Arc::new(EntityCollector::new(now)));
                collector.import(state, now);
            }
            for (idx, (name, state)) in non_reserved.into_iter().enumerate() {
                let target = if idx < cap { name.as_str() } else { OTHER_KEY };
                let collector = next
                    .entry(Arc::from(target))
                    .or_insert_with(|| Arc::new(EntityCollector::new(now)));
                collector.import(state, now);
            }
        } else {
            for (name, state) in non_reserved {
                let collector = next
                    .entry(Arc::from(name.as_str()))
                    .or_insert_with(|| Arc::new(EntityCollector::new(now)));
                collector.import(state, now);
            }
        }
        self.map.store(Arc::new(next));
    }

    pub(super) fn memory_bytes(&self) -> usize {
        let loaded = self.map.load();
        if loaded.is_empty() && loaded.capacity() == 0 {
            return 0;
        }
        let map_table =
            loaded.capacity() * size_of::<(Arc<str>, Arc<EntityCollector>)>();
        let entries: usize = loaded
            .iter()
            .map(|(k, v)| k.len() + 16 + v.memory_bytes())
            .sum();
        map_table + entries
    }
}
