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

use crate::top_n::{
    PersistedTopNBucket, TopNCollector, TopNRecord, TopStat, TopTrafficItem,
    TrafficRequestMeta, UaCategory, classify_user_agent, normalize_client_ip,
    normalize_country, normalize_path, normalize_referer,
};
use ahash::AHashMap;
use arc_swap::{ArcSwap, ArcSwapOption};
use parking_lot::Mutex;
use pingap_core::Ctx;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};

/// Base bucket interval in seconds (`10s`, matching the `15m` window).
pub const TRAFFIC_INTERVAL: u64 = 10;
/// Maximum active matched hosts tracked individually; idle hosts age out
/// after 7 days, unmatched requests go to `(unmatched)`, overflow goes to `(other)`.
pub const MAX_TRACKED_HOSTS: usize = 64;
/// Reserved key for requests that matched no configured location.
pub const UNMATCHED_KEY: &str = "(unmatched)";
/// Reserved key for matched requests whose host was empty or exceeded the host cap.
pub const OTHER_KEY: &str = "(other)";

pub(crate) const SHARDS: usize = 16;
const HOT_SLOTS: usize = 8;
pub(crate) const TIER_COUNT: usize = 4;
pub(crate) const TIER_INTERVALS: [u64; TIER_COUNT] = [10, 60, 600, 3_600];
pub(crate) const TIER_BUCKETS: [usize; TIER_COUNT] = [90, 60, 144, 168];
const SEVEN_DAYS_SECS: u64 = 7 * 86_400;
pub(crate) const EMPTY_EPOCH: u64 = u64::MAX;

/// Upper bounds of the latency histogram per bucket, in milliseconds.
/// The trailing slot captures everything above 10_000 ms.
const LATENCY_BOUNDS: [u64; 11] =
    [5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000];
const HIST_LEN: usize = LATENCY_BOUNDS.len() + 1;

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static SHARD_INDEX: usize =
        NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (SHARDS - 1);
}

#[inline]
pub(crate) fn current_shard() -> usize {
    SHARD_INDEX.with(|idx| *idx)
}

/// Supported time windows for [`traffic_snapshot_for`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficWindow {
    FifteenMinutes,
    OneHour,
    TwentyFourHours,
    SevenDays,
}

impl TrafficWindow {
    pub const ALL: [Self; TIER_COUNT] = [
        Self::FifteenMinutes,
        Self::OneHour,
        Self::TwentyFourHours,
        Self::SevenDays,
    ];

    /// Parses a window query string (`None` or empty defaults to `15m`).
    pub fn parse(raw: Option<&str>) -> Option<Self> {
        match raw.map(str::trim) {
            None | Some("") | Some("15m") => Some(Self::FifteenMinutes),
            Some("1h") => Some(Self::OneHour),
            Some("24h") => Some(Self::TwentyFourHours),
            Some("7d") => Some(Self::SevenDays),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FifteenMinutes => "15m",
            Self::OneHour => "1h",
            Self::TwentyFourHours => "24h",
            Self::SevenDays => "7d",
        }
    }

    pub(crate) const fn tier_index(self) -> usize {
        match self {
            Self::FifteenMinutes => 0,
            Self::OneHour => 1,
            Self::TwentyFourHours => 2,
            Self::SevenDays => 3,
        }
    }

    pub const fn interval(self) -> u64 {
        TIER_INTERVALS[self.tier_index()]
    }

    pub const fn buckets(self) -> usize {
        TIER_BUCKETS[self.tier_index()]
    }
}

/// Normalizes a Host/authority string: strips whitespace, trailing dots,
/// optional `:port`, and lowercases ASCII.
pub(crate) fn normalize_host(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim().trim_end_matches('.');
    let without_port = if trimmed.starts_with('[') {
        match trimmed.find(']') {
            Some(end) => &trimmed[..=end],
            None => trimmed,
        }
    } else if trimmed.bytes().filter(|b| *b == b':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    let clean = without_port.trim_end_matches('.');
    if clean.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(clean.to_ascii_lowercase())
    } else {
        Cow::Borrowed(clean)
    }
}

#[inline]
fn is_reserved_host_key(key: &str) -> bool {
    key == UNMATCHED_KEY || key == OTHER_KEY
}

#[inline]
fn latency_slot(latency: u64) -> usize {
    LATENCY_BOUNDS
        .iter()
        .position(|bound| latency <= *bound)
        .unwrap_or(LATENCY_BOUNDS.len())
}

#[inline]
fn status_class(status: Option<u16>) -> Option<usize> {
    status
        .filter(|code| (200..600).contains(code))
        .map(|code| usize::from(code / 100 - 2))
}

#[inline]
pub(crate) fn tier_epoch(epoch10: u64, tier: usize) -> u64 {
    (epoch10 * TRAFFIC_INTERVAL) / TIER_INTERVALS[tier]
}

#[inline]
pub(crate) fn window_bounds(
    now: u64,
    interval: u64,
    buckets: usize,
) -> (u64, u64) {
    let last = now / interval;
    let first = (last + 1).saturating_sub(buckets as u64);
    (first, last)
}

#[derive(Default, Clone, Copy)]
struct GlobalDelta {
    requests: u64,
    status: [u64; 4],
    rx_bytes: u64,
    tx_bytes: u64,
    latency_count: u64,
    latency_sum: u64,
    latency_max: u64,
    histogram: [u64; HIST_LEN],
    llm_prompt_tokens: u64,
    llm_completion_tokens: u64,
    ua_categories: [TopStat; UaCategory::COUNT],
}

impl GlobalDelta {
    fn add(&mut self, req: &Request<'_>) {
        self.requests += 1;
        if let Some(class) = status_class(req.status) {
            self.status[class] += 1;
        }
        self.rx_bytes += req.rx_bytes;
        self.tx_bytes += req.tx_bytes;
        if let Some(latency) = req.latency {
            self.latency_count += 1;
            self.latency_sum += latency;
            self.latency_max = self.latency_max.max(latency);
            self.histogram[latency_slot(latency)] += 1;
        }
        self.llm_prompt_tokens += req.llm_prompt_tokens;
        self.llm_completion_tokens += req.llm_completion_tokens;
        let ua = &mut self.ua_categories[req.ua_category as usize];
        ua.requests += 1;
        if req.is_error {
            ua.errors += 1;
        }
        ua.bytes += req.tx_bytes;
    }
}

struct GlobalHotSlot {
    epoch: u64,
    dirty: bool,
    delta: GlobalDelta,
}

impl Default for GlobalHotSlot {
    fn default() -> Self {
        Self {
            epoch: EMPTY_EPOCH,
            dirty: false,
            delta: GlobalDelta::default(),
        }
    }
}

impl GlobalHotSlot {
    fn add(&mut self, req: &Request<'_>) {
        self.dirty = true;
        self.delta.add(req);
    }

    fn take_if_dirty(&mut self) -> Option<(u64, GlobalDelta)> {
        if self.epoch == EMPTY_EPOCH || !self.dirty {
            return None;
        }
        self.dirty = false;
        Some((self.epoch, std::mem::take(&mut self.delta)))
    }
}

#[repr(align(128))]
struct GlobalHotShard(Mutex<[GlobalHotSlot; HOT_SLOTS]>);

impl Default for GlobalHotShard {
    fn default() -> Self {
        Self(Mutex::new(std::array::from_fn(|_| {
            GlobalHotSlot::default()
        })))
    }
}

#[derive(Clone, Copy)]
struct GlobalHistBucket {
    epoch: u64,
    requests: u64,
    status: [u64; 4],
    rx_bytes: u64,
    tx_bytes: u64,
    latency_count: u64,
    latency_sum: u64,
    latency_max: u64,
    histogram: [u64; HIST_LEN],
    llm_prompt_tokens: u64,
    llm_completion_tokens: u64,
    ua_categories: [TopStat; UaCategory::COUNT],
}

impl Default for GlobalHistBucket {
    fn default() -> Self {
        Self {
            epoch: EMPTY_EPOCH,
            requests: 0,
            status: [0; 4],
            rx_bytes: 0,
            tx_bytes: 0,
            latency_count: 0,
            latency_sum: 0,
            latency_max: 0,
            histogram: [0; HIST_LEN],
            llm_prompt_tokens: 0,
            llm_completion_tokens: 0,
            ua_categories: [TopStat::default(); UaCategory::COUNT],
        }
    }
}

#[derive(Default, Clone, Copy)]
struct EntityDelta {
    requests: u64,
    err_a: u64,
    err_b: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    latency_count: u64,
    latency_sum: u64,
    latency_max: u64,
    llm_prompt_tokens: u64,
    llm_completion_tokens: u64,
}

impl EntityDelta {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        err_a: u64,
        err_b: u64,
        rx_bytes: u64,
        tx_bytes: u64,
        latency: Option<u64>,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) {
        self.requests += 1;
        self.err_a += err_a;
        self.err_b += err_b;
        self.rx_bytes += rx_bytes;
        self.tx_bytes += tx_bytes;
        if let Some(ms) = latency {
            self.latency_count += 1;
            self.latency_sum += ms;
            self.latency_max = self.latency_max.max(ms);
        }
        self.llm_prompt_tokens += prompt_tokens;
        self.llm_completion_tokens += completion_tokens;
    }
}

struct EntityHotSlot {
    epoch: u64,
    dirty: bool,
    delta: EntityDelta,
}

impl Default for EntityHotSlot {
    fn default() -> Self {
        Self {
            epoch: EMPTY_EPOCH,
            dirty: false,
            delta: EntityDelta::default(),
        }
    }
}

impl EntityHotSlot {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        err_a: u64,
        err_b: u64,
        rx_bytes: u64,
        tx_bytes: u64,
        latency: Option<u64>,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) {
        self.dirty = true;
        self.delta.add(
            err_a,
            err_b,
            rx_bytes,
            tx_bytes,
            latency,
            prompt_tokens,
            completion_tokens,
        );
    }

    fn take_if_dirty(&mut self) -> Option<(u64, EntityDelta)> {
        if self.epoch == EMPTY_EPOCH || !self.dirty {
            return None;
        }
        self.dirty = false;
        Some((self.epoch, std::mem::take(&mut self.delta)))
    }
}

#[repr(align(128))]
struct EntityHotShard(Mutex<[EntityHotSlot; HOT_SLOTS]>);

impl Default for EntityHotShard {
    fn default() -> Self {
        Self(Mutex::new(std::array::from_fn(|_| {
            EntityHotSlot::default()
        })))
    }
}

#[derive(Clone, Copy)]
struct EntityHistBucket {
    epoch: u64,
    requests: u64,
    err_a: u64,
    err_b: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    latency_count: u64,
    latency_sum: u64,
    latency_max: u64,
    llm_prompt_tokens: u64,
    llm_completion_tokens: u64,
}

impl Default for EntityHistBucket {
    fn default() -> Self {
        Self {
            epoch: EMPTY_EPOCH,
            requests: 0,
            err_a: 0,
            err_b: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            latency_count: 0,
            latency_sum: 0,
            latency_max: 0,
            llm_prompt_tokens: 0,
            llm_completion_tokens: 0,
        }
    }
}

trait HistBucket: Default + Copy {
    type Delta: Copy;
    fn epoch(&self) -> u64;
    fn set_epoch(&mut self, epoch: u64);
    fn merge(&mut self, delta: &Self::Delta);
    fn is_empty(&self) -> bool;
}

impl HistBucket for GlobalHistBucket {
    type Delta = GlobalDelta;

    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    fn merge(&mut self, d: &GlobalDelta) {
        self.requests += d.requests;
        for (dst, src) in self.status.iter_mut().zip(&d.status) {
            *dst += src;
        }
        self.rx_bytes += d.rx_bytes;
        self.tx_bytes += d.tx_bytes;
        self.latency_count += d.latency_count;
        self.latency_sum += d.latency_sum;
        self.latency_max = self.latency_max.max(d.latency_max);
        for (dst, src) in self.histogram.iter_mut().zip(&d.histogram) {
            *dst += src;
        }
        self.llm_prompt_tokens += d.llm_prompt_tokens;
        self.llm_completion_tokens += d.llm_completion_tokens;
        for (dst, src) in self.ua_categories.iter_mut().zip(&d.ua_categories) {
            dst.requests += src.requests;
            dst.errors += src.errors;
            dst.bytes += src.bytes;
        }
    }

    fn is_empty(&self) -> bool {
        self.requests == 0
            && self.rx_bytes == 0
            && self.tx_bytes == 0
            && self.latency_count == 0
            && self.llm_prompt_tokens == 0
            && self.llm_completion_tokens == 0
            && self.ua_categories.iter().all(|c| c.requests == 0)
    }
}

impl HistBucket for EntityHistBucket {
    type Delta = EntityDelta;

    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    fn merge(&mut self, d: &EntityDelta) {
        self.requests += d.requests;
        self.err_a += d.err_a;
        self.err_b += d.err_b;
        self.rx_bytes += d.rx_bytes;
        self.tx_bytes += d.tx_bytes;
        self.latency_count += d.latency_count;
        self.latency_sum += d.latency_sum;
        self.latency_max = self.latency_max.max(d.latency_max);
        self.llm_prompt_tokens += d.llm_prompt_tokens;
        self.llm_completion_tokens += d.llm_completion_tokens;
    }

    fn is_empty(&self) -> bool {
        self.requests == 0
            && self.err_a == 0
            && self.err_b == 0
            && self.rx_bytes == 0
            && self.tx_bytes == 0
            && self.latency_count == 0
            && self.llm_prompt_tokens == 0
            && self.llm_completion_tokens == 0
    }
}

struct HistRing<B> {
    buckets: Box<[B]>,
}

impl<B: HistBucket> HistRing<B> {
    fn new(len: usize) -> Self {
        Self {
            buckets: vec![B::default(); len].into_boxed_slice(),
        }
    }

    fn merge(&mut self, epoch: u64, delta: &B::Delta) {
        let idx = (epoch as usize) % self.buckets.len();
        let slot = &mut self.buckets[idx];
        let existing = slot.epoch();
        if existing == EMPTY_EPOCH || existing < epoch {
            *slot = B::default();
            slot.set_epoch(epoch);
        } else if existing > epoch {
            return;
        }
        slot.merge(delta);
    }

    fn get(&self, epoch: u64) -> Option<&B> {
        let slot = &self.buckets[(epoch as usize) % self.buckets.len()];
        (slot.epoch() == epoch).then_some(slot)
    }

    fn iter_valid(&self, min_epoch: u64, max_epoch: u64) -> Vec<&B> {
        let mut items: Vec<&B> = self
            .buckets
            .iter()
            .filter(|b| {
                let ep = b.epoch();
                ep != EMPTY_EPOCH
                    && ep >= min_epoch
                    && ep <= max_epoch
                    && !b.is_empty()
            })
            .collect();
        items.sort_by_key(|b| b.epoch());
        items
    }

    fn heap_bytes(&self) -> usize {
        self.buckets.len() * size_of::<B>()
    }
}

struct TierHistory<B> {
    tiers: [HistRing<B>; TIER_COUNT],
    persist_dirty: bool,
}

impl<B: HistBucket> TierHistory<B> {
    fn new() -> Self {
        Self {
            tiers: std::array::from_fn(|t| HistRing::new(TIER_BUCKETS[t])),
            persist_dirty: false,
        }
    }

    fn merge_epoch10(&mut self, epoch10: u64, delta: &B::Delta) {
        for (tier_idx, ring) in self.tiers.iter_mut().enumerate() {
            ring.merge(tier_epoch(epoch10, tier_idx), delta);
        }
    }

    fn heap_bytes(&self) -> usize {
        self.tiers.iter().map(HistRing::heap_bytes).sum()
    }
}

struct GlobalExport {
    global: [Vec<PersistedGlobalBucket>; TIER_COUNT],
    ua_categories: [Vec<PersistedTopNBucket>; TIER_COUNT],
}

struct GlobalCollector {
    shards: Box<[GlobalHotShard]>,
    history: Mutex<TierHistory<GlobalHistBucket>>,
}

impl GlobalCollector {
    fn new() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| GlobalHotShard::default()).collect(),
            history: Mutex::new(TierHistory::new()),
        }
    }

    fn record(&self, epoch10: u64, req: &Request<'_>) {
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

    fn fold(&self) {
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

    fn has_unflushed_data(&self) -> bool {
        let any_shard_dirty = self.shards.iter().any(|shard| {
            shard
                .0
                .lock()
                .iter()
                .any(|slot| slot.epoch != EMPTY_EPOCH && slot.dirty)
        });
        any_shard_dirty || self.history.lock().persist_dirty
    }

    fn mark_persist_dirty(&self) {
        self.history.lock().persist_dirty = true;
    }

    fn fill_snapshot(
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

    fn export(&self, now: u64) -> GlobalExport {
        self.fold();
        let history = self.history.lock();
        Self::export_from_history(&history, now)
    }

    fn take_export_if_dirty(&self, now: u64) -> Option<GlobalExport> {
        self.fold();
        let mut history = self.history.lock();
        if !history.persist_dirty {
            return None;
        }
        history.persist_dirty = false;
        Some(Self::export_from_history(&history, now))
    }

    fn import(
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

    fn memory_bytes(&self) -> usize {
        let history_heap = self.history.lock().heap_bytes();
        size_of::<Self>()
            + std::mem::size_of_val(self.shards.as_ref())
            + history_heap
    }
}

struct EntityCollector {
    shards: Box<[EntityHotShard]>,
    history: Mutex<TierHistory<EntityHistBucket>>,
    last_seen: AtomicU64,
}

impl EntityCollector {
    fn new(now: u64) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| EntityHotShard::default()).collect(),
            history: Mutex::new(TierHistory::new()),
            last_seen: AtomicU64::new(now),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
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

    fn fold(&self) {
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

    fn snapshot_entity(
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

    fn snapshot_upstream(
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

    fn export(&self, now: u64) -> Option<PersistedEntityState> {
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

    fn import(&self, state: &PersistedEntityState, now: u64) {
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

    fn is_stale(&self, cutoff_secs: u64) -> bool {
        self.last_seen.load(Ordering::Relaxed) < cutoff_secs
    }

    fn memory_bytes(&self) -> usize {
        let history_heap = self.history.lock().heap_bytes();
        size_of::<Self>()
            + std::mem::size_of_val(self.shards.as_ref())
            + history_heap
    }
}

struct EntityMap {
    map: ArcSwap<AHashMap<Arc<str>, Arc<EntityCollector>>>,
    tracked_cap: Option<usize>,
}

impl EntityMap {
    fn new(tracked_cap: Option<usize>) -> Self {
        Self {
            map: ArcSwap::from_pointee(AHashMap::new()),
            tracked_cap,
        }
    }

    fn clear(&self) {
        self.map.store(Arc::new(AHashMap::new()));
    }

    fn with_key(&self, key: &str, now: u64, f: impl FnOnce(&EntityCollector)) {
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

    fn collect_entities(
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

    fn collect_upstreams(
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

    fn export(&self, now: u64) -> BTreeMap<String, PersistedEntityState> {
        self.prune_stale(now.saturating_sub(SEVEN_DAYS_SECS));
        let mut out = BTreeMap::new();
        for (name, ring) in self.map.load().iter() {
            if let Some(state) = ring.export(now) {
                out.insert(name.to_string(), state);
            }
        }
        out
    }

    fn import(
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

    fn memory_bytes(&self) -> usize {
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

fn average(sum: u64, count: u64) -> u64 {
    sum.checked_div(count).unwrap_or_default()
}

/// Upper bound of the histogram bucket containing `percent`th percentile,
/// capped by `max` (`max` when falling into the unbounded overflow slot).
fn percentile(histogram: &[u64], percent: u64, max: u64) -> u64 {
    let total: u64 = histogram.iter().sum();
    if total == 0 {
        return 0;
    }
    let rank = (total * percent).div_ceil(100);
    let mut seen = 0;
    for (index, count) in histogram.iter().enumerate() {
        seen += count;
        if seen >= rank {
            return LATENCY_BOUNDS
                .get(index)
                .map_or(max, |bound| (*bound).min(max));
        }
    }
    max
}

struct Request<'a> {
    status: Option<u16>,
    latency: Option<u64>,
    host: Option<&'a str>,
    location: &'a str,
    rx_bytes: u64,
    tx_bytes: u64,
    upstream: Option<(&'a str, UpstreamRequest)>,
    fallback_from: Option<&'a str>,
    llm_prompt_tokens: u64,
    llm_completion_tokens: u64,
    is_error: bool,
    ua_category: UaCategory,
    path: &'a str,
    client_ip: Option<&'a str>,
    referer: Cow<'a, str>,
    country: Option<&'a str>,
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

struct UpstreamRequest {
    error: bool,
    latency: Option<u64>,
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

/// Aggregated Layer 4 stream connection and byte counts for one stream listener.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamTrafficSummary {
    pub active_connections: i64,
    pub connections_total: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// Per-host or per-location traffic series over the requested [`TrafficWindow`].
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct EntityTraffic {
    pub requests: Vec<u64>,
    pub status_4xx: Vec<u64>,
    pub status_5xx: Vec<u64>,
    pub rx_bytes: Vec<u64>,
    pub tx_bytes: Vec<u64>,
    pub latency_count: Vec<u64>,
    pub latency_avg: Vec<u64>,
    pub latency_max: Vec<u64>,
}

impl EntityTraffic {
    fn push_empty(&mut self) {
        for values in [
            &mut self.requests,
            &mut self.status_4xx,
            &mut self.status_5xx,
            &mut self.rx_bytes,
            &mut self.tx_bytes,
            &mut self.latency_count,
            &mut self.latency_avg,
            &mut self.latency_max,
        ] {
            values.push(0);
        }
    }
}

/// Multi-window traffic analytics snapshot returned by `/api/traffic` and MCP.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub enabled: bool,
    pub window: String,
    pub control_panel: bool,
    pub persistence_enabled: bool,
    pub persisted_path: Option<String>,
    pub memory_bytes: usize,
    pub interval: u64,
    /// Start of each bucket in seconds since the Unix epoch.
    pub time: Vec<u64>,
    pub requests: Vec<u64>,
    pub status_2xx: Vec<u64>,
    pub status_3xx: Vec<u64>,
    pub status_4xx: Vec<u64>,
    pub status_5xx: Vec<u64>,
    pub rx_bytes: Vec<u64>,
    pub tx_bytes: Vec<u64>,
    /// Requests included in latency statistics (excludes WebSocket upgrades).
    pub latency_count: Vec<u64>,
    pub latency_avg: Vec<u64>,
    pub latency_p95: Vec<u64>,
    pub latency_max: Vec<u64>,
    /// Prompt/input LLM tokens recorded in each bucket.
    pub llm_prompt_tokens: Vec<u64>,
    /// Completion/output LLM tokens recorded in each bucket.
    pub llm_completion_tokens: Vec<u64>,
    pub hosts: BTreeMap<String, EntityTraffic>,
    pub locations: BTreeMap<String, EntityTraffic>,
    pub upstreams: BTreeMap<String, UpstreamTraffic>,
    pub streams: BTreeMap<String, StreamTrafficSummary>,
    pub cache_memory_evictions: u64,
    #[serde(default)]
    pub top_client_ips: Vec<TopTrafficItem>,
    #[serde(default)]
    pub top_paths: Vec<TopTrafficItem>,
    #[serde(default)]
    pub top_ua_categories: Vec<TopTrafficItem>,
    // spellchecker:off
    #[serde(default)]
    pub top_referers: Vec<TopTrafficItem>,
    // spellchecker:on
    #[serde(default)]
    pub top_countries: Vec<TopTrafficItem>,
    #[serde(default)]
    pub bot_requests: u64,
    #[serde(default)]
    pub bot_ratio: f64,
}

impl TrafficSnapshot {
    fn push_empty(&mut self) {
        for values in [
            &mut self.requests,
            &mut self.status_2xx,
            &mut self.status_3xx,
            &mut self.status_4xx,
            &mut self.status_5xx,
            &mut self.rx_bytes,
            &mut self.tx_bytes,
            &mut self.latency_count,
            &mut self.latency_avg,
            &mut self.latency_p95,
            &mut self.latency_max,
            &mut self.llm_prompt_tokens,
            &mut self.llm_completion_tokens,
        ] {
            values.push(0);
        }
    }
}

/// Per-upstream traffic series over the requested [`TrafficWindow`].
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct UpstreamTraffic {
    pub requests: Vec<u64>,
    pub errors: Vec<u64>,
    pub rx_bytes: Vec<u64>,
    pub tx_bytes: Vec<u64>,
    pub latency_count: Vec<u64>,
    pub latency_avg: Vec<u64>,
    pub latency_max: Vec<u64>,
    pub llm_prompt_tokens: Vec<u64>,
    pub llm_completion_tokens: Vec<u64>,
}

impl UpstreamTraffic {
    fn push_empty(&mut self) {
        for values in [
            &mut self.requests,
            &mut self.errors,
            &mut self.rx_bytes,
            &mut self.tx_bytes,
            &mut self.latency_count,
            &mut self.latency_avg,
            &mut self.latency_max,
            &mut self.llm_prompt_tokens,
            &mut self.llm_completion_tokens,
        ] {
            values.push(0);
        }
    }
}

/// Sparse serializable bucket for one global tier.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedGlobalBucket {
    pub epoch: u64,
    pub requests: u64,
    #[serde(default)]
    pub status: [u64; 4],
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub latency_count: u64,
    #[serde(default)]
    pub latency_sum: u64,
    #[serde(default)]
    pub latency_max: u64,
    #[serde(default)]
    pub histogram: [u64; HIST_LEN],
    #[serde(default)]
    pub llm_prompt_tokens: u64,
    #[serde(default)]
    pub llm_completion_tokens: u64,
}

/// Sparse serializable bucket for one host, location, or upstream tier.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedEntityBucket {
    pub epoch: u64,
    pub requests: u64,
    #[serde(default)]
    pub err_a: u64,
    #[serde(default)]
    pub err_b: u64,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub latency_count: u64,
    #[serde(default)]
    pub latency_sum: u64,
    #[serde(default)]
    pub latency_max: u64,
    #[serde(default)]
    pub llm_prompt_tokens: u64,
    #[serde(default)]
    pub llm_completion_tokens: u64,
}

/// Persisted 4-tier state of a single entity.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedEntityState {
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub tiers: [Vec<PersistedEntityBucket>; TIER_COUNT],
}

/// On-disk multi-window traffic snapshot persisted across restarts.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficPersistedState {
    pub version: u32,
    pub saved_at: u64,
    #[serde(default)]
    pub global: [Vec<PersistedGlobalBucket>; TIER_COUNT],
    #[serde(default)]
    pub hosts: BTreeMap<String, PersistedEntityState>,
    #[serde(default)]
    pub locations: BTreeMap<String, PersistedEntityState>,
    #[serde(default)]
    pub upstreams: BTreeMap<String, PersistedEntityState>,
    #[serde(default)]
    pub top_client_ips: [Vec<PersistedTopNBucket>; TIER_COUNT],
    #[serde(default)]
    pub top_paths: [Vec<PersistedTopNBucket>; TIER_COUNT],
    #[serde(default)]
    pub top_ua_categories: [Vec<PersistedTopNBucket>; TIER_COUNT],
    // spellchecker:off
    #[serde(default)]
    pub top_referers: [Vec<PersistedTopNBucket>; TIER_COUNT],
    // spellchecker:on
    #[serde(default)]
    pub top_countries: [Vec<PersistedTopNBucket>; TIER_COUNT],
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::top_n::MAX_TOP_N_ITEMS;
    use pretty_assertions::assert_eq;

    fn request(status: u16, latency: u64) -> Request<'static> {
        Request {
            status: Some(status),
            latency: Some(latency),
            host: Some("app.example.com"),
            location: "web",
            is_error: status >= 500,
            ..Default::default()
        }
    }

    fn to_upstream(
        name: &str,
        error: bool,
        latency: Option<u64>,
    ) -> Request<'_> {
        Request {
            status: Some(if error { 502 } else { 200 }),
            latency,
            host: Some("api.example.com"),
            location: "api_loc",
            upstream: Some((name, UpstreamRequest { error, latency })),
            is_error: error,
            ..Default::default()
        }
    }

    #[test]
    fn test_traffic_window_parse_and_specs() {
        assert_eq!(
            Some(TrafficWindow::FifteenMinutes),
            TrafficWindow::parse(None)
        );
        assert_eq!(
            Some(TrafficWindow::FifteenMinutes),
            TrafficWindow::parse(Some(""))
        );
        assert_eq!(
            Some(TrafficWindow::FifteenMinutes),
            TrafficWindow::parse(Some("15m"))
        );
        assert_eq!(
            Some(TrafficWindow::OneHour),
            TrafficWindow::parse(Some(" 1h "))
        );
        assert_eq!(
            Some(TrafficWindow::TwentyFourHours),
            TrafficWindow::parse(Some("24h"))
        );
        assert_eq!(
            Some(TrafficWindow::SevenDays),
            TrafficWindow::parse(Some("7d"))
        );
        assert_eq!(None, TrafficWindow::parse(Some("30d")));
        assert_eq!(10, TrafficWindow::FifteenMinutes.interval());
        assert_eq!(90, TrafficWindow::FifteenMinutes.buckets());
        assert_eq!(60, TrafficWindow::OneHour.interval());
        assert_eq!(60, TrafficWindow::OneHour.buckets());
        assert_eq!(600, TrafficWindow::TwentyFourHours.interval());
        assert_eq!(144, TrafficWindow::TwentyFourHours.buckets());
        assert_eq!(3600, TrafficWindow::SevenDays.interval());
        assert_eq!(168, TrafficWindow::SevenDays.buckets());
    }

    #[test]
    fn test_traffic_buckets() {
        let traffic = Traffic::new();
        // ten seconds a bucket: 1000 and 1009 are one, 1010 the next
        let now = 1_000_000;
        traffic.record(now, &request(200, 20));
        traffic.record(now + 9, &request(404, 40));
        traffic.record(now + 9, &request(503, 3_000));
        traffic.record(now + 10, &request(301, 1));
        // a client that went away
        traffic.record(
            now + 10,
            &Request {
                status: None,
                latency: Some(7),
                ..Default::default()
            },
        );
        // a WebSocket of an hour: counted, its time not
        traffic.record(
            now + 10,
            &Request {
                status: Some(101),
                ..Default::default()
            },
        );

        let snapshot = traffic.snapshot(now + 10);
        assert_eq!(10, snapshot.interval);
        assert_eq!("15m", snapshot.window);
        assert_eq!(true, snapshot.enabled);
        assert_eq!(90, snapshot.time.len());
        assert_eq!(now + 10, *snapshot.time.last().unwrap());
        assert_eq!(now, snapshot.time[88]);
        let last_two = |values: &Vec<u64>| values[88..].to_vec();
        assert_eq!(vec![3, 3], last_two(&snapshot.requests));
        assert_eq!(vec![3, 2], last_two(&snapshot.latency_count));
        assert_eq!(vec![1, 0], last_two(&snapshot.status_2xx));
        assert_eq!(vec![0, 1], last_two(&snapshot.status_3xx));
        assert_eq!(vec![1, 0], last_two(&snapshot.status_4xx));
        assert_eq!(vec![1, 0], last_two(&snapshot.status_5xx));
        assert_eq!(vec![1020, 4], last_two(&snapshot.latency_avg));
        assert_eq!(vec![3000, 7], last_two(&snapshot.latency_max));
        // the third of three: in the part up to 5000, held to the max
        assert_eq!(vec![3000, 7], last_two(&snapshot.latency_p95));
        // nothing before
        assert_eq!(0, snapshot.requests[..88].iter().sum::<u64>());

        // Fifteen minutes on, the bucket of `now` is another's: started
        // anew, and not read as that one any more. The one of `now + 10`
        // is the oldest of the window.
        let later = now + 900;
        traffic.record(later, &request(200, 5));
        let snapshot = traffic.snapshot(later);
        assert_eq!(vec![0, 1], last_two(&snapshot.requests));
        assert_eq!(3, snapshot.requests[0]);
        assert_eq!(4, snapshot.requests.iter().sum::<u64>());

        // A clock that has not run fifteen minutes: the buckets there are.
        let snapshot = Traffic::new().snapshot(25);
        assert_eq!(vec![0, 10, 20], snapshot.time);
        assert_eq!(3, snapshot.latency_p95.len());
    }

    #[test]
    fn test_traffic_upstreams() {
        let traffic = Traffic::new();
        let now = 2_000_000;
        traffic.record(now, &to_upstream("api", false, Some(30)));
        traffic.record(now, &to_upstream("api", true, None));
        traffic.record(now, &to_upstream("standby", false, Some(10)));
        // a request no upstream had a part in
        traffic.record(now, &request(200, 1));
        // one `down` could not take, which went to `standby`: an error of
        // `down` as well
        let mut rescued = to_upstream("standby", false, Some(10));
        rescued.fallback_from = Some("down");
        traffic.record(now, &rescued);
        let snapshot = traffic.snapshot(now);
        assert_eq!(5, *snapshot.requests.last().unwrap());
        assert_eq!(
            vec!["api", "down", "standby"],
            snapshot.upstreams.keys().collect::<Vec<_>>()
        );
        let down = &snapshot.upstreams["down"];
        assert_eq!(1, *down.requests.last().unwrap());
        assert_eq!(1, *down.errors.last().unwrap());
        assert_eq!(0, *down.latency_count.last().unwrap());
        assert_eq!(2, *snapshot.upstreams["standby"].requests.last().unwrap());
        let api = &snapshot.upstreams["api"];
        assert_eq!(90, api.requests.len());
        assert_eq!(2, *api.requests.last().unwrap());
        assert_eq!(1, *api.errors.last().unwrap());
        // the latency of the request that had one, not over both
        assert_eq!(1, *api.latency_count.last().unwrap());
        assert_eq!(30, *api.latency_avg.last().unwrap());
        assert_eq!(30, *api.latency_max.last().unwrap());

        // Fifteen minutes later, 15m omits idle upstreams while 1h still keeps them.
        let later = now + 900;
        traffic.record(later, &to_upstream("api", false, Some(1)));
        let snapshot_15m = traffic.snapshot(later);
        assert_eq!(
            vec!["api"],
            snapshot_15m.upstreams.keys().collect::<Vec<_>>()
        );
        let snapshot_1h = traffic.snapshot_for(later, TrafficWindow::OneHour);
        assert_eq!(
            vec!["api", "down", "standby"],
            snapshot_1h.upstreams.keys().collect::<Vec<_>>()
        );

        // After 7 days of inactivity, stale upstreams are evicted from memory.
        let after_7d = now + SEVEN_DAYS_SECS + 3_600;
        traffic.record(after_7d, &to_upstream("api", false, Some(1)));
        let snapshot_7d =
            traffic.snapshot_for(after_7d, TrafficWindow::SevenDays);
        assert_eq!(
            vec!["api"],
            snapshot_7d.upstreams.keys().collect::<Vec<_>>()
        );
        assert_eq!(1, traffic.upstreams.map.load().len());
    }

    #[test]
    fn test_multi_window_rollup_and_large_time_jumps() {
        let traffic = Traffic::new();
        // Start aligned cleanly on a 1h boundary.
        let t0 = 3_600 * 1_000;
        for step in [0, 30, 120, 600, 1_800] {
            let mut req = to_upstream("core", step == 600, Some(20 + step));
            req.rx_bytes = 100;
            req.tx_bytes = 500;
            traffic.record(t0 + step, &req);
        }
        // Jump > 2 hours so all hot slots wrap without intermediate snapshots.
        let t_end = t0 + 7_200;
        let mut last_req = to_upstream("core", false, Some(40));
        last_req.rx_bytes = 50;
        last_req.tx_bytes = 250;
        traffic.record(t_end, &last_req);

        let s_1h = traffic.snapshot_for(t_end, TrafficWindow::OneHour);
        assert_eq!(60, s_1h.time.len());
        assert_eq!(60, s_1h.interval);
        assert_eq!(1, s_1h.requests.iter().sum::<u64>());

        let s_24h = traffic.snapshot_for(t_end, TrafficWindow::TwentyFourHours);
        assert_eq!(144, s_24h.time.len());
        assert_eq!(600, s_24h.interval);
        assert_eq!(6, s_24h.requests.iter().sum::<u64>());
        assert_eq!(550, s_24h.rx_bytes.iter().sum::<u64>());
        assert_eq!(2_750, s_24h.tx_bytes.iter().sum::<u64>());
        assert_eq!(1, s_24h.status_5xx.iter().sum::<u64>());
        assert_eq!(5, s_24h.status_2xx.iter().sum::<u64>());
        assert_eq!(1_820, s_24h.latency_max.iter().copied().max().unwrap());

        let s_7d = traffic.snapshot_for(t_end, TrafficWindow::SevenDays);
        assert_eq!(168, s_7d.time.len());
        assert_eq!(3_600, s_7d.interval);
        assert_eq!(6, s_7d.requests.iter().sum::<u64>());
        assert_eq!(6, s_7d.locations["api_loc"].requests.iter().sum::<u64>());
        assert_eq!(6, s_7d.upstreams["core"].requests.iter().sum::<u64>());
    }

    #[test]
    fn test_host_normalization_and_cardinality_cap() {
        assert_eq!(
            "example.com",
            normalize_host("  Example.COM:8443. ").as_ref()
        );
        assert_eq!("example.com", normalize_host("example.com.:443").as_ref());
        assert_eq!(
            "[2001:db8::1]",
            normalize_host("[2001:DB8::1]:8080").as_ref()
        );
        assert_eq!("2001:db8::1", normalize_host("2001:DB8::1").as_ref());

        let traffic = Traffic::new();
        let now = 5_000_000;

        // Unmatched requests never create per-host entries regardless of Host header.
        for i in 0..10 {
            let mut unmatched = request(404, 2);
            unmatched.location = "";
            let host = format!("scanner-{i}.evil.test");
            unmatched.host = Some(&host);
            traffic.record(now, &unmatched);
        }

        // Fill up all 64 matched host slots, plus extra hosts spilling into (other).
        for i in 0..70 {
            let mut matched = request(200, 10);
            let host = format!("Host-{i:02}.Example.COM:8080.");
            matched.host = Some(&host);
            matched.rx_bytes = 10;
            matched.tx_bytes = 20;
            traffic.record(now, &matched);
        }

        let snap = traffic.snapshot(now);
        assert_eq!(Some(&10), snap.hosts[UNMATCHED_KEY].requests.last());
        assert_eq!(Some(&10), snap.locations[UNMATCHED_KEY].requests.last());
        assert_eq!(Some(&6), snap.hosts[OTHER_KEY].requests.last());
        assert_eq!(Some(&1), snap.hosts["host-00.example.com"].requests.last());
        let non_reserved_count = snap
            .hosts
            .keys()
            .filter(|k| !is_reserved_host_key(k))
            .count();
        assert_eq!(MAX_TRACKED_HOSTS, non_reserved_count);

        // Verify per-entity memory stays well under 80 KiB.
        let one_entity = EntityCollector::new(now);
        assert!(
            one_entity.memory_bytes() <= 80 * 1024,
            "unexpected entity size: {}",
            one_entity.memory_bytes()
        );
    }

    #[test]
    fn test_enable_disable_clear_and_persistence_round_trip() {
        let traffic = Traffic::new();
        let now = 6_000_000;
        let mut req = to_upstream("up1", false, Some(15));
        req.rx_bytes = 256;
        req.tx_bytes = 1024;
        req.llm_prompt_tokens = 80;
        req.llm_completion_tokens = 20;
        traffic.record(now, &req);

        assert!(traffic.memory_bytes() > 0);
        let exported = traffic.export_persisted_state_at(now);
        assert_eq!(1, exported.version);
        assert_eq!(1, exported.global[0].len());
        assert_eq!(1, exported.hosts["api.example.com"].tiers[3].len());

        // Clear zeroes counters & resets maps.
        traffic.clear();
        let cleared = traffic.snapshot(now);
        assert_eq!(0, cleared.requests.iter().sum::<u64>());
        assert_eq!(true, cleared.hosts.is_empty());
        assert_eq!(true, cleared.locations.is_empty());
        assert_eq!(true, cleared.upstreams.is_empty());

        // Disabling releases memory and ignores incoming traffic.
        traffic.set_enabled(false);
        assert_eq!(0, traffic.memory_bytes());
        traffic.record(now, &req);
        let disabled_snap = traffic.snapshot(now);
        assert_eq!(false, disabled_snap.enabled);
        assert_eq!(0, disabled_snap.memory_bytes);
        assert_eq!(true, disabled_snap.requests.is_empty());

        // Re-enabling + importing restores all 4 tiers (dropping stale buckets).
        traffic.set_enabled(true);
        assert!(traffic.memory_bytes() > 0);
        traffic.import_persisted_state_at(&exported, now + 3_600);
        // 15m (now + 3600) dropped expired `now`, while 24h & 7d kept it!
        assert_eq!(
            0,
            traffic.snapshot(now + 3_600).requests.iter().sum::<u64>()
        );
        let restored_7d =
            traffic.snapshot_for(now + 3_600, TrafficWindow::SevenDays);
        assert_eq!(1, restored_7d.requests.iter().sum::<u64>());
        assert_eq!(256, restored_7d.rx_bytes.iter().sum::<u64>());
        assert_eq!(1024, restored_7d.tx_bytes.iter().sum::<u64>());
        assert_eq!(
            80,
            restored_7d.upstreams["up1"]
                .llm_prompt_tokens
                .iter()
                .sum::<u64>()
        );
        assert_eq!(
            1,
            restored_7d.hosts["api.example.com"]
                .requests
                .iter()
                .sum::<u64>()
        );
    }

    #[test]
    fn test_request_of_ctx() {
        let mut ctx = Ctx::default();
        ctx.state.status = Some(pingora::http::StatusCode::OK);
        ctx.state.payload_size = 512;
        let request =
            Request::of(&ctx, Some("Site.Example.Com:443"), 2048, None);
        assert_eq!(Some(200), request.status);
        assert_eq!(512, request.rx_bytes);
        assert_eq!(2048, request.tx_bytes);
        // answered without an upstream
        assert_eq!(true, request.upstream.is_none());
        ctx.upstream.name = "api".into();
        assert_eq!(true, Request::of(&ctx, None, 0, None).upstream.is_none());
        // on its way to one that had no backend for it: an error of it
        ctx.state.proxying = true;
        let (name, upstream) =
            Request::of(&ctx, None, 0, None).upstream.unwrap();
        assert_eq!("api", name);
        assert_eq!(true, upstream.error);
        assert_eq!(None, upstream.latency);
        // unless the client went away before it answered
        let gone = pingora::Error::new(pingora::ErrorType::ConnectionClosed)
            .into_down();
        assert_eq!(
            false,
            Request::of(&ctx, None, 0, Some(&gone))
                .upstream
                .unwrap()
                .1
                .error
        );
        let failed = pingora::Error::new_up(pingora::ErrorType::ConnectRefused);
        assert_eq!(
            true,
            Request::of(&ctx, None, 0, Some(&failed))
                .upstream
                .unwrap()
                .1
                .error
        );
        ctx.upstream.status = Some(pingora::http::StatusCode::NO_CONTENT);
        assert_eq!(
            false,
            Request::of(&ctx, None, 0, None).upstream.unwrap().1.error
        );
        // an upgraded connection: no latency
        ctx.state.status = Some(pingora::http::StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(None, Request::of(&ctx, None, 0, None).latency);
    }

    #[test]
    fn test_percentile() {
        let mut histogram = vec![0; LATENCY_BOUNDS.len() + 1];
        assert_eq!(0, percentile(&histogram, 95, 0));
        // 95 of 100 within 10ms, the rest up to 100ms
        histogram[1] = 95;
        histogram[4] = 5;
        assert_eq!(10, percentile(&histogram, 95, 80));
        histogram[1] = 94;
        histogram[4] = 6;
        assert_eq!(80, percentile(&histogram, 95, 80));
        // above the last bound: the max
        let mut histogram = vec![0; LATENCY_BOUNDS.len() + 1];
        histogram[LATENCY_BOUNDS.len()] = 1;
        assert_eq!(42_000, percentile(&histogram, 95, 42_000));
    }

    #[test]
    fn test_traffic_concurrent_shards() {
        let traffic = Arc::new(Traffic::new());
        let now = 3_000_000;
        let threads = 8usize;
        let per_thread = 50usize;
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let traffic = traffic.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..per_thread {
                    let is_err = (tid + i).is_multiple_of(10);
                    let latency = if is_err { 25 } else { 5 };
                    traffic.record(
                        now,
                        &Request {
                            status: Some(if is_err { 502 } else { 200 }),
                            latency: Some(latency),
                            host: Some("concurrent.example.com"),
                            location: "concurrent",
                            rx_bytes: 10,
                            tx_bytes: 20,
                            upstream: Some((
                                "api",
                                UpstreamRequest {
                                    error: is_err,
                                    latency: Some(latency),
                                },
                            )),
                            fallback_from: None,
                            llm_prompt_tokens: 0,
                            llm_completion_tokens: 0,
                            is_error: is_err,
                            ..Default::default()
                        },
                    );
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let snapshot = traffic.snapshot(now);
        let total = (threads * per_thread) as u64;
        assert_eq!(total, *snapshot.requests.last().unwrap());
        let errs = (0..threads)
            .flat_map(|tid| {
                (0..per_thread).map(move |i| (tid + i).is_multiple_of(10))
            })
            .filter(|err| *err)
            .count() as u64;
        assert_eq!(total - errs, *snapshot.status_2xx.last().unwrap());
        assert_eq!(errs, *snapshot.status_5xx.last().unwrap());
        assert_eq!(25, *snapshot.latency_max.last().unwrap());
        let expected_sum = errs * 25 + (total - errs) * 5;
        assert_eq!(expected_sum / total, *snapshot.latency_avg.last().unwrap());
        assert_eq!(25, *snapshot.latency_p95.last().unwrap());
        assert_eq!(total * 10, *snapshot.rx_bytes.last().unwrap());
        assert_eq!(total * 20, *snapshot.tx_bytes.last().unwrap());

        let api = &snapshot.upstreams["api"];
        assert_eq!(total, *api.requests.last().unwrap());
        assert_eq!(errs, *api.errors.last().unwrap());
        assert_eq!(25, *api.latency_max.last().unwrap());
    }

    #[test]
    fn test_traffic_concurrent_fold_no_tearing_above_16_threads() {
        assert_eq!(128, std::mem::align_of::<GlobalHotShard>());
        assert_eq!(128, std::mem::align_of::<EntityHotShard>());

        let traffic = Arc::new(Traffic::new());
        let base_now = 5_000_000;
        let writer_threads = 24usize;
        let per_thread = 120usize;
        let stop_fold = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(std::sync::Barrier::new(writer_threads + 2));

        let fold_traffic = traffic.clone();
        let fold_stop = stop_fold.clone();
        let fold_barrier = barrier.clone();
        let folder = std::thread::spawn(move || {
            fold_barrier.wait();
            while !fold_stop.load(Ordering::Acquire) {
                let snap = fold_traffic.snapshot(base_now + 90);
                // Mutually atomic shard fold: totals across fields must never tear.
                for idx in 0..snap.requests.len() {
                    let reqs = snap.requests[idx];
                    let classes = snap.status_2xx[idx] + snap.status_5xx[idx];
                    assert_eq!(reqs, classes);
                    assert_eq!(reqs * 10, snap.rx_bytes[idx]);
                    assert_eq!(reqs * 20, snap.tx_bytes[idx]);
                    assert_eq!(reqs, snap.latency_count[idx]);
                    assert_eq!(reqs * 15, snap.llm_prompt_tokens[idx]);
                    assert_eq!(reqs * 5, snap.llm_completion_tokens[idx]);
                }
            }
        });

        let mut handles = Vec::with_capacity(writer_threads);
        for tid in 0..writer_threads {
            let t = traffic.clone();
            let b = barrier.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                for i in 0..per_thread {
                    // Alternate epochs 90s apart (> HOT_SLOTS * 10s) to force
                    // concurrent slot evictions across >16 worker threads.
                    let epoch_offset = if i % 2 == 0 { 0 } else { 90 };
                    let is_err = (tid + i).is_multiple_of(8);
                    let latency = if is_err { 30 } else { 10 };
                    t.record(
                        base_now + epoch_offset,
                        &Request {
                            status: Some(if is_err { 502 } else { 200 }),
                            latency: Some(latency),
                            host: Some("shards.example.com"),
                            location: "shards_loc",
                            rx_bytes: 10,
                            tx_bytes: 20,
                            upstream: Some((
                                "shards_up",
                                UpstreamRequest {
                                    error: is_err,
                                    latency: Some(latency),
                                },
                            )),
                            fallback_from: None,
                            llm_prompt_tokens: 15,
                            llm_completion_tokens: 5,
                            is_error: is_err,
                            ..Default::default()
                        },
                    );
                }
            }));
        }

        barrier.wait();
        for handle in handles {
            handle.join().unwrap();
        }
        stop_fold.store(true, Ordering::Release);
        folder.join().unwrap();

        let snap = traffic.snapshot(base_now + 90);
        let half = ((writer_threads * per_thread) / 2) as u64;
        assert_eq!(half * 2, snap.requests.iter().sum::<u64>());
        assert_eq!(half * 2 * 10, snap.rx_bytes.iter().sum::<u64>());
        assert_eq!(half * 2 * 20, snap.tx_bytes.iter().sum::<u64>());
        assert_eq!(half * 2 * 15, snap.llm_prompt_tokens.iter().sum::<u64>());
        assert_eq!(
            half * 2 * 5,
            snap.llm_completion_tokens.iter().sum::<u64>()
        );
        // Bucket `base_now` (index len - 10) and `base_now + 90` (index len - 1).
        let n = snap.requests.len();
        assert_eq!(half, snap.requests[n - 10]);
        assert_eq!(half, snap.requests[n - 1]);
        assert_eq!(
            half * 2,
            snap.status_2xx.iter().sum::<u64>()
                + snap.status_5xx.iter().sum::<u64>()
        );
        assert_eq!(
            half * 2,
            snap.top_ua_categories
                .iter()
                .map(|c| c.requests)
                .sum::<u64>()
        );

        let up = &snap.upstreams["shards_up"];
        assert_eq!(half * 2, up.requests.iter().sum::<u64>());
        assert_eq!(
            snap.status_5xx.iter().sum::<u64>(),
            up.errors.iter().sum::<u64>()
        );
        assert_eq!(half * 2 * 15, up.llm_prompt_tokens.iter().sum::<u64>());
        assert_eq!(half * 2 * 5, up.llm_completion_tokens.iter().sum::<u64>());
    }

    #[test]
    fn test_traffic_snapshot_includes_streams_and_cache_evictions() {
        let traffic = Traffic::new();
        let stream_snap = super::super::StreamMetricsSnapshot {
            active: vec![("tls_mux".to_string(), 3), ("idle".to_string(), 0)],
            connections: vec![
                (
                    (
                        "tls_mux".to_string(),
                        "up_a".to_string(),
                        "ok".to_string(),
                    ),
                    4,
                ),
                (
                    (
                        "tls_mux".to_string(),
                        "up_b".to_string(),
                        "err".to_string(),
                    ),
                    2,
                ),
            ],
            bytes: vec![
                (("tls_mux".to_string(), "tx"), 1024),
                (("tls_mux".to_string(), "rx"), 2048),
            ],
            ..Default::default()
        };
        let snapshot = traffic.snapshot_with(
            1_000_000,
            TrafficWindow::FifteenMinutes,
            stream_snap,
            42,
        );
        assert_eq!(42, snapshot.cache_memory_evictions);
        assert_eq!(
            Some(&StreamTrafficSummary {
                active_connections: 3,
                connections_total: 6,
                tx_bytes: 1024,
                rx_bytes: 2048,
            }),
            snapshot.streams.get("tls_mux")
        );
        assert_eq!(
            Some(&StreamTrafficSummary {
                active_connections: 0,
                connections_total: 0,
                tx_bytes: 0,
                rx_bytes: 0,
            }),
            snapshot.streams.get("idle")
        );

        let stream_name = format!("traffic-stream-{}", std::process::id());
        super::super::stream_connection_open(&stream_name);
        super::super::stream_connection_close(
            &stream_name,
            "up",
            "ok",
            100,
            200,
        );
        let live = traffic_snapshot();
        assert_eq!(
            Some(&StreamTrafficSummary {
                active_connections: 0,
                connections_total: 1,
                tx_bytes: 100,
                rx_bytes: 200,
            }),
            live.streams.get(&stream_name)
        );
        assert_eq!(
            pingap_cache::memory_cache_evictions(),
            live.cache_memory_evictions
        );
    }

    #[test]
    fn test_average_percentile_empty_and_fallback_from_recording() {
        assert_eq!(0, average(0, 0));
        assert_eq!(0, average(5, 0));
        assert_eq!(3, average(10, 3));
        assert_eq!(0, percentile(&[], 95, 100));

        let mut ctx = Ctx::default();
        ctx.upstream.name = "primary-up".into();
        ctx.upstream.fallback_from = Some("backup-src".into());
        ctx.state.status = Some(pingora::http::StatusCode::OK);
        // fallback_from is ignored unless proxying is true.
        assert_eq!(
            true,
            Request::of(&ctx, None, 0, None).fallback_from.is_none()
        );

        ctx.state.proxying = true;
        ctx.upstream.status = Some(pingora::http::StatusCode::OK);
        let req = Request::of(&ctx, None, 0, None);
        assert_eq!(Some("backup-src"), req.fallback_from);

        let before = traffic_snapshot().requests.iter().copied().sum::<u64>();
        record_traffic(&ctx, None);
        let after = traffic_snapshot().requests.iter().copied().sum::<u64>();
        assert_eq!(true, after > before);
    }

    #[test]
    fn test_traffic_records_llm_tokens() {
        let traffic = Traffic::new();
        let now = 4_000_000;
        let mut ctx = Ctx::default();
        ctx.state.proxying = true;
        ctx.state.status = Some(pingora::http::StatusCode::OK);
        ctx.upstream.name = "openai".into();
        ctx.upstream.location = "llm".into();
        ctx.upstream.status = Some(pingora::http::StatusCode::OK);
        ctx.features.get_or_insert_default().llm_usage =
            Some(pingap_core::LlmTokenUsage {
                prompt_tokens: Some(120),
                completion_tokens: Some(30),
                total_tokens: Some(150),
            });

        let req1 = Request::of(&ctx, Some("ai.example.com"), 0, None);
        traffic.record(now, &req1);

        let mut ctx2 = Ctx::default();
        ctx2.state.proxying = true;
        ctx2.state.status = Some(pingora::http::StatusCode::OK);
        ctx2.upstream.name = "openai".into();
        ctx2.upstream.location = "llm".into();
        ctx2.upstream.fallback_from = Some("openai_primary".into());
        ctx2.upstream.status = Some(pingora::http::StatusCode::OK);
        ctx2.features.get_or_insert_default().llm_usage =
            Some(pingap_core::LlmTokenUsage {
                prompt_tokens: Some(40),
                completion_tokens: Some(10),
                total_tokens: Some(50),
            });
        traffic
            .record(now, &Request::of(&ctx2, Some("ai.example.com"), 0, None));

        let snap = traffic.snapshot(now);
        assert_eq!(Some(&160), snap.llm_prompt_tokens.last());
        assert_eq!(Some(&40), snap.llm_completion_tokens.last());

        let openai = &snap.upstreams["openai"];
        assert_eq!(Some(&160), openai.llm_prompt_tokens.last());
        assert_eq!(Some(&40), openai.llm_completion_tokens.last());

        // Fallback source upstream records error count, not winning LLM tokens.
        let primary = &snap.upstreams["openai_primary"];
        assert_eq!(Some(&0), primary.llm_prompt_tokens.last());
        assert_eq!(Some(&0), primary.llm_completion_tokens.last());

        // Bucket reset after 15 minutes clears stale token counts.
        let later = now + 900;
        traffic.record(later, &request(200, 1));
        let snap_later = traffic.snapshot(later);
        assert_eq!(Some(&0), snap_later.llm_prompt_tokens.last());
        assert_eq!(Some(&0), snap_later.llm_completion_tokens.last());
    }

    #[test]
    fn test_persist_dirty_tracking_across_snapshots_and_imports() {
        let traffic = Traffic::new();
        let now = 7_000_000;

        assert_eq!(false, traffic.is_persist_dirty());
        assert_eq!(
            true,
            traffic.take_persisted_state_if_dirty_at(now).is_none()
        );

        traffic.record(now, &to_upstream("up1", false, Some(15)));
        assert_eq!(true, traffic.is_persist_dirty());

        // UI polling folds shards into history without clearing persist dirty state.
        let ui_snap = traffic.snapshot_for(now, TrafficWindow::FifteenMinutes);
        assert_eq!(1, ui_snap.requests.iter().sum::<u64>());
        assert_eq!(true, traffic.is_persist_dirty());

        // Claiming dirty state exports data and resets persist_dirty to false.
        let claimed = traffic
            .take_persisted_state_if_dirty_at(now)
            .expect("dirty state should export");
        assert_eq!(false, traffic.is_persist_dirty());
        assert_eq!(
            true,
            traffic.take_persisted_state_if_dirty_at(now).is_none()
        );

        // Marking dirty restores pending flush status until claimed again.
        traffic.mark_persist_dirty();
        assert_eq!(true, traffic.is_persist_dirty());
        assert_eq!(
            true,
            traffic.take_persisted_state_if_dirty_at(now).is_some()
        );
        assert_eq!(false, traffic.is_persist_dirty());

        // 80s wrap slow path marks persist_dirty when evicting an occupied slot.
        traffic.record(now, &to_upstream("up1", false, Some(15)));
        assert_eq!(
            true,
            traffic.take_persisted_state_if_dirty_at(now).is_some()
        );
        assert_eq!(false, traffic.is_persist_dirty());
        traffic.record(now + 90, &to_upstream("up1", false, Some(15)));
        assert_eq!(true, traffic.is_persist_dirty());
        assert_eq!(
            true,
            traffic.take_persisted_state_if_dirty_at(now + 90).is_some()
        );
        assert_eq!(false, traffic.is_persist_dirty());

        // Importing an existing snapshot does not mark the fresh collector dirty.
        let restored = Traffic::new();
        restored.import_persisted_state_at(&claimed, now);
        assert_eq!(false, restored.is_persist_dirty());
        assert_eq!(
            true,
            restored.take_persisted_state_if_dirty_at(now).is_none()
        );
        assert_eq!(1, restored.snapshot(now).requests.iter().sum::<u64>());

        // Disabled collector never reports dirty.
        restored.set_enabled(false);
        restored.record(now, &to_upstream("up1", false, Some(15)));
        assert_eq!(false, restored.is_persist_dirty());
        assert_eq!(
            true,
            restored.take_persisted_state_if_dirty_at(now).is_none()
        );
    }

    #[test]
    #[ignore]
    fn test_bench_record_traffic_hot_path() {
        let traffic = Arc::new(Traffic::new());
        let now = 8_000_000;
        let make_ctx = || {
            let mut c = Ctx::default();
            c.state.status = Some(pingora::http::StatusCode::OK);
            c.state.proxying = true;
            c.state.payload_size = 512;
            c.upstream.location = "api".into();
            c.upstream.name = "backend".into();
            c.upstream.status = Some(pingora::http::StatusCode::OK);
            c
        };
        let ctx = make_ctx();

        // Warm entity map entries once.
        traffic.record(
            now,
            &Request::of(&ctx, Some("app.example.com"), 2048, None),
        );
        traffic.clear();
        traffic.record(
            now,
            &Request::of(&ctx, Some("app.example.com"), 2048, None),
        );

        let single_iters: u64 = 1_000_000;
        let start = std::time::Instant::now();
        for _ in 0..single_iters {
            let req = Request::of(
                std::hint::black_box(&ctx),
                std::hint::black_box(Some("app.example.com")),
                2048,
                None,
            );
            traffic.record(pingap_core::now_sec(), &req);
        }
        let elapsed_1t = start.elapsed();
        let ns_1t = elapsed_1t.as_nanos() as f64 / single_iters as f64;
        println!(
            "1-thread record hot path: {single_iters} ops in {:?} ({ns_1t:.2} ns/op)",
            elapsed_1t
        );

        let multi_traffic = Arc::new(Traffic::new());
        multi_traffic.record(
            pingap_core::now_sec(),
            &Request::of(&ctx, Some("app.example.com"), 2048, None),
        );
        let threads = 8usize;
        let per_thread: u64 = 500_000;
        let barrier = Arc::new(std::sync::Barrier::new(threads + 1));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let t = multi_traffic.clone();
            let b = barrier.clone();
            handles.push(std::thread::spawn(move || {
                let c = make_ctx();
                // Warm thread-local shard index before timed section.
                t.record(
                    pingap_core::now_sec(),
                    &Request::of(&c, Some("app.example.com"), 2048, None),
                );
                b.wait();
                for _ in 0..per_thread {
                    let req = Request::of(
                        std::hint::black_box(&c),
                        std::hint::black_box(Some("app.example.com")),
                        2048,
                        None,
                    );
                    t.record(pingap_core::now_sec(), &req);
                }
            }));
        }
        barrier.wait();
        let start_mt = std::time::Instant::now();
        for h in handles {
            h.join().unwrap();
        }
        let elapsed_mt = start_mt.elapsed();
        let total_ops = threads as u64 * per_thread;
        let ns_wall = elapsed_mt.as_nanos() as f64 / total_ops as f64;
        let ns_per_thread = elapsed_mt.as_nanos() as f64 / per_thread as f64;
        println!(
            "8-thread record hot path: {total_ops} total ops in {:?} ({ns_wall:.2} ns/op overall, {ns_per_thread:.2} ns/op per thread)",
            elapsed_mt
        );
        let snap = multi_traffic.snapshot_for(
            pingap_core::now_sec(),
            TrafficWindow::FifteenMinutes,
        );
        let expected = total_ops + (threads as u64) + 1;
        assert_eq!(expected, snap.requests.iter().sum::<u64>());
    }

    mod test_json {
        use serde::Deserialize;
        use serde::de::value::{
            Error as DeError, MapDeserializer, SeqDeserializer,
        };
        use serde::de::{Error as _, IntoDeserializer};

        #[derive(Clone)]
        enum JsonVal {
            Null,
            Bool(bool),
            U64(u64),
            F64(f64),
            Str(String),
            Arr(Vec<JsonVal>),
            Obj(Vec<(String, JsonVal)>),
        }

        impl<'de> IntoDeserializer<'de, DeError> for JsonVal {
            type Deserializer = Self;

            fn into_deserializer(self) -> Self::Deserializer {
                self
            }
        }

        impl<'de> serde::Deserializer<'de> for JsonVal {
            type Error = DeError;

            fn deserialize_any<V>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error>
            where
                V: serde::de::Visitor<'de>,
            {
                match self {
                    Self::Null => visitor.visit_unit(),
                    Self::Bool(v) => visitor.visit_bool(v),
                    Self::U64(v) => visitor.visit_u64(v),
                    Self::F64(v) => visitor.visit_f64(v),
                    Self::Str(v) => visitor.visit_string(v),
                    Self::Arr(v) => {
                        visitor.visit_seq(SeqDeserializer::new(v.into_iter()))
                    },
                    Self::Obj(v) => {
                        visitor.visit_map(MapDeserializer::new(v.into_iter()))
                    },
                }
            }

            fn deserialize_option<V>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error>
            where
                V: serde::de::Visitor<'de>,
            {
                match self {
                    Self::Null => visitor.visit_none(),
                    other => visitor.visit_some(other),
                }
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string
                bytes byte_buf unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }
        }

        struct Parser<'a> {
            bytes: &'a [u8],
            pos: usize,
        }

        impl<'a> Parser<'a> {
            fn skip_ws(&mut self) {
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos].is_ascii_whitespace()
                {
                    self.pos += 1;
                }
            }

            fn next_byte(&mut self) -> Option<u8> {
                self.skip_ws();
                self.bytes.get(self.pos).copied()
            }

            fn parse_str(&mut self) -> Result<String, DeError> {
                self.skip_ws();
                if self.bytes.get(self.pos) != Some(&b'"') {
                    return Err(DeError::custom("expected '\"'"));
                }
                self.pos += 1;
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'"'
                {
                    if self.bytes[self.pos] == b'\\' {
                        self.pos += 1;
                    }
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(DeError::custom)?;
                self.pos += 1;
                Ok(s.to_string())
            }

            fn parse_num(&mut self) -> Result<JsonVal, DeError> {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && (self.bytes[self.pos].is_ascii_digit()
                        || self.bytes[self.pos] == b'.')
                {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(DeError::custom)?;
                if s.contains('.') {
                    s.parse::<f64>().map(JsonVal::F64).map_err(DeError::custom)
                } else {
                    s.parse::<u64>().map(JsonVal::U64).map_err(DeError::custom)
                }
            }

            fn parse_array(&mut self) -> Result<JsonVal, DeError> {
                self.pos += 1;
                let mut arr = Vec::new();
                while self.next_byte() != Some(b']') {
                    arr.push(self.parse_value()?);
                    if self.next_byte() == Some(b',') {
                        self.pos += 1;
                    }
                }
                self.pos += 1;
                Ok(JsonVal::Arr(arr))
            }

            fn parse_object(&mut self) -> Result<JsonVal, DeError> {
                self.pos += 1;
                let mut obj = Vec::new();
                while self.next_byte() != Some(b'}') {
                    let key = self.parse_str()?;
                    if self.next_byte() != Some(b':') {
                        return Err(DeError::custom("expected ':'"));
                    }
                    self.pos += 1;
                    let val = self.parse_value()?;
                    obj.push((key, val));
                    if self.next_byte() == Some(b',') {
                        self.pos += 1;
                    }
                }
                self.pos += 1;
                Ok(JsonVal::Obj(obj))
            }

            fn parse_value(&mut self) -> Result<JsonVal, DeError> {
                match self.next_byte() {
                    Some(b'"') => self.parse_str().map(JsonVal::Str),
                    Some(b'[') => self.parse_array(),
                    Some(b'{') => self.parse_object(),
                    Some(b't') => {
                        self.pos += 4;
                        Ok(JsonVal::Bool(true))
                    },
                    Some(b'f') => {
                        self.pos += 5;
                        Ok(JsonVal::Bool(false))
                    },
                    Some(b'n') => {
                        self.pos += 4;
                        Ok(JsonVal::Null)
                    },
                    Some(b) if b.is_ascii_digit() => self.parse_num(),
                    _ => Err(DeError::custom("unexpected json token")),
                }
            }
        }

        pub fn from_str<'de, T: Deserialize<'de>>(
            raw: &str,
        ) -> Result<T, DeError> {
            let mut parser = Parser {
                bytes: raw.as_bytes(),
                pos: 0,
            };
            let val = parser.parse_value()?;
            T::deserialize(val)
        }
    }

    #[test]
    fn test_top_n_meta_dimensions_sorting_and_bot_ratio() {
        let traffic = Traffic::new();
        let now = 9_000_000;

        // Empty snapshot yields 0.0 bot_ratio and empty Top-N lists.
        let empty = traffic.snapshot(now);
        assert_eq!(0, empty.bot_requests);
        assert_eq!(0.0, empty.bot_ratio);
        assert_eq!(true, empty.top_client_ips.is_empty());
        assert_eq!(true, empty.top_paths.is_empty());
        assert_eq!(true, empty.top_ua_categories.is_empty());
        // spellchecker:off
        assert_eq!(true, empty.top_referers.is_empty());
        // spellchecker:on
        assert_eq!(true, empty.top_countries.is_empty());

        let mut ok_ctx = Ctx::default();
        ok_ctx.state.status = Some(pingora::http::StatusCode::OK);
        ok_ctx.upstream.location = "web".into();

        let mut err_ctx = Ctx::default();
        err_ctx.state.status = Some(pingora::http::StatusCode::BAD_GATEWAY);
        err_ctx.upstream.location = "web".into();

        // Record 4 requests: 2 Browser, 1 Bot (error), 1 CLI.
        // Tie-breaking check on paths: `/alpha` and `/beta` both have 1 req,
        // `/home` has 2 reqs.
        let records = [
            (
                &ok_ctx,
                TrafficRequestMeta {
                    host: "app.example.com",
                    path: "/home?utm_source=x",
                    client_ip: "203.0.113.10",
                    user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/120.0.0.0 Safari/537.36",
                    referer: "https://Google.COM:443/search?q=pingap",
                    country: Some("US"),
                    sent_bytes: 1_000,
                },
                None,
            ),
            (
                &ok_ctx,
                TrafficRequestMeta {
                    host: "app.example.com",
                    path: "/home?ref=nav",
                    client_ip: "203.0.113.10",
                    user_agent: "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0",
                    referer: "",
                    country: Some("  "),
                    sent_bytes: 500,
                },
                None,
            ),
            (
                &err_ctx,
                TrafficRequestMeta {
                    host: "app.example.com",
                    path: "/beta?debug=1",
                    client_ip: "198.51.100.2",
                    user_agent: "Mozilla/5.0 (compatible; GPTBot/1.0)",
                    referer: "http://Partner.Example.org:8080/docs",
                    country: Some("DE"),
                    sent_bytes: 200,
                },
                None,
            ),
            (
                &ok_ctx,
                TrafficRequestMeta {
                    host: "app.example.com",
                    path: "?only_query=1",
                    client_ip: "198.51.100.1",
                    user_agent: "curl/8.4.0",
                    referer: "   ",
                    country: None,
                    sent_bytes: 300,
                },
                None,
            ),
        ];

        for (ctx, meta, err) in records {
            traffic.record(now, &Request::of_meta(ctx, &meta, err));
        }

        let snap = traffic.snapshot(now);
        assert_eq!(1, snap.bot_requests);
        assert!((snap.bot_ratio - 0.25).abs() < 1e-12);

        assert_eq!(
            vec![
                TopTrafficItem {
                    key: "203.0.113.10".to_string(),
                    requests: 2,
                    errors: 0,
                    bytes: 1_500,
                },
                TopTrafficItem {
                    key: "198.51.100.1".to_string(),
                    requests: 1,
                    errors: 0,
                    bytes: 300,
                },
                TopTrafficItem {
                    key: "198.51.100.2".to_string(),
                    requests: 1,
                    errors: 1,
                    bytes: 200,
                },
            ],
            snap.top_client_ips
        );
        assert_eq!(
            vec![
                TopTrafficItem {
                    key: "/home".to_string(),
                    requests: 2,
                    errors: 0,
                    bytes: 1_500,
                },
                TopTrafficItem {
                    key: "/".to_string(),
                    requests: 1,
                    errors: 0,
                    bytes: 300,
                },
                TopTrafficItem {
                    key: "/beta".to_string(),
                    requests: 1,
                    errors: 1,
                    bytes: 200,
                },
            ],
            snap.top_paths
        );
        assert_eq!(
            vec![
                TopTrafficItem {
                    key: "Browser".to_string(),
                    requests: 2,
                    errors: 0,
                    bytes: 1_500,
                },
                TopTrafficItem {
                    key: "Bot".to_string(),
                    requests: 1,
                    errors: 1,
                    bytes: 200,
                },
                TopTrafficItem {
                    key: "CLI".to_string(),
                    requests: 1,
                    errors: 0,
                    bytes: 300,
                },
            ],
            snap.top_ua_categories
        );
        // spellchecker:off
        assert_eq!(
            vec![
                TopTrafficItem {
                    key: "(direct)".to_string(),
                    requests: 2,
                    errors: 0,
                    bytes: 800,
                },
                TopTrafficItem {
                    key: "google.com".to_string(),
                    requests: 1,
                    errors: 0,
                    bytes: 1_000,
                },
                TopTrafficItem {
                    key: "partner.example.org".to_string(),
                    requests: 1,
                    errors: 1,
                    bytes: 200,
                },
            ],
            snap.top_referers
        );
        // spellchecker:on
        assert_eq!(
            vec![
                TopTrafficItem {
                    key: "DE".to_string(),
                    requests: 1,
                    errors: 1,
                    bytes: 200,
                },
                TopTrafficItem {
                    key: "US".to_string(),
                    requests: 1,
                    errors: 0,
                    bytes: 1_000,
                },
            ],
            snap.top_countries
        );
    }

    #[test]
    fn test_top_n_bounded_capacity_and_multi_window_memory() {
        let traffic = Traffic::new();
        let baseline_mem = traffic.memory_bytes();
        let t0 = 3_600 * 3_000;

        let mut ctx = Ctx::default();
        ctx.state.status = Some(pingora::http::StatusCode::OK);
        ctx.upstream.location = "app".into();

        // Fill 64 cold keys first, then drive a heavy hitter + extra cold noise
        // in the same bucket to exercise eviction & top-10 truncation.
        for i in 0..80 {
            let ip = format!("10.0.0.{i}");
            let path = format!("/item/{i:03}");
            let ref_url = format!("https://ref-{i:03}.example.com/p");
            let country = format!("C{i:02}");
            let meta = TrafficRequestMeta {
                host: "app.example.com",
                path: &path,
                client_ip: &ip,
                user_agent: "Mozilla/5.0 Chrome/120.0.0.0",
                referer: &ref_url,
                country: Some(&country),
                sent_bytes: 100,
            };
            traffic.record(t0, &Request::of_meta(&ctx, &meta, None));
        }
        for _ in 0..40 {
            let hot = TrafficRequestMeta {
                host: "app.example.com",
                path: "/hot?token=secret",
                client_ip: "192.0.2.99",
                user_agent: "ClaudeBot/1.0",
                referer: "https://hot.example.org/landing",
                country: Some("JP"),
                sent_bytes: 256,
            };
            traffic.record(t0, &Request::of_meta(&ctx, &hot, None));
        }

        // Add another window point 30 minutes later (`t0 + 1800`): outside 15m,
        // inside 1h/24h/7d.
        let t1 = t0 + 1_800;
        let mobile_meta = TrafficRequestMeta {
            host: "app.example.com",
            path: "/mobile",
            client_ip: "198.51.100.77",
            user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/604.1",
            referer: "",
            country: Some("SG"),
            sent_bytes: 512,
        };
        traffic.record(t1, &Request::of_meta(&ctx, &mobile_meta, None));

        let snap_15m = traffic.snapshot_for(t1, TrafficWindow::FifteenMinutes);
        assert_eq!(1, snap_15m.top_paths.len());
        assert_eq!("/mobile", snap_15m.top_paths[0].key);
        assert_eq!(0, snap_15m.bot_requests);
        assert_eq!(0.0, snap_15m.bot_ratio);

        let snap_1h = traffic.snapshot_for(t1, TrafficWindow::OneHour);
        assert_eq!(MAX_TOP_N_ITEMS, snap_1h.top_client_ips.len());
        assert_eq!(MAX_TOP_N_ITEMS, snap_1h.top_paths.len());
        // spellchecker:off
        assert_eq!(MAX_TOP_N_ITEMS, snap_1h.top_referers.len());
        assert_eq!(MAX_TOP_N_ITEMS, snap_1h.top_countries.len());
        assert_eq!("192.0.2.99", snap_1h.top_client_ips[0].key);
        assert_eq!(40, snap_1h.top_client_ips[0].requests);
        assert_eq!("/hot", snap_1h.top_paths[0].key);
        assert_eq!("hot.example.org", snap_1h.top_referers[0].key);
        // spellchecker:on
        assert_eq!("JP", snap_1h.top_countries[0].key);
        assert_eq!(40, snap_1h.bot_requests);
        assert!((snap_1h.bot_ratio - (40.0 / 121.0)).abs() < 1e-12);

        let snap_7d = traffic.snapshot_for(t1, TrafficWindow::SevenDays);
        assert_eq!("/hot", snap_7d.top_paths[0].key);
        assert_eq!(40, snap_7d.bot_requests);

        let used_mem = traffic.memory_bytes();
        assert!(used_mem > baseline_mem);
        // Bounded memory: even across 4 tiers with 64-entry tables, footprint
        // stays strictly bounded.
        assert!(used_mem - baseline_mem < 512 * 1024);

        // Clearing wipes Top-N state and returns memory footprint to baseline.
        traffic.clear();
        let cleared = traffic.snapshot_for(t1, TrafficWindow::SevenDays);
        assert_eq!(true, cleared.top_client_ips.is_empty());
        assert_eq!(true, cleared.top_paths.is_empty());
        assert_eq!(true, cleared.top_ua_categories.is_empty());
        // spellchecker:off
        assert_eq!(true, cleared.top_referers.is_empty());
        // spellchecker:on
        assert_eq!(true, cleared.top_countries.is_empty());
        assert_eq!(0, cleared.bot_requests);
        assert_eq!(0.0, cleared.bot_ratio);
        assert_eq!(baseline_mem, traffic.memory_bytes());

        // Disabling releases all memory including Top-N.
        traffic.set_enabled(false);
        assert_eq!(0, traffic.memory_bytes());
    }

    #[test]
    fn test_persisted_state_backward_compat_and_top_n_round_trip() {
        let now = 3_600 * 4_000;
        let epoch10 = now / TRAFFIC_INTERVAL;
        // Legacy `.traffic.json` payload lacking all Top-N fields.
        let legacy_json = format!(
            r#"{{
                "version": 1,
                "saved_at": {now},
                "global": [
                    [{{"epoch": {epoch10}, "requests": 4, "status": [4, 0, 0, 0]}}],
                    [],
                    [],
                    []
                ],
                "hosts": {{}},
                "locations": {{}},
                "upstreams": {{}}
            }}"#
        );
        let parsed: TrafficPersistedState =
            test_json::from_str(&legacy_json).unwrap();
        assert_eq!(1, parsed.version);
        assert_eq!(true, parsed.top_client_ips[0].is_empty());
        assert_eq!(true, parsed.top_paths[0].is_empty());
        assert_eq!(true, parsed.top_ua_categories[0].is_empty());
        // spellchecker:off
        assert_eq!(true, parsed.top_referers[0].is_empty());
        // spellchecker:on
        assert_eq!(true, parsed.top_countries[0].is_empty());

        let restored_legacy = Traffic::new();
        restored_legacy.import_persisted_state_at(&parsed, now);
        let snap = restored_legacy.snapshot(now);
        assert_eq!(4, snap.requests.iter().sum::<u64>());
        assert_eq!(0, snap.bot_requests);
        assert_eq!(0.0, snap.bot_ratio);
        assert_eq!(true, snap.top_client_ips.is_empty());

        // Legacy TrafficSnapshot payload lacking Top-N fields deserializes cleanly too.
        let legacy_snap_json = r#"{
            "enabled": true,
            "window": "15m",
            "control_panel": false,
            "persistence_enabled": false,
            "persisted_path": null,
            "memory_bytes": 100,
            "interval": 10,
            "time": [0],
            "requests": [1],
            "status_2xx": [1],
            "status_3xx": [0],
            "status_4xx": [0],
            "status_5xx": [0],
            "rx_bytes": [0],
            "tx_bytes": [0],
            "latency_count": [1],
            "latency_avg": [5],
            "latency_p95": [5],
            "latency_max": [5],
            "llm_prompt_tokens": [0],
            "llm_completion_tokens": [0],
            "hosts": {},
            "locations": {},
            "upstreams": {},
            "streams": {},
            "cache_memory_evictions": 0
        }"#;
        let parsed_snap: TrafficSnapshot =
            test_json::from_str(legacy_snap_json).unwrap();
        assert_eq!(true, parsed_snap.top_paths.is_empty());
        assert_eq!(0, parsed_snap.bot_requests);
        assert_eq!(0.0, parsed_snap.bot_ratio);

        // Full Top-N export -> import round-trip across windows.
        let src = Traffic::new();
        let mut ctx = Ctx::default();
        ctx.state.status = Some(pingora::http::StatusCode::OK);
        ctx.upstream.location = "web".into();
        let bot_meta = TrafficRequestMeta {
            host: "site.example.com",
            path: "/robots.txt?v=1",
            client_ip: "203.0.113.55",
            user_agent: "Googlebot/2.1",
            referer: "",
            country: Some("US"),
            sent_bytes: 128,
        };
        src.record(now, &Request::of_meta(&ctx, &bot_meta, None));
        let exported = src.export_persisted_state_at(now);
        assert_eq!(1, exported.top_client_ips[0].len());
        assert_eq!(1, exported.top_ua_categories[3].len());

        let dst = Traffic::new();
        // Import 30 minutes later: 15m expires, while 1h & 7d retain Top-N.
        dst.import_persisted_state_at(&exported, now + 1_800);
        let snap_15m =
            dst.snapshot_for(now + 1_800, TrafficWindow::FifteenMinutes);
        assert_eq!(0, snap_15m.bot_requests);
        assert_eq!(true, snap_15m.top_paths.is_empty());

        let snap_7d = dst.snapshot_for(now + 1_800, TrafficWindow::SevenDays);
        assert_eq!(1, snap_7d.bot_requests);
        assert_eq!(1.0, snap_7d.bot_ratio);
        assert_eq!("/robots.txt", snap_7d.top_paths[0].key);
        assert_eq!("203.0.113.55", snap_7d.top_client_ips[0].key);
        assert_eq!("Bot", snap_7d.top_ua_categories[0].key);
        // spellchecker:off
        assert_eq!("(direct)", snap_7d.top_referers[0].key);
        // spellchecker:on
        assert_eq!("US", snap_7d.top_countries[0].key);
    }

    #[test]
    fn test_public_record_traffic_request_with_meta_and_wrapper() {
        set_traffic_enabled(true);
        let mut ctx = Ctx::default();
        ctx.state.status = Some(pingora::http::StatusCode::OK);
        ctx.upstream.location = "pub_meta".into();

        let unique_ip = format!("198.51.100.{}", std::process::id() % 250 + 1);
        let unique_path = format!("/meta-probe-{}", std::process::id());
        let unique_country = format!("X{}", std::process::id() % 90 + 10);

        let before_snap = traffic_snapshot();
        let burst = before_snap
            .top_paths
            .get(9)
            .map_or(0, |item| item.requests)
            .max(
                before_snap
                    .top_client_ips
                    .get(9)
                    .map_or(0, |item| item.requests),
            )
            .max(
                before_snap
                    .top_countries
                    .get(9)
                    .map_or(0, |item| item.requests),
            )
            + 16;

        let path_with_query = format!("{unique_path}?probe=1");
        for _ in 0..burst {
            record_traffic_request_with_meta(
                &ctx,
                TrafficRequestMeta {
                    host: "meta.example.com",
                    path: &path_with_query,
                    client_ip: &unique_ip,
                    user_agent: "PostmanRuntime/7.36.0",
                    referer: "https://docs.example.com/start",
                    country: Some(&unique_country),
                    sent_bytes: 64,
                },
                None,
            );
        }
        record_traffic_request(&ctx, Some("meta.example.com"), 32, None);

        let snap = traffic_snapshot();
        assert_eq!(
            true,
            snap.top_paths
                .iter()
                .any(|item| item.key == unique_path && item.requests >= burst)
        );
        assert_eq!(
            true,
            snap.top_client_ips
                .iter()
                .any(|item| item.key == unique_ip && item.requests >= burst)
        );
        assert_eq!(
            true,
            snap.top_countries.iter().any(|item| {
                item.key == unique_country && item.requests >= burst
            })
        );
        assert_eq!(
            true,
            snap.top_ua_categories
                .iter()
                .any(|item| item.key == "CLI" && item.requests >= burst)
        );
    }
}
