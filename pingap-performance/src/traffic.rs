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
//! Concurrent request threads write into 16 cache-line-aligned atomic shards
//! over a small hot ring (`HOT_SLOTS = 8`, 80s). On epoch wrap or snapshot
//! read/persist, hot deltas fold into four compact unsharded history rings so
//! memory remains strictly bounded even with 7 days of per-host, per-location,
//! and per-upstream history.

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

const SHARDS: usize = 16;
const HOT_SLOTS: usize = 8;
const TIER_COUNT: usize = 4;
const TIER_INTERVALS: [u64; TIER_COUNT] = [10, 60, 600, 3_600];
const TIER_BUCKETS: [usize; TIER_COUNT] = [90, 60, 144, 168];
const SEVEN_DAYS_SECS: u64 = 7 * 86_400;
const EMPTY_EPOCH: u64 = u64::MAX;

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
fn current_shard() -> usize {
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

    const fn tier_index(self) -> usize {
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
fn atomic_max(target: &AtomicU64, value: u64) {
    if value > 0 {
        target.fetch_max(value, Ordering::Relaxed);
    }
}

#[inline]
fn tier_epoch(epoch10: u64, tier: usize) -> u64 {
    (epoch10 * TRAFFIC_INTERVAL) / TIER_INTERVALS[tier]
}

#[inline]
fn window_bounds(now: u64, interval: u64, buckets: usize) -> (u64, u64) {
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
}

#[repr(align(128))]
struct GlobalHotSlot {
    epoch: AtomicU64,
    dirty: AtomicBool,
    requests: AtomicU64,
    status: [AtomicU64; 4],
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    latency_count: AtomicU64,
    latency_sum: AtomicU64,
    latency_max: AtomicU64,
    latency_histogram: [AtomicU64; HIST_LEN],
    llm_prompt_tokens: AtomicU64,
    llm_completion_tokens: AtomicU64,
}

impl Default for GlobalHotSlot {
    fn default() -> Self {
        Self {
            epoch: AtomicU64::new(EMPTY_EPOCH),
            dirty: AtomicBool::new(false),
            requests: AtomicU64::new(0),
            status: std::array::from_fn(|_| AtomicU64::new(0)),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            latency_sum: AtomicU64::new(0),
            latency_max: AtomicU64::new(0),
            latency_histogram: std::array::from_fn(|_| AtomicU64::new(0)),
            llm_prompt_tokens: AtomicU64::new(0),
            llm_completion_tokens: AtomicU64::new(0),
        }
    }
}

impl GlobalHotSlot {
    fn add(&self, req: &Request<'_>) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        if let Some(class) = status_class(req.status) {
            self.status[class].fetch_add(1, Ordering::Relaxed);
        }
        if req.rx_bytes > 0 {
            self.rx_bytes.fetch_add(req.rx_bytes, Ordering::Relaxed);
        }
        if req.tx_bytes > 0 {
            self.tx_bytes.fetch_add(req.tx_bytes, Ordering::Relaxed);
        }
        if let Some(latency) = req.latency {
            self.latency_count.fetch_add(1, Ordering::Relaxed);
            self.latency_sum.fetch_add(latency, Ordering::Relaxed);
            atomic_max(&self.latency_max, latency);
            self.latency_histogram[latency_slot(latency)]
                .fetch_add(1, Ordering::Relaxed);
        }
        if req.llm_prompt_tokens > 0 {
            self.llm_prompt_tokens
                .fetch_add(req.llm_prompt_tokens, Ordering::Relaxed);
        }
        if req.llm_completion_tokens > 0 {
            self.llm_completion_tokens
                .fetch_add(req.llm_completion_tokens, Ordering::Relaxed);
        }
        self.dirty.store(true, Ordering::Release);
    }

    fn take_delta(&self) -> GlobalDelta {
        GlobalDelta {
            requests: self.requests.swap(0, Ordering::Relaxed),
            status: std::array::from_fn(|i| {
                self.status[i].swap(0, Ordering::Relaxed)
            }),
            rx_bytes: self.rx_bytes.swap(0, Ordering::Relaxed),
            tx_bytes: self.tx_bytes.swap(0, Ordering::Relaxed),
            latency_count: self.latency_count.swap(0, Ordering::Relaxed),
            latency_sum: self.latency_sum.swap(0, Ordering::Relaxed),
            latency_max: self.latency_max.swap(0, Ordering::Relaxed),
            histogram: std::array::from_fn(|i| {
                self.latency_histogram[i].swap(0, Ordering::Relaxed)
            }),
            llm_prompt_tokens: self
                .llm_prompt_tokens
                .swap(0, Ordering::Relaxed),
            llm_completion_tokens: self
                .llm_completion_tokens
                .swap(0, Ordering::Relaxed),
        }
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

#[repr(align(128))]
struct EntityHotSlot {
    epoch: AtomicU64,
    dirty: AtomicBool,
    requests: AtomicU64,
    err_a: AtomicU64,
    err_b: AtomicU64,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    latency_count: AtomicU64,
    latency_sum: AtomicU64,
    latency_max: AtomicU64,
    llm_prompt_tokens: AtomicU64,
    llm_completion_tokens: AtomicU64,
}

impl Default for EntityHotSlot {
    fn default() -> Self {
        Self {
            epoch: AtomicU64::new(EMPTY_EPOCH),
            dirty: AtomicBool::new(false),
            requests: AtomicU64::new(0),
            err_a: AtomicU64::new(0),
            err_b: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            latency_sum: AtomicU64::new(0),
            latency_max: AtomicU64::new(0),
            llm_prompt_tokens: AtomicU64::new(0),
            llm_completion_tokens: AtomicU64::new(0),
        }
    }
}

impl EntityHotSlot {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &self,
        err_a: u64,
        err_b: u64,
        rx_bytes: u64,
        tx_bytes: u64,
        latency: Option<u64>,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        if err_a > 0 {
            self.err_a.fetch_add(err_a, Ordering::Relaxed);
        }
        if err_b > 0 {
            self.err_b.fetch_add(err_b, Ordering::Relaxed);
        }
        if rx_bytes > 0 {
            self.rx_bytes.fetch_add(rx_bytes, Ordering::Relaxed);
        }
        if tx_bytes > 0 {
            self.tx_bytes.fetch_add(tx_bytes, Ordering::Relaxed);
        }
        if let Some(ms) = latency {
            self.latency_count.fetch_add(1, Ordering::Relaxed);
            self.latency_sum.fetch_add(ms, Ordering::Relaxed);
            atomic_max(&self.latency_max, ms);
        }
        if prompt_tokens > 0 {
            self.llm_prompt_tokens
                .fetch_add(prompt_tokens, Ordering::Relaxed);
        }
        if completion_tokens > 0 {
            self.llm_completion_tokens
                .fetch_add(completion_tokens, Ordering::Relaxed);
        }
        self.dirty.store(true, Ordering::Release);
    }

    fn take_delta(&self) -> EntityDelta {
        EntityDelta {
            requests: self.requests.swap(0, Ordering::Relaxed),
            err_a: self.err_a.swap(0, Ordering::Relaxed),
            err_b: self.err_b.swap(0, Ordering::Relaxed),
            rx_bytes: self.rx_bytes.swap(0, Ordering::Relaxed),
            tx_bytes: self.tx_bytes.swap(0, Ordering::Relaxed),
            latency_count: self.latency_count.swap(0, Ordering::Relaxed),
            latency_sum: self.latency_sum.swap(0, Ordering::Relaxed),
            latency_max: self.latency_max.swap(0, Ordering::Relaxed),
            llm_prompt_tokens: self
                .llm_prompt_tokens
                .swap(0, Ordering::Relaxed),
            llm_completion_tokens: self
                .llm_completion_tokens
                .swap(0, Ordering::Relaxed),
        }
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
    }

    fn is_empty(&self) -> bool {
        self.requests == 0
            && self.rx_bytes == 0
            && self.tx_bytes == 0
            && self.latency_count == 0
            && self.llm_prompt_tokens == 0
            && self.llm_completion_tokens == 0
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

type GlobalShard = [GlobalHotSlot; HOT_SLOTS];
type EntityShard = [EntityHotSlot; HOT_SLOTS];

struct GlobalCollector {
    shards: Box<[GlobalShard]>,
    history: Mutex<TierHistory<GlobalHistBucket>>,
}

impl GlobalCollector {
    fn new() -> Self {
        Self {
            shards: (0..SHARDS)
                .map(|_| std::array::from_fn(|_| GlobalHotSlot::default()))
                .collect(),
            history: Mutex::new(TierHistory::new()),
        }
    }

    fn record(&self, epoch10: u64, req: &Request<'_>) {
        let shard = &self.shards[current_shard()];
        let slot = &shard[(epoch10 as usize) % HOT_SLOTS];
        if slot.epoch.load(Ordering::Acquire) == epoch10 {
            slot.add(req);
            return;
        }
        let mut history = self.history.lock();
        let prev = slot.epoch.load(Ordering::Relaxed);
        if prev != epoch10 {
            slot.dirty.store(false, Ordering::Release);
            let delta = slot.take_delta();
            if prev != EMPTY_EPOCH {
                history.merge_epoch10(prev, &delta);
                if delta.requests > 0 {
                    history.persist_dirty = true;
                }
            }
            slot.epoch.store(epoch10, Ordering::Release);
        }
        drop(history);
        slot.add(req);
    }

    fn fold(&self) {
        let mut history = self.history.lock();
        for shard in self.shards.iter() {
            for slot in shard.iter() {
                let epoch10 = slot.epoch.load(Ordering::Acquire);
                if epoch10 == EMPTY_EPOCH
                    || !slot.dirty.swap(false, Ordering::AcqRel)
                {
                    continue;
                }
                let delta = slot.take_delta();
                history.merge_epoch10(epoch10, &delta);
                if delta.requests > 0 {
                    history.persist_dirty = true;
                }
            }
        }
    }

    fn has_unflushed_data(&self) -> bool {
        let any_shard_dirty = self.shards.iter().any(|shard| {
            shard.iter().any(|slot| {
                slot.epoch.load(Ordering::Acquire) != EMPTY_EPOCH
                    && slot.dirty.load(Ordering::Acquire)
            })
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
        }
    }

    fn export_from_history(
        history: &TierHistory<GlobalHistBucket>,
        now: u64,
    ) -> [Vec<PersistedGlobalBucket>; TIER_COUNT] {
        std::array::from_fn(|t| {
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
        })
    }

    fn export(&self, now: u64) -> [Vec<PersistedGlobalBucket>; TIER_COUNT] {
        self.fold();
        let history = self.history.lock();
        Self::export_from_history(&history, now)
    }

    fn take_export_if_dirty(
        &self,
        now: u64,
    ) -> Option<[Vec<PersistedGlobalBucket>; TIER_COUNT]> {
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
    shards: Box<[EntityShard]>,
    history: Mutex<TierHistory<EntityHistBucket>>,
    last_seen: AtomicU64,
}

impl EntityCollector {
    fn new(now: u64) -> Self {
        Self {
            shards: (0..SHARDS)
                .map(|_| std::array::from_fn(|_| EntityHotSlot::default()))
                .collect(),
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
        let shard = &self.shards[current_shard()];
        let slot = &shard[(epoch10 as usize) % HOT_SLOTS];
        if slot.epoch.load(Ordering::Acquire) == epoch10 {
            slot.add(
                err_a,
                err_b,
                rx_bytes,
                tx_bytes,
                latency,
                prompt_tokens,
                completion_tokens,
            );
            return;
        }
        let mut history = self.history.lock();
        let prev = slot.epoch.load(Ordering::Relaxed);
        if prev != epoch10 {
            slot.dirty.store(false, Ordering::Release);
            let delta = slot.take_delta();
            if prev != EMPTY_EPOCH {
                history.merge_epoch10(prev, &delta);
            }
            slot.epoch.store(epoch10, Ordering::Release);
        }
        drop(history);
        slot.add(
            err_a,
            err_b,
            rx_bytes,
            tx_bytes,
            latency,
            prompt_tokens,
            completion_tokens,
        );
    }

    fn fold(&self) {
        let mut history = self.history.lock();
        for shard in self.shards.iter() {
            for slot in shard.iter() {
                let epoch10 = slot.epoch.load(Ordering::Acquire);
                if epoch10 == EMPTY_EPOCH
                    || !slot.dirty.swap(false, Ordering::AcqRel)
                {
                    continue;
                }
                let delta = slot.take_delta();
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
        } else {
            self.global.store(None);
            self.hosts.clear();
            self.locations.clear();
            self.upstreams.clear();
        }
    }

    fn clear(&self) {
        if self.is_enabled() {
            self.global.store(Some(Arc::new(GlobalCollector::new())));
        } else {
            self.global.store(None);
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
        global.memory_bytes()
            + self.hosts.memory_bytes()
            + self.locations.memory_bytes()
            + self.upstreams.memory_bytes()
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
        TrafficPersistedState {
            version: 1,
            saved_at: now,
            global: global.export(now),
            hosts: self.hosts.export(now),
            locations: self.locations.export(now),
            upstreams: self.upstreams.export(now),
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
        let global_tiers = global.take_export_if_dirty(now)?;
        Some(TrafficPersistedState {
            version: 1,
            saved_at: now,
            global: global_tiers,
            hosts: self.hosts.export(now),
            locations: self.locations.export(now),
            upstreams: self.upstreams.export(now),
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
        let guard = self.global.load();
        let Some(global) = guard.as_deref() else {
            return;
        };
        global.import(&state.global, now);
        self.hosts.import(&state.hosts, now);
        self.locations.import(&state.locations, now);
        self.upstreams.import(&state.upstreams, now);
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

    fn of(
        ctx: &'a Ctx,
        host: Option<&'a str>,
        sent_bytes: u64,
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
        Self {
            status,
            latency: (status != Some(101))
                .then(|| ctx.timing.elapsed().as_millis() as u64),
            host,
            location: ctx.upstream.location.as_ref(),
            rx_bytes: ctx.state.payload_size as u64,
            tx_bytes: sent_bytes,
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
        }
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
    if !TRAFFIC.is_enabled() {
        return;
    }
    TRAFFIC.record(
        pingap_core::now_sec(),
        &Request::of(ctx, host, sent_bytes, error),
    );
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
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct StreamTrafficSummary {
    pub active_connections: i64,
    pub connections_total: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// Per-host or per-location traffic series over the requested [`TrafficWindow`].
#[derive(Debug, Default, Serialize)]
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
#[derive(Debug, Default, Serialize)]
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
#[derive(Debug, Default, Serialize)]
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
    use pretty_assertions::assert_eq;

    fn request(status: u16, latency: u64) -> Request<'static> {
        Request {
            status: Some(status),
            latency: Some(latency),
            host: Some("app.example.com"),
            location: "web",
            rx_bytes: 0,
            tx_bytes: 0,
            upstream: None,
            fallback_from: None,
            llm_prompt_tokens: 0,
            llm_completion_tokens: 0,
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
            rx_bytes: 0,
            tx_bytes: 0,
            upstream: Some((name, UpstreamRequest { error, latency })),
            fallback_from: None,
            llm_prompt_tokens: 0,
            llm_completion_tokens: 0,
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
                host: None,
                location: "",
                rx_bytes: 0,
                tx_bytes: 0,
                upstream: None,
                fallback_from: None,
                llm_prompt_tokens: 0,
                llm_completion_tokens: 0,
            },
        );
        // a WebSocket of an hour: counted, its time not
        traffic.record(
            now + 10,
            &Request {
                status: Some(101),
                latency: None,
                host: None,
                location: "",
                rx_bytes: 0,
                tx_bytes: 0,
                upstream: None,
                fallback_from: None,
                llm_prompt_tokens: 0,
                llm_completion_tokens: 0,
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
}
