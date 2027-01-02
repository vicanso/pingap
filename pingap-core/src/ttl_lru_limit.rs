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

use super::{LOG_TARGET, now_ms};
use ahash::{AHashMap, RandomState};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::atomic::{
    AtomicBool, AtomicIsize, AtomicU64, AtomicUsize, Ordering,
};
use std::time::Duration;
use tinyufo::TinyUfo;
use tracing::debug;

#[derive(Debug, Default)]
struct TtlLimit {
    count: AtomicUsize,
    /// Start of the current window. Zero once the window expired and the
    /// entry was reset; the next `inc` opens a new one.
    created_at: AtomicU64,
}

/// Counts per key within a window of time, for a rate limit: a key may be
/// counted `max` times within the `ttl` that its first count opens. The
/// keys are kept in a bounded TinyUFO cache of about `size` entries, so a
/// key that is pushed out loses its count (see [`TtlLruLimit::new`]).
pub struct TtlLruLimit {
    ttl: u64,
    /// Keys are stored as stable hashes so `validate`/`inc` can look up with
    /// `&str` without allocating a `String` on every call. TinyUFO itself only
    /// indexes by `hash_one(key)`, so a `u64` key is equivalent for lookup.
    /// Two keys that hash alike share a counter, which only makes the limit
    /// stricter for both.
    ///
    /// Values are shared, so `inc` bumps the counter in place instead of
    /// reading, adding and writing back: concurrent increments on one key do
    /// not lose each other.
    ufo: TinyUfo<u64, Arc<TtlLimit>>,
    max: usize,
    hasher: RandomState,
}

impl TtlLruLimit {
    /// Creates a new TTL-based LRU limit with the specified parameters.
    ///
    /// # Arguments
    ///
    /// * `size` - The maximum number of entries to store in the LRU cache
    /// * `ttl` - The time-to-live duration after which entries are considered expired
    /// * `max` - The maximum count allowed per key within the TTL window
    pub fn new(size: usize, ttl: Duration, max: usize) -> Self {
        Self {
            ttl: ttl.as_millis() as u64,
            max,
            ufo: TinyUfo::new(size, size),
            hasher: RandomState::new(),
        }
    }
    /// Creates a new compact TTL-based LRU limit with the specified parameters.
    ///
    /// # Arguments
    ///
    /// * `size` - The maximum number of entries to store in the LRU cache
    /// * `ttl` - The time-to-live duration after which entries are considered expired
    pub fn new_compact(size: usize, ttl: Duration, max: usize) -> Self {
        Self {
            ttl: ttl.as_millis() as u64,
            max,
            ufo: TinyUfo::new_compact(size, size),
            hasher: RandomState::new(),
        }
    }

    #[inline]
    fn hash_key(&self, key: &str) -> u64 {
        self.hasher.hash_one(key)
    }

    /// Validates whether a key has not exceeded its rate limit.
    ///
    /// # Arguments
    ///
    /// * `key` - The key to validate
    ///
    /// # Returns
    ///
    /// Returns `true` if the key is within its limit or has expired, `false` otherwise.
    pub fn validate(&self, key: &str) -> bool {
        let key = self.hash_key(key);
        let Some(value) = self.ufo.get(&key) else {
            return true;
        };
        debug!(
            target: LOG_TARGET,
            key,
            ?value,
            "ttl lru limit"
        );
        let created_at = value.created_at.load(Ordering::Relaxed);
        // Reset and waiting for the next `inc` to open a window.
        if created_at == 0 {
            return true;
        }
        if now_ms().saturating_sub(created_at) > self.ttl {
            // Expired: reset in place, TinyUFO has no remove. An `inc` that
            // lands between the two stores is counted against the next
            // window, or lost; either way at most one off.
            value.created_at.store(0, Ordering::Relaxed);
            value.count.store(0, Ordering::Relaxed);
            return true;
        }
        value.count.load(Ordering::Relaxed) < self.max
    }
    /// Increments the counter for the specified key.
    /// If the key doesn't exist, creates a new entry with count 1.
    /// If the key exists but was reset (count = 0), updates its creation timestamp.
    ///
    /// # Arguments
    ///
    /// * `key` - The key to increment
    pub fn inc(&self, key: &str) {
        let key = self.hash_key(key);
        if let Some(value) = self.ufo.get(&key) {
            // A reset entry opens a new window on its first increment.
            let _ = value.created_at.compare_exchange(
                0,
                now_ms(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            value.count.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.ufo.put(
            key,
            Arc::new(TtlLimit {
                count: AtomicUsize::new(1),
                created_at: AtomicU64::new(now_ms()),
            }),
            1,
        );
    }
}

#[derive(Debug, Default)]
struct ExactRateWindow {
    epoch: u64,
    prev: u64,
    curr: u64,
}

impl ExactRateWindow {
    fn roll_to(&mut self, epoch: u64) {
        if epoch > self.epoch {
            if epoch == self.epoch + 1 {
                self.prev = self.curr;
            } else {
                self.prev = 0;
            }
            self.curr = 0;
            self.epoch = epoch;
        }
    }

    fn estimate(&self, fraction: f64) -> f64 {
        (self.prev as f64) * (1.0 - fraction) + (self.curr as f64)
    }
}

const PENDING_DELTA_SHARDS: usize = 16;
const MAX_TOTAL_PENDING_DELTAS: usize = 16_384;
const MIN_PENDING_PER_SHARD: usize = 64;

/// A local sliding-window usage delta recorded for asynchronous replication to
/// peer instances over the cluster event bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaDelta {
    /// Deterministic hashed key (`u64`) derived from bucket ID and key string.
    #[serde(rename = "k")]
    pub key_hash: u64,
    /// Fixed-width time window epoch (`now_ms / interval_ms`).
    #[serde(rename = "e")]
    pub epoch: u64,
    /// Accumulated positive delta (requests or tokens) within `epoch`.
    #[serde(rename = "d")]
    pub delta: u64,
}

#[repr(align(128))]
#[derive(Debug)]
struct AlignedShard<T>(parking_lot::Mutex<T>);

impl<T> AlignedShard<T> {
    #[inline]
    fn new(value: T) -> Self {
        Self(parking_lot::Mutex::new(value))
    }

    #[inline]
    fn lock(&self) -> parking_lot::MutexGuard<'_, T> {
        self.0.lock()
    }
}

struct PendingDeltaTracker {
    shards: [AlignedShard<AHashMap<(u64, u64), u64>>; PENDING_DELTA_SHARDS],
    has_pending: AtomicBool,
    max_per_shard: usize,
}

impl PendingDeltaTracker {
    fn new(max_keys: usize) -> Self {
        let max_per_shard = max_keys
            .min(MAX_TOTAL_PENDING_DELTAS)
            .div_ceil(PENDING_DELTA_SHARDS)
            .max(MIN_PENDING_PER_SHARD);
        Self {
            shards: std::array::from_fn(|_| AlignedShard::new(AHashMap::new())),
            has_pending: AtomicBool::new(false),
            max_per_shard,
        }
    }

    fn record(&self, epoch: u64, key_hash: u64, delta: u64) {
        if delta == 0 {
            return;
        }
        let shard_idx = (key_hash as usize) & (PENDING_DELTA_SHARDS - 1);
        let mut map = self.shards[shard_idx].lock();
        if let Some(existing) = map.get_mut(&(epoch, key_hash)) {
            *existing = existing.saturating_add(delta);
        } else if map.len() < self.max_per_shard {
            map.insert((epoch, key_hash), delta);
        } else {
            return;
        }
        drop(map);
        self.has_pending.store(true, Ordering::Release);
    }

    fn drain(&self, min_epoch: u64) -> Vec<QuotaDelta> {
        if !self.has_pending.swap(false, Ordering::AcqRel) {
            return Vec::new();
        }
        let mut deltas = Vec::new();
        for shard in &self.shards {
            let drained = {
                let mut map = shard.lock();
                if map.is_empty() {
                    continue;
                }
                std::mem::take(&mut *map)
            };
            for ((epoch, key_hash), delta) in drained {
                if epoch >= min_epoch && delta > 0 {
                    deltas.push(QuotaDelta {
                        key_hash,
                        epoch,
                        delta,
                    });
                }
            }
        }
        deltas
    }
}

struct ClusterSyncState {
    bucket: String,
    pending: PendingDeltaTracker,
    registry: parking_lot::Mutex<
        Option<std::sync::Weak<super::ClusterQuotaRegistry>>,
    >,
}

fn clustered_key_hash(bucket: &str, key: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(bucket.as_bytes());
    hasher.update([0u8]);
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5],
        digest[6], digest[7],
    ])
}

/// Sliding-window exact per-key rate tracker backed by a bounded `TinyUfo`
/// cache, eliminating the hash collisions of fixed-size Count-Min Sketches
/// on high-cardinality key sets while keeping memory strictly bounded.
pub struct ExactRate {
    max_keys: usize,
    interval_ms: u64,
    interval: Duration,
    ufo: TinyUfo<u64, Arc<parking_lot::Mutex<ExactRateWindow>>>,
    init_locks: [AlignedShard<()>; 16],
    hasher: RandomState,
    cluster_sync: Option<ClusterSyncState>,
}

impl std::fmt::Debug for ExactRate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExactRate")
            .field("interval_ms", &self.interval_ms)
            .field(
                "cluster_bucket",
                &self.cluster_sync.as_ref().map(|c| c.bucket.as_str()),
            )
            .finish()
    }
}

fn exact_seconds_to_reset(
    interval: Duration,
    prev_samples: u64,
    curr_samples: u64,
    fraction: f64,
) -> u64 {
    let left = 1.0 - fraction;
    let windows = if curr_samples > 0 {
        left + 1.0
    } else if prev_samples > 0 {
        left
    } else {
        return 0;
    };
    (interval.as_secs_f64() * windows).ceil().max(1.0) as u64
}

impl ExactRate {
    /// Creates an exact sliding-window rate limiter holding up to `max_keys`
    /// hashed key entries for intervals of `interval`.
    pub fn new(max_keys: usize, interval: Duration) -> Self {
        Self::build(max_keys, interval, None)
    }

    /// Creates an exact sliding-window rate tracker configured for deterministic
    /// cross-instance key hashing and local delta accumulation under `bucket`.
    pub fn new_clustered(
        max_keys: usize,
        interval: Duration,
        bucket: impl Into<String>,
    ) -> Self {
        Self::build(
            max_keys,
            interval,
            Some(ClusterSyncState {
                bucket: bucket.into(),
                pending: PendingDeltaTracker::new(max_keys),
                registry: parking_lot::Mutex::new(None),
            }),
        )
    }

    fn build(
        max_keys: usize,
        interval: Duration,
        cluster_sync: Option<ClusterSyncState>,
    ) -> Self {
        let cap = max_keys.max(1);
        let interval_ms = u64::try_from(interval.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        Self {
            max_keys: cap,
            interval_ms,
            interval,
            ufo: TinyUfo::new(cap, cap),
            init_locks: std::array::from_fn(|_| AlignedShard::new(())),
            hasher: RandomState::new(),
            cluster_sync,
        }
    }

    /// Returns the configured maximum key capacity for this tracker.
    #[inline]
    pub fn max_keys(&self) -> usize {
        self.max_keys
    }

    pub(crate) fn attach_registry(
        &self,
        registry: &Arc<super::ClusterQuotaRegistry>,
    ) {
        if let Some(sync) = &self.cluster_sync {
            let mut guard = sync.registry.lock();
            *guard = Some(Arc::downgrade(registry));
        }
    }

    /// Returns the window duration in milliseconds used to derive epoch indices.
    #[inline]
    pub fn interval_ms(&self) -> u64 {
        self.interval_ms
    }

    #[inline]
    fn hash_key(&self, key: &str) -> u64 {
        match &self.cluster_sync {
            Some(sync) => clustered_key_hash(&sync.bucket, key),
            None => self.hasher.hash_one(key),
        }
    }

    #[inline]
    fn record_local_delta(&self, epoch: u64, key_hash: u64, delta: u64) {
        if let Some(sync) = &self.cluster_sync {
            sync.pending.record(epoch, key_hash, delta);
        }
    }

    fn get_or_insert(
        &self,
        key_hash: u64,
        epoch: u64,
    ) -> Arc<parking_lot::Mutex<ExactRateWindow>> {
        if let Some(window) = self.ufo.get(&key_hash) {
            return window;
        }
        let shard = (key_hash as usize) & (self.init_locks.len() - 1);
        let _guard = self.init_locks[shard].lock();
        if let Some(window) = self.ufo.get(&key_hash) {
            return window;
        }
        let entry = Arc::new(parking_lot::Mutex::new(ExactRateWindow {
            epoch,
            prev: 0,
            curr: 0,
        }));
        self.ufo.put(key_hash, Arc::clone(&entry), 1);
        entry
    }

    /// Evaluates the current sliding-window request rate for `key` against
    /// `max`, increments the current bucket only when within `max`, and
    /// returns `(estimated_count, reset_seconds)`.
    pub fn observe_and_check(&self, key: &str, max: f64) -> (f64, u64) {
        let now = now_ms();
        let epoch = now / self.interval_ms;
        let fraction =
            (now % self.interval_ms) as f64 / self.interval_ms as f64;
        let key_hash = self.hash_key(key);
        let window = self.get_or_insert(key_hash, epoch);

        let mut guard = window.lock();
        guard.roll_to(epoch);
        let candidate = guard.estimate(fraction) + 1.0;
        let accepted = candidate <= max;
        if accepted {
            guard.curr += 1;
        }
        let reset = exact_seconds_to_reset(
            self.interval,
            guard.prev,
            guard.curr,
            fraction,
        );
        drop(guard);
        if accepted {
            self.record_local_delta(epoch, key_hash, 1);
        }
        (candidate, reset)
    }

    /// Reads the current sliding-window rate estimate for `key` without mutating
    /// or inserting an entry if absent, returning `(estimated_count, reset_seconds)`.
    pub fn current_rate(&self, key: &str) -> (f64, u64) {
        let now = now_ms();
        let epoch = now / self.interval_ms;
        let fraction =
            (now % self.interval_ms) as f64 / self.interval_ms as f64;
        let key_hash = self.hash_key(key);
        let Some(window) = self.ufo.get(&key_hash) else {
            return (0.0, 0);
        };
        let mut guard = window.lock();
        guard.roll_to(epoch);
        let estimate = guard.estimate(fraction);
        let reset = exact_seconds_to_reset(
            self.interval,
            guard.prev,
            guard.curr,
            fraction,
        );
        (estimate, reset)
    }

    /// Credits `tokens` post-hoc against `key` in the current window and returns
    /// `(updated_estimated_count, reset_seconds)`.
    pub fn add_tokens(&self, key: &str, tokens: u64) -> (f64, u64) {
        if tokens == 0 {
            return self.current_rate(key);
        }
        let now = now_ms();
        let epoch = now / self.interval_ms;
        let fraction =
            (now % self.interval_ms) as f64 / self.interval_ms as f64;
        let key_hash = self.hash_key(key);
        let window = self.get_or_insert(key_hash, epoch);

        let mut guard = window.lock();
        guard.roll_to(epoch);
        guard.curr = guard.curr.saturating_add(tokens);
        let estimate = guard.estimate(fraction);
        let reset = exact_seconds_to_reset(
            self.interval,
            guard.prev,
            guard.curr,
            fraction,
        );
        drop(guard);
        self.record_local_delta(epoch, key_hash, tokens);
        (estimate, reset)
    }

    /// Drains accumulated local deltas still relevant to the active two-window
    /// span (`epoch >= local_epoch.saturating_sub(1)`).
    pub fn drain_local_deltas(&self) -> Vec<QuotaDelta> {
        let Some(sync) = &self.cluster_sync else {
            return Vec::new();
        };
        let local_epoch = now_ms() / self.interval_ms;
        sync.pending.drain(local_epoch.saturating_sub(1))
    }

    /// Re-enqueues unsent local deltas that remain within the active
    /// two-window span so failed publish attempts do not drop quota state.
    pub fn requeue_local_deltas(&self, deltas: &[QuotaDelta]) {
        let Some(sync) = &self.cluster_sync else {
            return;
        };
        let min_epoch = (now_ms() / self.interval_ms).saturating_sub(1);
        for item in deltas {
            if item.epoch >= min_epoch && item.delta > 0 {
                sync.pending.record(item.epoch, item.key_hash, item.delta);
            }
        }
    }

    fn apply_remote_delta(&self, local_epoch: u64, item: &QuotaDelta) -> bool {
        if item.delta == 0 {
            return false;
        }
        let add_to_curr = if item.epoch == local_epoch
            || item.epoch == local_epoch.saturating_add(1)
        {
            true
        } else if item.epoch.saturating_add(1) == local_epoch {
            false
        } else {
            return false;
        };

        let window = self.get_or_insert(item.key_hash, local_epoch);
        let mut guard = window.lock();
        guard.roll_to(local_epoch);
        if add_to_curr {
            guard.curr = guard.curr.saturating_add(item.delta);
        } else {
            guard.prev = guard.prev.saturating_add(item.delta);
        }
        true
    }

    /// Merges remote peer deltas directly into the local sliding windows
    /// without re-recording them into the outbound pending delta buffer.
    pub fn merge_remote_deltas(&self, deltas: &[QuotaDelta]) -> usize {
        if deltas.is_empty() {
            return 0;
        }
        let local_epoch = now_ms() / self.interval_ms;
        let mut applied = 0usize;
        for item in deltas {
            if self.apply_remote_delta(local_epoch, item) {
                applied += 1;
            }
        }
        applied
    }
}

impl Drop for ExactRate {
    fn drop(&mut self) {
        let Some(sync) = &self.cluster_sync else {
            return;
        };
        let reg = sync
            .registry
            .lock()
            .as_ref()
            .and_then(std::sync::Weak::upgrade);
        let Some(reg) = reg else {
            return;
        };
        let min_epoch = (now_ms() / self.interval_ms).saturating_sub(1);
        let deltas = sync.pending.drain(min_epoch);
        if !deltas.is_empty() {
            reg.record_retired_deltas(&sync.bucket, self.interval_ms, deltas);
        }
    }
}

const EXACT_INFLIGHT_SHARDS: usize = 16;

#[derive(Debug)]
struct ExactInflightState {
    shards:
        [AlignedShard<AHashMap<u64, Arc<AtomicIsize>>>; EXACT_INFLIGHT_SHARDS],
    max_keys: usize,
    active_keys: AtomicUsize,
}

/// Exact sharded concurrent-request tracker with an upper bound `max_keys` on
/// tracked distinct keys.
#[derive(Debug)]
pub struct ExactInflight {
    state: Arc<ExactInflightState>,
    hasher: RandomState,
}

/// RAII guard decrementing an [`ExactInflight`] key counter when dropped.
#[derive(Debug)]
pub struct ExactInflightGuard {
    state: Arc<ExactInflightState>,
    key_hash: u64,
    counter: Option<Arc<AtomicIsize>>,
}

impl ExactInflight {
    /// Creates an exact inflight counter bounded to `max_keys` active keys.
    pub fn new(max_keys: usize) -> Self {
        Self {
            state: Arc::new(ExactInflightState {
                shards: std::array::from_fn(|_| {
                    AlignedShard::new(AHashMap::new())
                }),
                max_keys: max_keys.max(1),
                active_keys: AtomicUsize::new(0),
            }),
            hasher: RandomState::new(),
        }
    }

    /// Increments the active count for `key` and returns its RAII guard plus
    /// the updated concurrency value.
    pub fn incr(&self, key: &str) -> (ExactInflightGuard, isize) {
        let key_hash = self.hasher.hash_one(key);
        let shard_idx = (key_hash as usize) & (EXACT_INFLIGHT_SHARDS - 1);
        // Increment inside the shard lock so a concurrent Drop cannot observe
        // a zero count and remove the entry before this thread bumps it.
        let acquired = {
            let mut map = self.state.shards[shard_idx].lock();
            if let Some(existing) = map.get(&key_hash) {
                let value = existing.fetch_add(1, Ordering::AcqRel) + 1;
                Some((Arc::clone(existing), value))
            } else if self
                .state
                .active_keys
                .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                    (active < self.state.max_keys).then_some(active + 1)
                })
                .is_ok()
            {
                let entry = Arc::new(AtomicIsize::new(1));
                map.insert(key_hash, Arc::clone(&entry));
                Some((entry, 1))
            } else {
                None
            }
        };
        let Some((counter, value)) = acquired else {
            return (
                ExactInflightGuard {
                    state: Arc::clone(&self.state),
                    key_hash,
                    counter: None,
                },
                1,
            );
        };
        (
            ExactInflightGuard {
                state: Arc::clone(&self.state),
                key_hash,
                counter: Some(counter),
            },
            value,
        )
    }
}

impl Drop for ExactInflightGuard {
    fn drop(&mut self) {
        let Some(counter) = self.counter.take() else {
            return;
        };
        let remaining = counter.fetch_sub(1, Ordering::AcqRel) - 1;
        if remaining > 0 {
            return;
        }
        let shard_idx = (self.key_hash as usize) & (EXACT_INFLIGHT_SHARDS - 1);
        let mut map = self.state.shards[shard_idx].lock();
        if let Some(stored) = map.get(&self.key_hash)
            && Arc::ptr_eq(stored, &counter)
            && stored.load(Ordering::Acquire) <= 0
        {
            map.remove(&self.key_hash);
            self.state.active_keys.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

#[cfg(test)]
mod test {
    use super::TtlLruLimit;
    use pretty_assertions::assert_eq;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn test_ttl_lru_limit() {
        for limit in [
            TtlLruLimit::new(5, Duration::from_millis(500), 3),
            TtlLruLimit::new_compact(5, Duration::from_millis(500), 3),
        ] {
            let key = "abc";
            assert_eq!(true, limit.validate(key));
            limit.inc(key);
            limit.inc(key);
            assert_eq!(true, limit.validate(key));
            limit.inc(key);
            assert_eq!(false, limit.validate(key));
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !limit.validate(key) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(true, limit.validate(key));
            // The expired window was reset; the next increments open a new
            // one that fills up again.
            limit.inc(key);
            limit.inc(key);
            limit.inc(key);
            assert_eq!(false, limit.validate(key));
        }
    }

    /// Concurrent increments on one key must all count: the limit is
    /// reached exactly when the increments add up to it.
    #[test]
    fn test_concurrent_inc_loses_nothing() {
        let limit = Arc::new(TtlLruLimit::new(5, Duration::from_secs(10), 800));
        // The first increment inserts the entry; do it alone so the threads
        // below all bump the same counter.
        limit.inc("abc");
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let limit = limit.clone();
                std::thread::spawn(move || {
                    for _ in 0..100 {
                        limit.inc("abc");
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("thread");
        }
        // 801 >= 800: over the limit, which a lost increment would hide.
        assert_eq!(false, limit.validate("abc"));
    }

    #[test]
    fn test_exact_rate_high_cardinality_no_false_positive() {
        let rate = super::ExactRate::new(10_000, Duration::from_secs(60));
        for i in 0..3_000 {
            let key = format!("10.1.{}.{}", i / 256, i % 256);
            let (v1, reset1) = rate.observe_and_check(&key, 2.0);
            assert_eq!(1.0, v1, "{key}");
            assert_eq!(true, reset1 > 0);
            let (v2, _) = rate.observe_and_check(&key, 2.0);
            assert_eq!(2.0, v2, "{key}");
            let (v3, _) = rate.observe_and_check(&key, 2.0);
            assert_eq!(true, v3 > 2.0, "{key}");
        }
        // A key whose 3rd request was refused must still not pass on a 4th,
        // nor get over-counted indefinitely.
        let (v4, _) = rate.observe_and_check("10.1.0.1", 2.0);
        assert_eq!(true, v4 > 2.0 && v4 < 4.0);
    }

    #[test]
    fn test_exact_rate_current_rate_and_add_tokens() {
        let rate = super::ExactRate::new(128, Duration::from_secs(60));
        // Reading an unseen key does not mutate or insert into TinyUFO.
        assert_eq!((0.0, 0), rate.current_rate("tenant-a"));
        assert_eq!(
            true,
            rate.ufo.get(&rate.hasher.hash_one("tenant-a")).is_none()
        );

        // Adding zero tokens also leaves TinyUFO untouched.
        assert_eq!((0.0, 0), rate.add_tokens("tenant-a", 0));
        assert_eq!(
            true,
            rate.ufo.get(&rate.hasher.hash_one("tenant-a")).is_none()
        );

        // Post-debit accumulates token counts and reflects them in current_rate.
        let (after_first, reset1) = rate.add_tokens("tenant-a", 450);
        assert_eq!(450.0, after_first);
        assert_eq!(true, reset1 > 0);
        let (after_second, _) = rate.add_tokens("tenant-a", 550);
        assert_eq!(1000.0, after_second);
        let (current, reset2) = rate.current_rate("tenant-a");
        assert_eq!(1000.0, current);
        assert_eq!(true, reset2 > 0);

        // Distinct keys remain isolated.
        assert_eq!((0.0, 0), rate.current_rate("tenant-b"));
    }

    #[test]
    fn test_exact_inflight_guard_drop() {
        let inflight = super::ExactInflight::new(100);
        let (g1, v1) = inflight.incr("192.0.2.1");
        let (g2, v2) = inflight.incr("192.0.2.1");
        assert_eq!(1, v1);
        assert_eq!(2, v2);
        drop(g1);
        let (g3, v3) = inflight.incr("192.0.2.1");
        assert_eq!(2, v3);
        drop(g2);
        drop(g3);
        assert_eq!(
            0,
            inflight
                .state
                .active_keys
                .load(std::sync::atomic::Ordering::Relaxed)
        );
        let (_g4, v4) = inflight.incr("192.0.2.1");
        assert_eq!(1, v4);
    }

    #[test]
    fn test_exact_inflight_max_keys_saturation() {
        use std::sync::atomic::Ordering;

        let inflight = super::ExactInflight::new(4);
        let mut held = Vec::new();
        for i in 0..4 {
            let (guard, value) = inflight.incr(&format!("k{i}"));
            assert_eq!(1, value);
            assert_eq!(true, guard.counter.is_some());
            held.push(guard);
        }
        assert_eq!(4, inflight.state.active_keys.load(Ordering::Acquire));

        // Existing tracked key still increments accurately while saturated.
        let (k0_second, v_k0) = inflight.incr("k0");
        assert_eq!(2, v_k0);
        assert_eq!(true, k0_second.counter.is_some());
        assert_eq!(4, inflight.state.active_keys.load(Ordering::Acquire));

        // New distinct keys beyond `max_keys` fall back to unguarded count 1.
        let (overflow_a, v_a) = inflight.incr("overflow-a");
        let (overflow_a2, v_a2) = inflight.incr("overflow-a");
        let (overflow_b, v_b) = inflight.incr("overflow-b");
        assert_eq!(1, v_a);
        assert_eq!(1, v_a2);
        assert_eq!(1, v_b);
        assert_eq!(true, overflow_a.counter.is_none());
        assert_eq!(true, overflow_a2.counter.is_none());
        assert_eq!(true, overflow_b.counter.is_none());
        assert_eq!(4, inflight.state.active_keys.load(Ordering::Acquire));

        // Dropping unguarded overflow guards does not corrupt active_keys.
        drop(overflow_a);
        drop(overflow_a2);
        drop(overflow_b);
        assert_eq!(4, inflight.state.active_keys.load(Ordering::Acquire));

        // Freeing one tracked slot lets a previously unguarded key register.
        held.pop();
        assert_eq!(3, inflight.state.active_keys.load(Ordering::Acquire));
        let (admitted_1, v_admitted_1) = inflight.incr("overflow-a");
        let (admitted_2, v_admitted_2) = inflight.incr("overflow-a");
        assert_eq!(1, v_admitted_1);
        assert_eq!(2, v_admitted_2);
        assert_eq!(true, admitted_1.counter.is_some());
        assert_eq!(4, inflight.state.active_keys.load(Ordering::Acquire));

        drop(admitted_1);
        drop(admitted_2);
        drop(k0_second);
        drop(held);
        assert_eq!(0, inflight.state.active_keys.load(Ordering::Acquire));
        for shard in &inflight.state.shards {
            assert_eq!(true, shard.lock().is_empty());
        }
    }

    #[test]
    fn test_exact_inflight_multithreaded_incr_drop_races() {
        use std::sync::atomic::Ordering;

        // 1. Hot single-key churn: every live guard must stay anchored in its
        // shard map with count >= 1, and no orphaned counters may leak.
        let hot = Arc::new(super::ExactInflight::new(16));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let hot = Arc::clone(&hot);
                std::thread::spawn(move || {
                    for _ in 0..10_000 {
                        let (guard, value) = hot.incr("hot-key");
                        assert_eq!(true, value >= 1);
                        let Some(counter) = guard.counter.as_ref() else {
                            panic!("hot-key should remain tracked");
                        };
                        let shard_idx = (guard.key_hash as usize)
                            & (super::EXACT_INFLIGHT_SHARDS - 1);
                        let map = hot.state.shards[shard_idx].lock();
                        let stored = map
                            .get(&guard.key_hash)
                            .expect("live guard key missing from shard map");
                        assert_eq!(true, Arc::ptr_eq(stored, counter));
                        assert_eq!(true, stored.load(Ordering::Acquire) >= 1);
                        drop(map);
                        drop(guard);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("hot-key thread panicked");
        }
        assert_eq!(0, hot.state.active_keys.load(Ordering::Acquire));
        for shard in &hot.state.shards {
            assert_eq!(true, shard.lock().is_empty());
        }

        // 2. Multi-key contention across shards at max_keys saturation:
        // active_keys must stay <= max_keys and return cleanly to 0.
        let capped = Arc::new(super::ExactInflight::new(4));
        let threads: Vec<_> = (0..8)
            .map(|tid| {
                let capped = Arc::clone(&capped);
                std::thread::spawn(move || {
                    for i in 0..4_000 {
                        let key = format!("k-{}-{}", tid, i % 16);
                        let (guard, value) = capped.incr(&key);
                        assert_eq!(true, value >= 1);
                        assert_eq!(
                            true,
                            capped.state.active_keys.load(Ordering::Acquire)
                                <= 4
                        );
                        drop(guard);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("capped thread panicked");
        }
        assert_eq!(0, capped.state.active_keys.load(Ordering::Acquire));
        for shard in &capped.state.shards {
            assert_eq!(true, shard.lock().is_empty());
        }
    }

    #[test]
    fn test_exact_rate_clustered_delta_sync_and_window_merge() {
        let node_a = super::ExactRate::new_clustered(
            128,
            Duration::from_secs(60),
            "limit:api",
        );
        let node_b = super::ExactRate::new_clustered(
            128,
            Duration::from_secs(60),
            "limit:api",
        );
        let other_bucket = super::ExactRate::new_clustered(
            128,
            Duration::from_secs(60),
            "limit:other",
        );

        // Deterministic key hashing across instances with the same bucket,
        // and isolation across different buckets.
        assert_eq!(
            super::clustered_key_hash("limit:api", "tenant-1"),
            node_b.hash_key("tenant-1")
        );
        assert_ne!(
            node_a.hash_key("tenant-1"),
            other_bucket.hash_key("tenant-1")
        );

        // Allowed requests emit delta=1; rejected requests (> max) emit nothing.
        assert_eq!(true, node_a.observe_and_check("tenant-1", 2.0).0 <= 2.0);
        assert_eq!(true, node_a.observe_and_check("tenant-1", 2.0).0 <= 2.0);
        assert_eq!(true, node_a.observe_and_check("tenant-1", 2.0).0 > 2.0);
        node_a.add_tokens("token-1", 500);

        let deltas = node_a.drain_local_deltas();
        assert_eq!(2, deltas.len());
        assert!(node_a.drain_local_deltas().is_empty());

        let expected_tenant = deltas
            .iter()
            .find(|d| d.key_hash == node_a.hash_key("tenant-1"))
            .unwrap();
        assert_eq!(2, expected_tenant.delta);
        let expected_token = deltas
            .iter()
            .find(|d| d.key_hash == node_a.hash_key("token-1"))
            .unwrap();
        assert_eq!(500, expected_token.delta);

        // Merging on node_b updates current counts WITHOUT re-enqueuing outbound deltas.
        assert_eq!(2, node_b.merge_remote_deltas(&deltas));
        assert!(node_b.drain_local_deltas().is_empty());
        assert_eq!(500.0, node_b.current_rate("token-1").0);
        assert_eq!(true, node_b.observe_and_check("tenant-1", 2.0).0 > 2.0);
    }

    #[test]
    fn test_exact_rate_merge_remote_epochs_and_bounded_pending_deltas() {
        let rate = super::ExactRate::new_clustered(
            16,
            Duration::from_secs(10),
            "limit:epochs",
        );
        let local_epoch = super::now_ms() / rate.interval_ms();
        let key_hash = rate.hash_key("client-x");

        let applied = rate.merge_remote_deltas(&[
            // Previous window (epoch - 1): weighted into `prev` (< 1.0 unless fraction == 0).
            super::QuotaDelta {
                key_hash,
                epoch: local_epoch.saturating_sub(1),
                delta: 10,
            },
            // Minor clock skew (+1 epoch): accepted into `curr`.
            super::QuotaDelta {
                key_hash,
                epoch: local_epoch.saturating_add(1),
                delta: 4,
            },
            // Too old (epoch - 2) or huge future skew (+5) + zero delta: ignored.
            super::QuotaDelta {
                key_hash,
                epoch: local_epoch.saturating_sub(2),
                delta: 99,
            },
            super::QuotaDelta {
                key_hash,
                epoch: local_epoch.saturating_add(5),
                delta: 99,
            },
            super::QuotaDelta {
                key_hash,
                epoch: local_epoch,
                delta: 0,
            },
        ]);
        assert_eq!(2, applied);
        let (est, _) = rate.current_rate("client-x");
        assert_eq!(true, (4.0..=14.0).contains(&est), "est={est}");

        // Exceeding shard capacity drops overflow new keys without panicking or growing unboundedly.
        for i in 0..2_000 {
            rate.add_tokens(&format!("burst-{i}"), 1);
        }
        let drained = rate.drain_local_deltas();
        assert_eq!(true, drained.len() <= 16 * super::MIN_PENDING_PER_SHARD);
    }

    #[test]
    fn test_exact_rate_remote_flood_eviction_check() {
        let rate = super::ExactRate::new_clustered(
            16,
            Duration::from_secs(60),
            "limit:evict",
        );
        // Local key exceeds max = 2.0 and is rejected.
        assert_eq!(true, rate.observe_and_check("local-hot", 2.0).0 <= 2.0);
        assert_eq!(true, rate.observe_and_check("local-hot", 2.0).0 <= 2.0);
        assert_eq!(true, rate.observe_and_check("local-hot", 2.0).0 > 2.0);

        let local_epoch = super::now_ms() / rate.interval_ms();
        let remote_deltas: Vec<super::QuotaDelta> = (0..2_000)
            .map(|i| super::QuotaDelta {
                key_hash: rate.hash_key(&format!("remote-{i}")),
                epoch: local_epoch,
                delta: 1,
            })
            .collect();
        rate.merge_remote_deltas(&remote_deltas);

        assert_eq!(
            true,
            rate.observe_and_check("local-hot", 2.0).0 > 2.0,
            "local over-limit key was evicted by remote flood"
        );
    }

    fn stable_epoch_window(interval_ms: u64) -> u64 {
        let now = super::now_ms();
        let rem = now % interval_ms;
        if rem + 1_500 >= interval_ms {
            std::thread::sleep(Duration::from_millis(interval_ms - rem + 50));
        }
        super::now_ms() / interval_ms
    }

    #[test]
    fn test_exact_rate_merge_remote_deltas_clock_skew_boundaries() {
        let rate = super::ExactRate::new_clustered(
            64,
            Duration::from_secs(10),
            "limit:skew-boundary",
        );
        let local_epoch = stable_epoch_window(rate.interval_ms());
        assert_eq!(true, local_epoch >= 2);

        let key_hash = rate.hash_key("client-skew");
        // Seed local traffic in the previous epoch before the window rolls.
        let window = rate.get_or_insert(key_hash, local_epoch - 1);
        {
            let mut guard = window.lock();
            guard.prev = 99;
            guard.curr = 7;
        }

        // Exact out-of-window skew boundaries (+2 and -2) are rejected
        // without rolling or mutating the local window.
        assert_eq!(
            0,
            rate.merge_remote_deltas(&[
                super::QuotaDelta {
                    key_hash,
                    epoch: local_epoch + 2,
                    delta: 50,
                },
                super::QuotaDelta {
                    key_hash,
                    epoch: local_epoch - 2,
                    delta: 60,
                },
            ])
        );
        {
            let guard = window.lock();
            assert_eq!(local_epoch - 1, guard.epoch);
            assert_eq!(99, guard.prev);
            assert_eq!(7, guard.curr);
        }

        // `local_epoch - 1` rolls local `curr = 7` into `prev` and adds on top.
        assert_eq!(
            1,
            rate.merge_remote_deltas(&[super::QuotaDelta {
                key_hash,
                epoch: local_epoch - 1,
                delta: 11,
            }])
        );
        {
            let guard = window.lock();
            assert_eq!(local_epoch, guard.epoch);
            assert_eq!(18, guard.prev);
            assert_eq!(0, guard.curr);
        }

        // `local_epoch` merges into `curr` while preserving `prev`.
        assert_eq!(
            1,
            rate.merge_remote_deltas(&[super::QuotaDelta {
                key_hash,
                epoch: local_epoch,
                delta: 3,
            }])
        );
        {
            let guard = window.lock();
            assert_eq!(local_epoch, guard.epoch);
            assert_eq!(18, guard.prev);
            assert_eq!(3, guard.curr);
        }

        // `local_epoch + 1` (+1 clock skew) merges into `curr` while preserving `prev`.
        assert_eq!(
            1,
            rate.merge_remote_deltas(&[super::QuotaDelta {
                key_hash,
                epoch: local_epoch + 1,
                delta: 5,
            }])
        );
        {
            let guard = window.lock();
            assert_eq!(local_epoch, guard.epoch);
            assert_eq!(18, guard.prev);
            assert_eq!(8, guard.curr);
        }

        assert_eq!(true, rate.drain_local_deltas().is_empty());
    }

    #[test]
    fn test_exact_rate_requeue_local_deltas_filters_and_merges() {
        let rate = super::ExactRate::new_clustered(
            64,
            Duration::from_secs(10),
            "limit:requeue-local",
        );
        let local_epoch = stable_epoch_window(rate.interval_ms());
        assert_eq!(true, local_epoch >= 2);

        let hash_a = rate.hash_key("tenant-a");
        let hash_b = rate.hash_key("tenant-b");

        // Record local usage in `local_epoch` so requeue merges onto it.
        rate.add_tokens("tenant-a", 4);
        rate.requeue_local_deltas(&[
            super::QuotaDelta {
                key_hash: hash_a,
                epoch: local_epoch,
                delta: 6,
            },
            super::QuotaDelta {
                key_hash: hash_a,
                epoch: local_epoch - 1,
                delta: 9,
            },
            super::QuotaDelta {
                key_hash: hash_b,
                epoch: local_epoch - 1,
                delta: 3,
            },
            // Older than `local_epoch.saturating_sub(1)`: dropped.
            super::QuotaDelta {
                key_hash: hash_a,
                epoch: local_epoch - 2,
                delta: 99,
            },
            // Zero delta: dropped.
            super::QuotaDelta {
                key_hash: hash_b,
                epoch: local_epoch,
                delta: 0,
            },
        ]);

        let drained = rate.drain_local_deltas();
        assert_eq!(3, drained.len());
        let find = |epoch: u64, key_hash: u64| {
            drained
                .iter()
                .find(|d| d.epoch == epoch && d.key_hash == key_hash)
                .map(|d| d.delta)
        };
        assert_eq!(Some(10), find(local_epoch, hash_a));
        assert_eq!(Some(9), find(local_epoch - 1, hash_a));
        assert_eq!(Some(3), find(local_epoch - 1, hash_b));
        assert_eq!(None, find(local_epoch - 2, hash_a));
        assert_eq!(None, find(local_epoch, hash_b));
        assert_eq!(true, rate.drain_local_deltas().is_empty());

        // Requeuing only stale or zero deltas leaves pending empty.
        rate.requeue_local_deltas(&[
            super::QuotaDelta {
                key_hash: hash_a,
                epoch: local_epoch - 2,
                delta: 12,
            },
            super::QuotaDelta {
                key_hash: hash_a,
                epoch: local_epoch,
                delta: 0,
            },
        ]);
        assert_eq!(true, rate.drain_local_deltas().is_empty());
    }

    #[test]
    fn test_aligned_shards_and_parking_lot_locks() {
        assert_eq!(128, align_of::<super::AlignedShard<()>>());
        let tracker = super::PendingDeltaTracker::new(256);
        let addr0 = std::ptr::from_ref(&tracker.shards[0]) as usize;
        let addr1 = std::ptr::from_ref(&tracker.shards[1]) as usize;
        assert_eq!(true, addr1.saturating_sub(addr0) >= 128);
        assert_eq!(0, addr0 % 128);
        assert_eq!(0, addr1 % 128);

        let inflight = super::ExactInflight::new(64);
        let inf0 = std::ptr::from_ref(&inflight.state.shards[0]) as usize;
        let inf1 = std::ptr::from_ref(&inflight.state.shards[1]) as usize;
        assert_eq!(true, inf1.saturating_sub(inf0) >= 128);
        assert_eq!(0, inf0 % 128);

        let rate = super::ExactRate::new(64, Duration::from_secs(60));
        let init0 = std::ptr::from_ref(&rate.init_locks[0]) as usize;
        let init1 = std::ptr::from_ref(&rate.init_locks[1]) as usize;
        assert_eq!(true, init1.saturating_sub(init0) >= 128);
        assert_eq!(0, init0 % 128);
    }

    #[test]
    fn test_exact_seconds_to_reset_and_window_roll_to_multi_epoch_gap() {
        // 1. exact_seconds_to_reset branches: empty, prev-only, active curr, sub-second floor.
        assert_eq!(
            0,
            super::exact_seconds_to_reset(Duration::from_secs(60), 0, 0, 0.5)
        );
        assert_eq!(
            45,
            super::exact_seconds_to_reset(Duration::from_secs(60), 10, 0, 0.25)
        );
        assert_eq!(
            1,
            super::exact_seconds_to_reset(
                Duration::from_secs(60),
                10,
                0,
                0.999
            )
        );
        assert_eq!(
            105,
            super::exact_seconds_to_reset(Duration::from_secs(60), 0, 5, 0.25)
        );
        assert_eq!(
            120,
            super::exact_seconds_to_reset(Duration::from_secs(60), 3, 5, 0.0)
        );
        assert_eq!(
            1,
            super::exact_seconds_to_reset(
                Duration::from_millis(200),
                0,
                1,
                0.5
            )
        );

        // 2. ExactRateWindow::roll_to same/past epoch, single-step roll, and multi-epoch idle gap.
        let mut w = super::ExactRateWindow {
            epoch: 10,
            prev: 4,
            curr: 12,
        };
        // Earlier or equal epoch is a no-op.
        w.roll_to(9);
        assert_eq!((10, 4, 12), (w.epoch, w.prev, w.curr));
        w.roll_to(10);
        assert_eq!((10, 4, 12), (w.epoch, w.prev, w.curr));

        // Adjacent epoch (+1) shifts curr into prev.
        w.roll_to(11);
        assert_eq!((11, 12, 0), (w.epoch, w.prev, w.curr));

        // Multi-epoch idle gap (+3 from 11 -> 14) zeroes both prev and curr.
        w.curr = 25;
        w.roll_to(14);
        assert_eq!((14, 0, 0), (w.epoch, w.prev, w.curr));
    }
}
