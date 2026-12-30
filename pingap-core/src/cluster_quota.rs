// Copyright 2024-2026 Tree xie.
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

use super::{ExactRate, QuotaDelta};
use ahash::{AHashMap, AHashSet};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const MAX_SEEN_EVENT_IDS: usize = 4_096;
const MAX_RETIRED_DELTAS_PER_BUCKET: usize = 4_096;

/// Wire payload broadcast over the cluster event bus carrying batched local
/// quota deltas for one registered bucket (`limit:<name>` or `token_quota:<name>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterQuotaEvent {
    /// Unique identifier of the emitting Pingap process for self-echo filtering.
    pub origin: String,
    /// Monotonically increasing per-origin sequence identifier for duplicate
    /// event filtering (`0` when unspecified by older peers or tests).
    #[serde(default)]
    pub event_id: u64,
    /// Logical bucket key shared by instances running identical plugin config.
    pub bucket: String,
    /// Sliding window interval length in milliseconds; mismatches are ignored.
    pub interval_ms: u64,
    /// Accumulated positive request/token deltas per `(key_hash, epoch)`.
    pub deltas: Vec<QuotaDelta>,
}

struct RegisteredQuota {
    interval_ms: u64,
    sync_interval: Duration,
    rate: Weak<ExactRate>,
    last_flushed: Instant,
}

struct SeenQuotaEvents {
    order: VecDeque<u128>,
    set: AHashSet<u128>,
}

impl SeenQuotaEvents {
    fn new() -> Self {
        Self {
            order: VecDeque::with_capacity(MAX_SEEN_EVENT_IDS),
            set: AHashSet::with_capacity(MAX_SEEN_EVENT_IDS),
        }
    }

    fn insert_if_new(&mut self, digest: u128) -> bool {
        if self.set.contains(&digest) {
            return false;
        }
        if self.order.len() >= MAX_SEEN_EVENT_IDS
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        self.order.push_back(digest);
        self.set.insert(digest);
        true
    }
}

fn event_fingerprint(event: &ClusterQuotaEvent) -> u128 {
    let mut hasher = Sha256::new();
    if event.event_id != 0 {
        hasher.update(b"id");
        hasher.update(event.origin.len().to_be_bytes());
        hasher.update(event.origin.as_bytes());
        hasher.update(event.event_id.to_be_bytes());
    } else {
        hasher.update(b"legacy");
        hasher.update(event.origin.len().to_be_bytes());
        hasher.update(event.origin.as_bytes());
        hasher.update(event.bucket.len().to_be_bytes());
        hasher.update(event.bucket.as_bytes());
        hasher.update(event.interval_ms.to_be_bytes());
        hasher.update(event.deltas.len().to_be_bytes());
        for d in &event.deltas {
            hasher.update(d.key_hash.to_be_bytes());
            hasher.update(d.epoch.to_be_bytes());
            hasher.update(d.delta.to_be_bytes());
        }
    }
    let digest = hasher.finalize();
    u128::from_be_bytes(digest[..16].try_into().unwrap_or([0u8; 16]))
}

type RetiredBucketKey = (String, u64);

fn merge_delta_vec(target: &mut Vec<QuotaDelta>, incoming: &[QuotaDelta]) {
    if incoming.is_empty() {
        return;
    }
    let mut index: AHashMap<(u64, u64), usize> = target
        .iter()
        .enumerate()
        .map(|(i, item)| ((item.epoch, item.key_hash), i))
        .collect();
    for item in incoming {
        if item.delta == 0 {
            continue;
        }
        let key = (item.epoch, item.key_hash);
        if let Some(&idx) = index.get(&key) {
            target[idx].delta = target[idx].delta.saturating_add(item.delta);
        } else if target.len() < MAX_RETIRED_DELTAS_PER_BUCKET {
            let idx = target.len();
            target.push(*item);
            index.insert(key, idx);
        }
    }
}

/// Uncommitted `Cluster Quota Sync` reservation produced by
/// [`ClusterQuotaRegistry::stage`].
///
/// Dropping this token without calling [`Self::commit`] leaves the registry
/// untouched: existing `sync_interval` settings stay unchanged, newly allocated
/// [`ExactRate`] trackers are never attached, and `wakeup` is not notified.
#[must_use = "staged cluster quota registration does nothing unless committed"]
pub struct StagedClusterQuota {
    registry: Arc<ClusterQuotaRegistry>,
    bucket: String,
    sync_interval: Duration,
    rate: Arc<ExactRate>,
}

impl StagedClusterQuota {
    /// Atomically attaches `rate` (if unattached) and inserts or updates the
    /// live bucket entry's `sync_interval` inside [`ClusterQuotaRegistry`],
    /// waking background flushers when a new entry is added or an existing
    /// `sync_interval` is shortened.
    pub fn commit(self) {
        self.rate.attach_registry(&self.registry);
        let notify = self.registry.upsert_staged_quota(
            self.bucket,
            self.sync_interval,
            &self.rate,
        );
        if notify {
            self.registry.wakeup.notify_one();
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static ON_LOCKED_UPGRADE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[inline]
fn notify_test_locked_upgrade() {
    #[cfg(test)]
    {
        let cb = ON_LOCKED_UPGRADE.with(|hook| hook.borrow_mut().take());
        if let Some(cb) = cb {
            cb();
        }
    }
}

/// Process-local registry tracking cluster-synced [`ExactRate`] instances for
/// periodic delta draining and incoming peer delta merging.
pub struct ClusterQuotaRegistry {
    entries: Mutex<AHashMap<String, Vec<RegisteredQuota>>>,
    retired: Mutex<AHashMap<RetiredBucketKey, Vec<QuotaDelta>>>,
    seen: Mutex<SeenQuotaEvents>,
    next_event_id: AtomicU64,
    wakeup: Notify,
}

impl Default for ClusterQuotaRegistry {
    fn default() -> Self {
        Self::new()
    }
}

struct DueHandles {
    due_handles: Vec<(String, Arc<ExactRate>)>,
    min_wait: Option<Duration>,
    live_buckets: AHashSet<RetiredBucketKey>,
}

impl ClusterQuotaRegistry {
    /// Creates an empty [`ClusterQuotaRegistry`].
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(AHashMap::new()),
            retired: Mutex::new(AHashMap::new()),
            seen: Mutex::new(SeenQuotaEvents::new()),
            next_event_id: AtomicU64::new(1),
            wakeup: Notify::new(),
        }
    }

    /// Registers a weak handle to `rate` under `bucket` to be drained every
    /// `sync_interval`. Duplicate `Arc` registrations and dropped plugins are
    /// ignored/pruned automatically.
    pub fn register(
        &self,
        bucket: impl Into<String>,
        sync_interval: Duration,
        rate: &Arc<ExactRate>,
    ) {
        let bucket = bucket.into();
        let sync_interval = sync_interval.max(Duration::from_millis(10));
        let weak_rate = Arc::downgrade(rate);
        {
            let mut guard = self.entries.lock();
            let list = guard.entry(bucket).or_default();
            list.retain(|entry| entry.rate.strong_count() > 0);
            if list
                .iter()
                .any(|entry| Weak::ptr_eq(&entry.rate, &weak_rate))
            {
                return;
            }
            list.push(RegisteredQuota {
                interval_ms: rate.interval_ms(),
                sync_interval,
                rate: weak_rate,
                last_flushed: Instant::now(),
            });
        }
        self.wakeup.notify_one();
    }

    fn find_compatible_rate(
        &self,
        bucket: &str,
        target_interval_ms: u64,
        target_cap: usize,
    ) -> Option<Arc<ExactRate>> {
        let mut keep_alive: Vec<Arc<ExactRate>> = Vec::new();
        let mut guard = self.entries.lock();
        let list = guard.get_mut(bucket)?;
        list.retain(|entry| entry.rate.strong_count() > 0);
        for entry in list.iter() {
            if entry.interval_ms == target_interval_ms
                && let Some(existing) = entry.rate.upgrade()
            {
                if existing.max_keys() == target_cap {
                    return Some(existing);
                }
                keep_alive.push(existing);
                notify_test_locked_upgrade();
            }
        }
        None
    }

    fn upsert_staged_quota(
        &self,
        bucket: String,
        sync_interval: Duration,
        rate: &Arc<ExactRate>,
    ) -> bool {
        let weak_rate = Arc::downgrade(rate);
        let mut guard = self.entries.lock();
        let list = guard.entry(bucket).or_default();
        list.retain(|entry| entry.rate.strong_count() > 0);
        for entry in list.iter_mut() {
            if Weak::ptr_eq(&entry.rate, &weak_rate) {
                let shortened = sync_interval < entry.sync_interval;
                entry.sync_interval = sync_interval;
                return shortened;
            }
        }
        list.push(RegisteredQuota {
            interval_ms: rate.interval_ms(),
            sync_interval,
            rate: weak_rate,
            last_flushed: Instant::now(),
        });
        true
    }

    /// Stages reuse of a compatible live [`ExactRate`] under `bucket` (when
    /// `interval` and `max_keys` match) or allocation of a fresh unattached
    /// clustered [`ExactRate`] candidate without mutating live registry state.
    ///
    /// Returns `(rate, staged)`. Registry mutations (`attach_registry`, bucket
    /// registration, `sync_interval` updates, and `wakeup` notifications) occur
    /// only when [`StagedClusterQuota::commit`] is called.
    pub fn stage(
        self: &Arc<Self>,
        bucket: impl Into<String>,
        sync_interval: Duration,
        max_keys: usize,
        interval: Duration,
    ) -> (Arc<ExactRate>, StagedClusterQuota) {
        let bucket = bucket.into();
        let sync_interval = sync_interval.max(Duration::from_millis(10));
        let target_interval_ms = u64::try_from(interval.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let target_cap = max_keys.max(1);

        let rate = self
            .find_compatible_rate(&bucket, target_interval_ms, target_cap)
            .unwrap_or_else(|| {
                Arc::new(ExactRate::new_clustered(
                    max_keys,
                    interval,
                    bucket.clone(),
                ))
            });
        let staged = StagedClusterQuota {
            registry: Arc::clone(self),
            bucket,
            sync_interval,
            rate: Arc::clone(&rate),
        };
        (rate, staged)
    }

    /// Reuses an existing live [`ExactRate`] registered under `bucket` when
    /// `interval` and `max_keys` match, or creates, attaches, and registers a
    /// new clustered [`ExactRate`].
    ///
    /// Reusing compatible instances preserves in-flight counts and pending
    /// local deltas across hot reloads that only tweak thresholds or responses.
    pub fn register_or_get(
        self: &Arc<Self>,
        bucket: impl Into<String>,
        sync_interval: Duration,
        max_keys: usize,
        interval: Duration,
    ) -> Arc<ExactRate> {
        let (rate, staged) =
            self.stage(bucket, sync_interval, max_keys, interval);
        staged.commit();
        rate
    }

    fn live_rates_for(
        &self,
        bucket: &str,
        interval_ms: u64,
    ) -> Vec<Arc<ExactRate>> {
        let mut keep_alive: Vec<Arc<ExactRate>> = Vec::new();
        let mut live = Vec::new();
        let mut guard = self.entries.lock();
        let Some(list) = guard.get_mut(bucket) else {
            return live;
        };
        list.retain(|entry| {
            let Some(rate) = entry.rate.upgrade() else {
                return false;
            };
            if entry.interval_ms == interval_ms {
                live.push(rate);
            } else {
                keep_alive.push(rate);
                notify_test_locked_upgrade();
            }
            true
        });
        if list.is_empty() {
            guard.remove(bucket);
        }
        live
    }

    /// Mirrors unsent local deltas from a dropped [`ExactRate`] into any
    /// surviving sibling instances and buffers them for the next cluster flush.
    pub(crate) fn record_retired_deltas(
        &self,
        bucket: &str,
        interval_ms: u64,
        deltas: Vec<QuotaDelta>,
    ) {
        if deltas.is_empty() {
            return;
        }
        for sibling in self.live_rates_for(bucket, interval_ms) {
            sibling.merge_remote_deltas(&deltas);
        }
        {
            let mut retired = self.retired.lock();
            let entry = retired
                .entry((bucket.to_string(), interval_ms))
                .or_default();
            merge_delta_vec(entry, &deltas);
        }
        self.wakeup.notify_one();
    }

    /// Re-enqueues outbound events that could not be published (or were
    /// drained just before a failure) back into matching local trackers and
    /// marks their buckets immediately due for retry after cooldown.
    pub fn requeue_events(&self, events: &[ClusterQuotaEvent]) {
        if events.is_empty() {
            return;
        }
        let now = Instant::now();
        for event in events {
            if event.deltas.is_empty() {
                continue;
            }
            let mut keep_alive: Vec<Arc<ExactRate>> = Vec::new();
            let target = {
                let mut guard = self.entries.lock();
                guard.get_mut(&event.bucket).and_then(|list| {
                    let mut chosen = None;
                    list.retain_mut(|entry| {
                        let Some(rate) = entry.rate.upgrade() else {
                            return false;
                        };
                        if entry.interval_ms == event.interval_ms {
                            entry.last_flushed = now
                                .checked_sub(entry.sync_interval)
                                .unwrap_or(now);
                            if chosen.is_none() {
                                chosen = Some(rate);
                            } else {
                                keep_alive.push(rate);
                                notify_test_locked_upgrade();
                            }
                        } else {
                            keep_alive.push(rate);
                            notify_test_locked_upgrade();
                        }
                        true
                    });
                    chosen
                })
            };
            if let Some(rate) = target {
                rate.requeue_local_deltas(&event.deltas);
            } else {
                let mut retired = self.retired.lock();
                let entry = retired
                    .entry((event.bucket.clone(), event.interval_ms))
                    .or_default();
                merge_delta_vec(entry, &event.deltas);
            }
        }
    }

    fn push_chunked_events(
        &self,
        origin: &str,
        bucket: &str,
        interval_ms: u64,
        deltas: &[QuotaDelta],
        chunk_size: usize,
        events: &mut Vec<ClusterQuotaEvent>,
    ) {
        for chunk in deltas.chunks(chunk_size) {
            let event_id = self.next_event_id.fetch_add(1, Ordering::Relaxed);
            events.push(ClusterQuotaEvent {
                origin: origin.to_string(),
                event_id,
                bucket: bucket.to_string(),
                interval_ms,
                deltas: chunk.to_vec(),
            });
        }
    }

    fn collect_due_handles(&self, now: Instant) -> DueHandles {
        let mut keep_alive: Vec<Arc<ExactRate>> = Vec::new();
        let mut due_handles = Vec::new();
        let mut min_wait = None;
        let mut live_buckets = AHashSet::new();
        let mut guard = self.entries.lock();
        guard.retain(|bucket, list| {
            list.retain_mut(|entry| {
                let Some(rate) = entry.rate.upgrade() else {
                    return false;
                };
                live_buckets.insert((bucket.clone(), entry.interval_ms));
                let elapsed = now.saturating_duration_since(entry.last_flushed);
                if elapsed >= entry.sync_interval {
                    entry.last_flushed = now;
                    due_handles.push((bucket.clone(), rate));
                    update_min_wait(&mut min_wait, entry.sync_interval);
                } else {
                    update_min_wait(
                        &mut min_wait,
                        entry.sync_interval - elapsed,
                    );
                    keep_alive.push(rate);
                    notify_test_locked_upgrade();
                }
                true
            });
            !list.is_empty()
        });
        DueHandles {
            due_handles,
            min_wait,
            live_buckets,
        }
    }

    fn take_retired_for_flush(
        &self,
        due_keys: &AHashSet<RetiredBucketKey>,
        live_buckets: &AHashSet<RetiredBucketKey>,
    ) -> Vec<(RetiredBucketKey, Vec<QuotaDelta>)> {
        let mut retired = self.retired.lock();
        let keys_to_drain: Vec<RetiredBucketKey> = retired
            .keys()
            .filter(|k| due_keys.contains(*k) || !live_buckets.contains(*k))
            .cloned()
            .collect();
        keys_to_drain
            .into_iter()
            .filter_map(|k| retired.remove(&k).map(|d| (k, d)))
            .collect()
    }

    /// Drains any registered buckets whose `sync_interval` has elapsed since the
    /// previous flush, returning chunked outbound [`ClusterQuotaEvent`] batches
    /// plus the shortest remaining delay until the next due flush.
    pub fn drain_due(
        &self,
        origin: &str,
        max_deltas_per_event: usize,
    ) -> (Vec<ClusterQuotaEvent>, Option<Duration>) {
        let DueHandles {
            due_handles,
            min_wait,
            live_buckets,
        } = self.collect_due_handles(Instant::now());
        let chunk_size = max_deltas_per_event.max(1);
        let mut events = Vec::new();
        let mut due_keys = AHashSet::new();
        for (bucket, rate) in due_handles {
            let interval_ms = rate.interval_ms();
            due_keys.insert((bucket.clone(), interval_ms));
            let deltas = rate.drain_local_deltas();
            if deltas.is_empty() {
                continue;
            }
            for sibling in self.live_rates_for(&bucket, interval_ms) {
                if !Arc::ptr_eq(&sibling, &rate) {
                    sibling.merge_remote_deltas(&deltas);
                }
            }
            self.push_chunked_events(
                origin,
                &bucket,
                interval_ms,
                &deltas,
                chunk_size,
                &mut events,
            );
        }

        for ((bucket, interval_ms), deltas) in
            self.take_retired_for_flush(&due_keys, &live_buckets)
        {
            if !deltas.is_empty() {
                self.push_chunked_events(
                    origin,
                    &bucket,
                    interval_ms,
                    &deltas,
                    chunk_size,
                    &mut events,
                );
            }
        }
        (events, min_wait)
    }

    /// Applies an incoming [`ClusterQuotaEvent`] to matching live local
    /// [`ExactRate`] instances sharing the same `bucket` and `interval_ms`,
    /// returning the count of applied delta items.
    pub fn apply_event(&self, event: &ClusterQuotaEvent) -> usize {
        if event.deltas.is_empty() {
            return 0;
        }
        let targets = self.live_rates_for(&event.bucket, event.interval_ms);
        if targets.is_empty() {
            return 0;
        }
        let digest = event_fingerprint(event);
        if !self.seen.lock().insert_if_new(digest) {
            return 0;
        }

        let mut total_applied = 0usize;
        for rate in targets {
            total_applied = total_applied
                .saturating_add(rate.merge_remote_deltas(&event.deltas));
        }
        total_applied
    }

    /// Returns the async notification handle signaled when new buckets register.
    pub fn wakeup(&self) -> &Notify {
        &self.wakeup
    }

    /// Returns the count of active buckets currently holding live references.
    pub fn active_buckets(&self) -> usize {
        let mut guard = self.entries.lock();
        guard.retain(|_, list| {
            list.retain(|entry| entry.rate.strong_count() > 0);
            !list.is_empty()
        });
        guard.len()
    }
}

fn update_min_wait(min_wait: &mut Option<Duration>, candidate: Duration) {
    *min_wait = Some(match *min_wait {
        Some(current) => current.min(candidate),
        None => candidate,
    });
}

static GLOBAL_CLUSTER_QUOTA_REGISTRY: LazyLock<Arc<ClusterQuotaRegistry>> =
    LazyLock::new(|| Arc::new(ClusterQuotaRegistry::new()));

/// Returns the process-wide [`ClusterQuotaRegistry`] shared by built-in
/// rate/token quota plugins and the background cluster sync service.
pub fn global_cluster_quota_registry() -> Arc<ClusterQuotaRegistry> {
    Arc::clone(&GLOBAL_CLUSTER_QUOTA_REGISTRY)
}

/// Registers `rate` into the process-wide [`ClusterQuotaRegistry`].
pub fn register_cluster_quota(
    bucket: impl Into<String>,
    sync_interval: Duration,
    rate: &Arc<ExactRate>,
) {
    GLOBAL_CLUSTER_QUOTA_REGISTRY.register(bucket, sync_interval, rate);
}

/// Drains due events from the process-wide [`ClusterQuotaRegistry`].
pub fn drain_due_cluster_quota_events(
    origin: &str,
    max_deltas_per_event: usize,
) -> (Vec<ClusterQuotaEvent>, Option<Duration>) {
    GLOBAL_CLUSTER_QUOTA_REGISTRY.drain_due(origin, max_deltas_per_event)
}

/// Applies an inbound peer [`ClusterQuotaEvent`] against the process-wide
/// [`ClusterQuotaRegistry`].
pub fn apply_cluster_quota_event(event: &ClusterQuotaEvent) -> usize {
    GLOBAL_CLUSTER_QUOTA_REGISTRY.apply_event(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_registry_register_prune_chunk_and_cross_apply() {
        let reg_a = ClusterQuotaRegistry::new();
        let reg_b = ClusterQuotaRegistry::new();

        let rate_a = Arc::new(ExactRate::new_clustered(
            128,
            Duration::from_secs(60),
            "limit:edge",
        ));
        let rate_b = Arc::new(ExactRate::new_clustered(
            128,
            Duration::from_secs(60),
            "limit:edge",
        ));
        let ephemeral = Arc::new(ExactRate::new_clustered(
            64,
            Duration::from_secs(30),
            "limit:temp",
        ));

        reg_a.register("limit:edge", Duration::from_millis(20), &rate_a);
        // Duplicate registration is deduplicated cleanly.
        reg_a.register("limit:edge", Duration::from_millis(20), &rate_a);
        reg_a.register("limit:temp", Duration::from_millis(20), &ephemeral);
        assert_eq!(2, reg_a.active_buckets());

        drop(ephemeral);
        assert_eq!(1, reg_a.active_buckets());

        reg_b.register("limit:edge", Duration::from_millis(20), &rate_b);

        rate_a.add_tokens("k1", 10);
        rate_a.add_tokens("k2", 20);
        rate_a.add_tokens("k3", 30);

        std::thread::sleep(Duration::from_millis(25));
        let (events, next_wait) = reg_a.drain_due("node-a", 2);
        assert_eq!(2, events.len());
        assert_ne!(0, events[0].event_id);
        assert_ne!(events[0].event_id, events[1].event_id);
        assert_eq!(true, next_wait.is_some());

        let applied: usize =
            events.iter().map(|ev| reg_b.apply_event(ev)).sum();
        assert_eq!(3, applied);
        assert_eq!(10.0, rate_b.current_rate("k1").0);
        assert_eq!(20.0, rate_b.current_rate("k2").0);
        assert_eq!(30.0, rate_b.current_rate("k3").0);

        // Replaying the same event_id is ignored.
        assert_eq!(0, reg_b.apply_event(&events[0]));
        assert_eq!(10.0, rate_b.current_rate("k1").0);

        // Mismatched interval_ms event is ignored safely.
        let wrong_interval = ClusterQuotaEvent {
            origin: "node-a".to_string(),
            event_id: 99,
            bucket: "limit:edge".to_string(),
            interval_ms: 1_000,
            deltas: events[0].deltas.clone(),
        };
        assert_eq!(0, reg_b.apply_event(&wrong_interval));
    }

    #[test]
    fn test_register_or_get_reuses_compatible_and_mirrors_on_drop() {
        let reg = Arc::new(ClusterQuotaRegistry::new());
        let first = reg.register_or_get(
            "token_quota:chat",
            Duration::from_millis(20),
            64,
            Duration::from_secs(60),
        );
        let same = reg.register_or_get(
            "token_quota:chat",
            Duration::from_millis(20),
            64,
            Duration::from_secs(60),
        );
        assert_eq!(true, Arc::ptr_eq(&first, &same));
        drop(same);

        // Changing `max_keys` creates a new instance while keeping both in sync.
        let resized = reg.register_or_get(
            "token_quota:chat",
            Duration::from_millis(20),
            128,
            Duration::from_secs(60),
        );
        assert_eq!(false, Arc::ptr_eq(&first, &resized));

        // In-flight debit on old instance before drop is mirrored into `resized`
        // AND preserved in outbound `drain_due`.
        first.add_tokens("tenant-1", 42);
        drop(first);
        assert_eq!(42.0, resized.current_rate("tenant-1").0);

        std::thread::sleep(Duration::from_millis(25));
        let (events, _) = reg.drain_due("node-a", 10);
        assert_eq!(1, events.len());
        assert_eq!(42, events[0].deltas[0].delta);
    }

    #[test]
    fn test_requeue_events_restores_deltas_and_due_readiness() {
        let reg = ClusterQuotaRegistry::new();
        let rate = Arc::new(ExactRate::new_clustered(
            64,
            Duration::from_secs(60),
            "limit:requeue",
        ));
        reg.register("limit:requeue", Duration::from_secs(60), &rate);
        rate.add_tokens("k1", 5);
        let deltas = rate.drain_local_deltas();
        assert_eq!(1, deltas.len());

        reg.requeue_events(&[ClusterQuotaEvent {
            origin: "node-a".to_string(),
            event_id: 7,
            bucket: "limit:requeue".to_string(),
            interval_ms: 60_000,
            deltas,
        }]);
        let (drained, _) = reg.drain_due("node-a", 10);
        assert_eq!(1, drained.len());
        assert_eq!(5, drained[0].deltas[0].delta);
    }

    fn avoid_epoch_edge(interval_ms: u64) {
        let rem = crate::now_ms() % interval_ms;
        if rem + 1_500 >= interval_ms {
            std::thread::sleep(Duration::from_millis(interval_ms - rem + 50));
        }
    }

    #[test]
    fn test_legacy_zero_event_id_content_fingerprint_dedup() {
        let interval = Duration::from_secs(300);
        avoid_epoch_edge(300_000);

        let reg = ClusterQuotaRegistry::new();
        let rate = Arc::new(ExactRate::new_clustered(
            64,
            interval,
            "limit:legacy-dedup",
        ));
        reg.register("limit:legacy-dedup", Duration::from_secs(60), &rate);

        let peer_rate =
            ExactRate::new_clustered(64, interval, "limit:legacy-dedup");
        peer_rate.add_tokens("k1", 5);
        let deltas_a = peer_rate.drain_local_deltas();

        let ev_a = ClusterQuotaEvent {
            origin: "legacy-node".to_string(),
            event_id: 0,
            bucket: "limit:legacy-dedup".to_string(),
            interval_ms: 300_000,
            deltas: deltas_a,
        };
        assert_eq!(1, reg.apply_event(&ev_a));
        assert_eq!(5.0, rate.current_rate("k1").0);

        // Duplicate legacy `event_id == 0` with identical `(origin, bucket, interval_ms, deltas)` is dropped.
        assert_eq!(0, reg.apply_event(&ev_a));
        assert_eq!(5.0, rate.current_rate("k1").0);

        // Different `deltas` from the same origin with `event_id == 0` still apply.
        peer_rate.add_tokens("k1", 8);
        let deltas_b = peer_rate.drain_local_deltas();
        let ev_b = ClusterQuotaEvent {
            origin: "legacy-node".to_string(),
            event_id: 0,
            bucket: "limit:legacy-dedup".to_string(),
            interval_ms: 300_000,
            deltas: deltas_b,
        };
        assert_eq!(1, reg.apply_event(&ev_b));
        assert_eq!(13.0, rate.current_rate("k1").0);
        assert_eq!(0, reg.apply_event(&ev_b));
    }

    #[test]
    fn test_seen_event_ids_bounded_fifo_eviction() {
        assert_eq!(4_096, MAX_SEEN_EVENT_IDS);

        let interval = Duration::from_secs(300);
        avoid_epoch_edge(300_000);

        let reg = ClusterQuotaRegistry::new();
        let rate =
            Arc::new(ExactRate::new_clustered(64, interval, "limit:fifo"));
        reg.register("limit:fifo", Duration::from_secs(60), &rate);

        let peer_rate = ExactRate::new_clustered(64, interval, "limit:fifo");
        peer_rate.add_tokens("fifo-key", 1);
        let deltas = peer_rate.drain_local_deltas();
        let make_event = |event_id: u64| ClusterQuotaEvent {
            origin: "peer-fifo".to_string(),
            event_id,
            bucket: "limit:fifo".to_string(),
            interval_ms: 300_000,
            deltas: deltas.clone(),
        };

        for event_id in 1..=4_100_u64 {
            assert_eq!(1, reg.apply_event(&make_event(event_id)));
        }

        // Most recent and 5th event remain in the 4,096-entry FIFO set.
        assert_eq!(0, reg.apply_event(&make_event(4_100)));
        assert_eq!(0, reg.apply_event(&make_event(5)));

        // Oldest 4 (`1..=4`) were evicted and succeed when re-seen while `4_100` stays deduplicated.
        for evicted_id in 1..=4_u64 {
            assert_eq!(1, reg.apply_event(&make_event(evicted_id)));
        }
        assert_eq!(0, reg.apply_event(&make_event(4_100)));
        assert_eq!(4_104.0, rate.current_rate("fifo-key").0);
    }

    #[test]
    fn test_requeue_events_retired_bucket_fallback_when_handle_dropped() {
        let reg = ClusterQuotaRegistry::new();
        let rate = Arc::new(ExactRate::new_clustered(
            64,
            Duration::from_secs(60),
            "limit:retired-fallback",
        ));
        reg.register(
            "limit:retired-fallback",
            Duration::from_millis(10),
            &rate,
        );
        rate.add_tokens("k1", 15);

        std::thread::sleep(Duration::from_millis(20));
        let (outbound, _) = reg.drain_due("node-a", 10);
        assert_eq!(1, outbound.len());
        assert_eq!(15, outbound[0].deltas[0].delta);

        // Drop the live bucket handle before requeue so `requeue_events` buffers into `self.retired`.
        drop(rate);
        assert_eq!(0, reg.active_buckets());

        reg.requeue_events(&outbound);
        let mut extra = outbound[0].clone();
        extra.event_id = 99;
        extra.deltas[0].delta = 5;
        reg.requeue_events(&[extra]);

        let (re_emitted, next_wait) = reg.drain_due("node-a", 10);
        assert_eq!(1, re_emitted.len());
        assert_eq!("limit:retired-fallback", re_emitted[0].bucket);
        assert_eq!(60_000, re_emitted[0].interval_ms);
        assert_eq!(20, re_emitted[0].deltas[0].delta);
        assert_eq!(None, next_wait);

        let (empty, _) = reg.drain_due("node-a", 10);
        assert_eq!(true, empty.is_empty());
    }

    #[test]
    fn test_stage_without_commit_leaves_registry_and_sync_interval_untouched() {
        let reg = Arc::new(ClusterQuotaRegistry::new());

        // 1. Dropping an uncommitted newly staged bucket leaves `active_buckets == 0`
        // and dropping the candidate `ExactRate` does not populate `retired`.
        let (uncommitted_rate, uncommitted_token) = reg.stage(
            "token_quota:chat",
            Duration::from_millis(50),
            64,
            Duration::from_secs(60),
        );
        uncommitted_rate.add_tokens("tenant-uncommitted", 25);
        drop(uncommitted_token);
        drop(uncommitted_rate);
        assert_eq!(0, reg.active_buckets());
        let (drained, _) = reg.drain_due("node-a", 10);
        assert_eq!(true, drained.is_empty());

        // 2. Commit registers the live bucket with sync_interval = 500ms.
        let (live_rate, commit_token) = reg.stage(
            "token_quota:chat",
            Duration::from_millis(500),
            64,
            Duration::from_secs(60),
        );
        commit_token.commit();
        assert_eq!(1, reg.active_buckets());

        // 3. Re-staging the compatible live bucket with a shorter sync_interval
        // and dropping without commit preserves the existing 500ms interval.
        let (reused, aborted_token) = reg.stage(
            "token_quota:chat",
            Duration::from_millis(20),
            64,
            Duration::from_secs(60),
        );
        assert_eq!(true, Arc::ptr_eq(&live_rate, &reused));
        drop(aborted_token);

        std::thread::sleep(Duration::from_millis(40));
        live_rate.add_tokens("tenant-live", 9);
        let (events, next_wait) = reg.drain_due("node-a", 10);
        assert_eq!(true, events.is_empty());
        assert_eq!(
            true,
            next_wait.is_some_and(|w| w > Duration::from_millis(50))
        );

        // 4. Committing the shortened sync_interval updates the live entry.
        let (_, shortened_token) = reg.stage(
            "token_quota:chat",
            Duration::from_millis(15),
            64,
            Duration::from_secs(60),
        );
        shortened_token.commit();
        std::thread::sleep(Duration::from_millis(25));
        let (shortened_events, _) = reg.drain_due("node-a", 10);
        assert_eq!(1, shortened_events.len());
        assert_eq!(9, shortened_events[0].deltas[0].delta);
    }

    #[test]
    fn test_registry_drop_during_locked_scan_does_not_deadlock_and_preserves_deltas()
     {
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc;

        fn run_with_watchdog(f: impl FnOnce() + Send + 'static) {
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                f();
                let _ = tx.send(());
            });
            rx.recv_timeout(Duration::from_secs(2))
                .expect("registry operation deadlocked during ExactRate::drop");
        }

        // 1. `collect_due_handles`: non-due upgraded `Arc` drops after `guard`.
        run_with_watchdog(|| {
            let reg = Arc::new(ClusterQuotaRegistry::new());
            let rate = reg.register_or_get(
                "limit:deadlock-collect",
                Duration::from_secs(60),
                64,
                Duration::from_secs(60),
            );
            rate.add_tokens("k-collect", 11);
            let slot = Arc::new(Mutex::new(Some(rate)));
            let fired = Arc::new(AtomicBool::new(false));
            let slot_c = Arc::clone(&slot);
            let fired_c = Arc::clone(&fired);
            ON_LOCKED_UPGRADE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let dropped = slot_c.lock().take();
                    drop(dropped);
                    fired_c.store(true, Ordering::SeqCst);
                }));
            });

            let due = reg.collect_due_handles(Instant::now());
            assert_eq!(true, due.due_handles.is_empty());
            assert_eq!(true, fired.load(Ordering::SeqCst));
            assert_eq!(0, reg.active_buckets());

            let (events, _) = reg.drain_due("node-a", 10);
            assert_eq!(1, events.len());
            assert_eq!("limit:deadlock-collect", events[0].bucket);
            assert_eq!(11, events[0].deltas[0].delta);
        });

        // 2. `find_compatible_rate`: non-matching capacity upgraded `Arc` drops after `guard`.
        run_with_watchdog(|| {
            let reg = Arc::new(ClusterQuotaRegistry::new());
            let rate = reg.register_or_get(
                "limit:deadlock-find",
                Duration::from_secs(60),
                64,
                Duration::from_secs(60),
            );
            rate.add_tokens("k-find", 23);
            let slot = Arc::new(Mutex::new(Some(rate)));
            let fired = Arc::new(AtomicBool::new(false));
            let slot_c = Arc::clone(&slot);
            let fired_c = Arc::clone(&fired);
            ON_LOCKED_UPGRADE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let dropped = slot_c.lock().take();
                    drop(dropped);
                    fired_c.store(true, Ordering::SeqCst);
                }));
            });

            assert_eq!(
                true,
                reg.find_compatible_rate("limit:deadlock-find", 60_000, 128)
                    .is_none()
            );
            assert_eq!(true, fired.load(Ordering::SeqCst));
            assert_eq!(0, reg.active_buckets());

            let (events, _) = reg.drain_due("node-a", 10);
            assert_eq!(1, events.len());
            assert_eq!("limit:deadlock-find", events[0].bucket);
            assert_eq!(23, events[0].deltas[0].delta);
        });

        // 3. `live_rates_for`: mismatched interval upgraded `Arc` drops after `guard`.
        run_with_watchdog(|| {
            let reg = Arc::new(ClusterQuotaRegistry::new());
            let rate = reg.register_or_get(
                "limit:deadlock-live",
                Duration::from_secs(60),
                64,
                Duration::from_secs(30),
            );
            rate.add_tokens("k-live", 37);
            let slot = Arc::new(Mutex::new(Some(rate)));
            let fired = Arc::new(AtomicBool::new(false));
            let slot_c = Arc::clone(&slot);
            let fired_c = Arc::clone(&fired);
            ON_LOCKED_UPGRADE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let dropped = slot_c.lock().take();
                    drop(dropped);
                    fired_c.store(true, Ordering::SeqCst);
                }));
            });

            let matched = reg.live_rates_for("limit:deadlock-live", 60_000);
            assert_eq!(true, matched.is_empty());
            assert_eq!(true, fired.load(Ordering::SeqCst));
            assert_eq!(0, reg.active_buckets());

            let (events, _) = reg.drain_due("node-a", 10);
            assert_eq!(1, events.len());
            assert_eq!("limit:deadlock-live", events[0].bucket);
            assert_eq!(37, events[0].deltas[0].delta);
        });

        // 4. `requeue_events` + `register` + `upsert_staged_quota` with mixed entries.
        run_with_watchdog(|| {
            let reg = Arc::new(ClusterQuotaRegistry::new());
            let rate = reg.register_or_get(
                "limit:deadlock-requeue",
                Duration::from_secs(60),
                64,
                Duration::from_secs(30),
            );
            rate.add_tokens("k-requeue", 41);
            let other = Arc::new(ExactRate::new_clustered(
                64,
                Duration::from_secs(60),
                "limit:deadlock-requeue",
            ));
            reg.register(
                "limit:deadlock-requeue",
                Duration::from_secs(60),
                &other,
            );
            let (_, staged) = reg.stage(
                "limit:deadlock-requeue",
                Duration::from_secs(15),
                128,
                Duration::from_secs(60),
            );
            staged.commit();

            let slot = Arc::new(Mutex::new(Some(rate)));
            let fired = Arc::new(AtomicBool::new(false));
            let slot_c = Arc::clone(&slot);
            let fired_c = Arc::clone(&fired);
            ON_LOCKED_UPGRADE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let dropped = slot_c.lock().take();
                    drop(dropped);
                    fired_c.store(true, Ordering::SeqCst);
                }));
            });

            other.add_tokens("k-other", 1);
            let deltas = other.drain_local_deltas();
            reg.requeue_events(&[ClusterQuotaEvent {
                origin: "node-a".to_string(),
                event_id: 1,
                bucket: "limit:deadlock-requeue".to_string(),
                interval_ms: 60_000,
                deltas,
            }]);
            assert_eq!(true, fired.load(Ordering::SeqCst));

            let (events, _) = reg.drain_due("node-a", 10);
            assert_eq!(2, events.len());
            assert_eq!(
                true,
                events.iter().any(|ev| {
                    ev.interval_ms == 30_000 && ev.deltas[0].delta == 41
                })
            );
        });
    }
}
