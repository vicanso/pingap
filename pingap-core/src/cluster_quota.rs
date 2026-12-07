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
use ahash::AHashMap;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Wire payload broadcast over the cluster event bus carrying batched local
/// quota deltas for one registered bucket (`limit:<name>` or `token_quota:<name>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterQuotaEvent {
    /// Unique identifier of the emitting Pingap process for self-echo filtering.
    pub origin: String,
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

/// Process-local registry tracking cluster-synced [`ExactRate`] instances for
/// periodic delta draining and incoming peer delta merging.
pub struct ClusterQuotaRegistry {
    entries: Mutex<AHashMap<String, Vec<RegisteredQuota>>>,
    wakeup: Notify,
}

impl Default for ClusterQuotaRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterQuotaRegistry {
    /// Creates an empty [`ClusterQuotaRegistry`].
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(AHashMap::new()),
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
        {
            let mut guard =
                self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let list = guard.entry(bucket).or_default();
            list.retain(|entry| entry.rate.strong_count() > 0);
            if list.iter().any(|entry| {
                entry
                    .rate
                    .upgrade()
                    .is_some_and(|existing| Arc::ptr_eq(&existing, rate))
            }) {
                return;
            }
            list.push(RegisteredQuota {
                interval_ms: rate.interval_ms(),
                sync_interval,
                rate: Arc::downgrade(rate),
                last_flushed: Instant::now(),
            });
        }
        self.wakeup.notify_one();
    }

    /// Drains any registered buckets whose `sync_interval` has elapsed since the
    /// previous flush, returning chunked outbound [`ClusterQuotaEvent`] batches
    /// plus the shortest remaining delay until the next due flush.
    pub fn drain_due(
        &self,
        origin: &str,
        max_deltas_per_event: usize,
    ) -> (Vec<ClusterQuotaEvent>, Option<Duration>) {
        let now = Instant::now();
        let mut due_handles: Vec<(String, Arc<ExactRate>)> = Vec::new();
        let mut min_wait: Option<Duration> = None;

        {
            let mut guard =
                self.entries.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|bucket, list| {
                list.retain_mut(|entry| {
                    let Some(rate) = entry.rate.upgrade() else {
                        return false;
                    };
                    let elapsed =
                        now.saturating_duration_since(entry.last_flushed);
                    if elapsed >= entry.sync_interval {
                        entry.last_flushed = now;
                        due_handles.push((bucket.clone(), rate));
                        update_min_wait(&mut min_wait, entry.sync_interval);
                    } else {
                        update_min_wait(
                            &mut min_wait,
                            entry.sync_interval - elapsed,
                        );
                    }
                    true
                });
                !list.is_empty()
            });
        }

        let chunk_size = max_deltas_per_event.max(1);
        let mut events = Vec::new();
        for (bucket, rate) in due_handles {
            let deltas = rate.drain_local_deltas();
            if deltas.is_empty() {
                continue;
            }
            let interval_ms = rate.interval_ms();
            for chunk in deltas.chunks(chunk_size) {
                events.push(ClusterQuotaEvent {
                    origin: origin.to_string(),
                    bucket: bucket.clone(),
                    interval_ms,
                    deltas: chunk.to_vec(),
                });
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
        let targets: Vec<Arc<ExactRate>> = {
            let mut guard =
                self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let Some(list) = guard.get_mut(&event.bucket) else {
                return 0;
            };
            let mut live = Vec::new();
            list.retain(|entry| {
                let Some(rate) = entry.rate.upgrade() else {
                    return false;
                };
                if entry.interval_ms == event.interval_ms {
                    live.push(rate);
                }
                true
            });
            if list.is_empty() {
                guard.remove(&event.bucket);
            }
            live
        };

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
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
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
        assert_eq!(true, next_wait.is_some());

        let applied: usize =
            events.iter().map(|ev| reg_b.apply_event(ev)).sum();
        assert_eq!(3, applied);
        assert_eq!(10.0, rate_b.current_rate("k1").0);
        assert_eq!(20.0, rate_b.current_rate("k2").0);
        assert_eq!(30.0, rate_b.current_rate("k3").0);

        // Mismatched interval_ms event is ignored safely.
        let wrong_interval = ClusterQuotaEvent {
            origin: "node-a".to_string(),
            bucket: "limit:edge".to_string(),
            interval_ms: 1_000,
            deltas: events[0].deltas.clone(),
        };
        assert_eq!(0, reg_b.apply_event(&wrong_interval));
    }
}
