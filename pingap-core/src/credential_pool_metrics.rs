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

use crate::now_ms;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};

/// Healthy vs cooled key counts for a credential pool at a point in time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CredentialPoolHealthSnapshot {
    /// Number of credentials currently eligible for selection.
    pub healthy: u64,
    /// Number of credentials currently in temporary cooldown.
    pub cooled: u64,
}

/// Telemetry source exposed by a credential pool so metrics collectors can read
/// its live key health without introducing crate dependency cycles.
pub trait CredentialPoolMetricsSource: Send + Sync {
    /// Returns the pool's `(healthy, cooled)` key counts at `now_ms`.
    fn snapshot(&self, now_ms: u64) -> CredentialPoolHealthSnapshot;
}

static CREDENTIAL_POOLS: LazyLock<
    Mutex<HashMap<String, Weak<dyn CredentialPoolMetricsSource>>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Uncommitted `Credential Pool` telemetry registration token produced by
/// [`stage_credential_pool_metrics`].
///
/// Dropping this token without calling [`Self::commit`] leaves the active
/// `Credential Pool` health snapshot registry untouched.
#[must_use = "staged credential pool metrics registration does nothing unless committed"]
pub struct StagedCredentialPoolMetrics {
    pool_id: String,
    source: Weak<dyn CredentialPoolMetricsSource>,
}

impl StagedCredentialPoolMetrics {
    /// Publishes this weak metrics source into the live telemetry table.
    pub fn commit(self) {
        let mut pools =
            CREDENTIAL_POOLS.lock().unwrap_or_else(|e| e.into_inner());
        pools.insert(self.pool_id, self.source);
    }
}

/// Stages a credential pool metrics source under `pool_id` without mutating
/// [`credential_pool_health_snapshots`] until [`StagedCredentialPoolMetrics::commit`]
/// is invoked.
pub fn stage_credential_pool_metrics(
    pool_id: impl Into<String>,
    source: Weak<dyn CredentialPoolMetricsSource>,
) -> StagedCredentialPoolMetrics {
    StagedCredentialPoolMetrics {
        pool_id: pool_id.into(),
        source,
    }
}

/// Registers a credential pool metrics source under `pool_id` using a weak
/// reference so dropped or replaced pools are pruned automatically on refresh.
pub fn register_credential_pool_metrics(
    pool_id: impl Into<String>,
    source: Weak<dyn CredentialPoolMetricsSource>,
) {
    stage_credential_pool_metrics(pool_id, source).commit();
}

/// Collects `(pool_id, health_snapshot)` for all live registered credential
/// pools while pruning any entries whose underlying pool has been dropped.
pub fn credential_pool_health_snapshots()
-> Vec<(String, CredentialPoolHealthSnapshot)> {
    let live: Vec<(String, Arc<dyn CredentialPoolMetricsSource>)> = {
        let mut pools =
            CREDENTIAL_POOLS.lock().unwrap_or_else(|e| e.into_inner());
        let mut active = Vec::with_capacity(pools.len());
        pools.retain(|pool_id, weak| {
            let Some(source) = weak.upgrade() else {
                return false;
            };
            active.push((pool_id.clone(), source));
            true
        });
        active
    };
    let now = now_ms();
    let mut snapshots: Vec<(String, CredentialPoolHealthSnapshot)> = live
        .into_iter()
        .map(|(pool_id, source)| (pool_id, source.snapshot(now)))
        .collect();
    snapshots.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    snapshots
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestPoolSource {
        healthy: AtomicU64,
        cooled: AtomicU64,
    }

    impl CredentialPoolMetricsSource for TestPoolSource {
        fn snapshot(&self, _now_ms: u64) -> CredentialPoolHealthSnapshot {
            CredentialPoolHealthSnapshot {
                healthy: self.healthy.load(Ordering::Relaxed),
                cooled: self.cooled.load(Ordering::Relaxed),
            }
        }
    }

    #[test]
    fn test_credential_pool_metrics_registry_and_pruning() {
        let prefix = format!("test_pool_reg_{}", std::process::id());
        let kept_id = format!("{prefix}_kept");
        let gone_id = format!("{prefix}_gone");

        let kept = Arc::new(TestPoolSource {
            healthy: AtomicU64::new(3),
            cooled: AtomicU64::new(1),
        });
        let gone = Arc::new(TestPoolSource {
            healthy: AtomicU64::new(0),
            cooled: AtomicU64::new(2),
        });

        register_credential_pool_metrics(
            kept_id.clone(),
            Arc::downgrade(&kept) as Weak<dyn CredentialPoolMetricsSource>,
        );
        register_credential_pool_metrics(
            gone_id.clone(),
            Arc::downgrade(&gone) as Weak<dyn CredentialPoolMetricsSource>,
        );

        let snap1 = credential_pool_health_snapshots();
        assert_eq!(
            Some(&(
                kept_id.clone(),
                CredentialPoolHealthSnapshot {
                    healthy: 3,
                    cooled: 1
                }
            )),
            snap1.iter().find(|(id, _)| id == &kept_id)
        );
        assert_eq!(
            Some(&(
                gone_id.clone(),
                CredentialPoolHealthSnapshot {
                    healthy: 0,
                    cooled: 2
                }
            )),
            snap1.iter().find(|(id, _)| id == &gone_id)
        );

        // Mutating counts reflects live state and dropping `gone` prunes it.
        kept.healthy.store(2, Ordering::Relaxed);
        kept.cooled.store(2, Ordering::Relaxed);
        drop(gone);

        let snap2 = credential_pool_health_snapshots();
        assert_eq!(
            Some(&(
                kept_id.clone(),
                CredentialPoolHealthSnapshot {
                    healthy: 2,
                    cooled: 2
                }
            )),
            snap2.iter().find(|(id, _)| id == &kept_id)
        );
        assert_eq!(None, snap2.iter().find(|(id, _)| id == &gone_id));
        let pools = CREDENTIAL_POOLS.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(false, pools.contains_key(&gone_id));
    }

    #[test]
    fn test_stage_credential_pool_metrics_only_publishes_on_commit() {
        let pool_id = format!("test_pool_staged_{}", std::process::id());
        let src = Arc::new(TestPoolSource {
            healthy: AtomicU64::new(4),
            cooled: AtomicU64::new(1),
        });
        let staged = stage_credential_pool_metrics(
            pool_id.clone(),
            Arc::downgrade(&src) as Weak<dyn CredentialPoolMetricsSource>,
        );
        drop(staged);
        assert_eq!(
            None,
            credential_pool_health_snapshots()
                .into_iter()
                .find(|(id, _)| id == &pool_id)
        );

        stage_credential_pool_metrics(
            pool_id.clone(),
            Arc::downgrade(&src) as Weak<dyn CredentialPoolMetricsSource>,
        )
        .commit();
        assert_eq!(
            Some((
                pool_id.clone(),
                CredentialPoolHealthSnapshot {
                    healthy: 4,
                    cooled: 1,
                }
            )),
            credential_pool_health_snapshots()
                .into_iter()
                .find(|(id, _)| id == &pool_id)
        );
    }
}
