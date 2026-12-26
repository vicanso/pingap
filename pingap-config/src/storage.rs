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

use crate::{Error, EventObserver, Observer};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

type Result<T, E = Error> = std::result::Result<T, E>;

/// Maximum number of full-config snapshots retained per configuration store.
pub const MAX_CONFIG_SNAPSHOTS: usize = 20;

/// A persisted full-configuration snapshot stored outside live config keys.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct ConfigSnapshot {
    pub id: String,
    pub created_at: u64,
    pub source: String,
    pub remark: String,
    pub hash: String,
    pub lines: usize,
    pub toml: String,
}

pub(crate) fn cmp_snapshots_newest_first(
    a: &ConfigSnapshot,
    b: &ConfigSnapshot,
) -> std::cmp::Ordering {
    fn id_seq(id: &str) -> u64 {
        id.rsplit_once('-')
            .and_then(|(_, seq)| seq.parse::<u64>().ok())
            .unwrap_or(0)
    }
    b.created_at
        .cmp(&a.created_at)
        .then_with(|| id_seq(&b.id).cmp(&id_seq(&a.id)))
        .then_with(|| b.id.cmp(&a.id))
}

pub(crate) fn sort_snapshots_newest_first(items: &mut [ConfigSnapshot]) {
    items.sort_by(cmp_snapshots_newest_first);
}

/// Guard returned by [`Storage::try_acquire_lock`].
///
/// Calling [`StorageLock::release`] explicitly revokes the underlying lease
/// right away; dropping the guard without awaiting still aborts the keep-alive
/// task so the lease expires automatically after its TTL.
pub struct StorageLock {
    release: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    abort: Option<tokio::task::AbortHandle>,
}

impl StorageLock {
    /// A lock that does nothing on release (for single-node backends such as
    /// file or memory storage).
    pub fn noop() -> Self {
        Self {
            release: None,
            abort: None,
        }
    }

    /// Creates a lock backed by a keep-alive task and an async release action.
    pub fn new(
        release: Pin<Box<dyn Future<Output = ()> + Send>>,
        abort: tokio::task::AbortHandle,
    ) -> Self {
        Self {
            release: Some(release),
            abort: Some(abort),
        }
    }

    /// Explicitly stops keep-alive and releases the lock in storage.
    pub async fn release(mut self) {
        if let Some(abort) = self.abort.take() {
            abort.abort();
        }
        if let Some(fut) = self.release.take() {
            fut.await;
        }
    }
}

impl Drop for StorageLock {
    fn drop(&mut self) {
        if let Some(abort) = self.abort.take() {
            abort.abort();
        }
    }
}

#[derive(Debug, Clone)]
pub struct History {
    pub data: String,
    pub created_at: u64,
}

/// A single stored configuration item together with an optional backend
/// optimistic-concurrency revision token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEntry {
    pub value: Option<String>,
    pub revision: Option<u64>,
}

/// Expected backend revision for a single storage key checked atomically
/// before committing a delta (`0` asserts the key does not exist).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageRevisionGuard {
    pub key: String,
    pub expected_revision: u64,
}

/// Single key-level mutation emitted by a delta commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageDeltaOp {
    Put { key: String, value: String },
    Delete { key: String },
}

/// Outcome of an atomic delta commit against storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasCommitOutcome {
    Committed,
    Conflict,
}

#[async_trait]
pub trait Storage: Send + Sync {
    /// fetch from storage
    async fn fetch(&self, key: &str) -> Result<String>;

    /// save to storage
    async fn save(&self, key: &str, value: &str) -> Result<()>;

    /// delete from storage
    async fn delete(&self, key: &str) -> Result<()>;

    /// Fetches a single entry along with a backend-specific revision token when
    /// supported (`Some(0)` means the key currently does not exist).
    async fn fetch_entry(&self, key: &str) -> Result<StoredEntry> {
        let data = self.fetch(key).await?;
        Ok(StoredEntry {
            value: (!data.is_empty()).then_some(data),
            revision: None,
        })
    }

    /// Saves `key` only if the backend revision still matches `expected_revision`
    /// (`Some(0)` means absent). Returns `Ok(false)` on concurrent modification.
    async fn save_if_revision(
        &self,
        key: &str,
        value: &str,
        _expected_revision: Option<u64>,
    ) -> Result<bool> {
        self.save(key, value).await?;
        Ok(true)
    }

    /// Deletes `key` only if the backend revision still matches
    /// `expected_revision` (`Some(0)` succeeds if absent). Returns `Ok(false)` on
    /// concurrent modification.
    async fn delete_if_revision(
        &self,
        key: &str,
        _expected_revision: Option<u64>,
    ) -> Result<bool> {
        self.delete(key).await?;
        Ok(true)
    }

    /// Lists every key under `prefix`, recursively, as paths relative to the
    /// storage root.
    ///
    /// Only the file backend has anything to report: this is how a layout
    /// migration finds the files that a different `ConfigMode` (or a hand
    /// organised layout) wrote. Backends whose layout cannot drift return
    /// nothing.
    async fn list_keys(&self, _prefix: &str) -> Result<Vec<String>> {
        Ok(vec![])
    }

    /// Removes `key` after preserving its current value.
    ///
    /// Returns a human readable description of where the value went, so the
    /// caller can report it. Unlike [`Storage::delete`] this removes something
    /// the user never asked to remove, so losing it silently is not
    /// acceptable; a backend that cannot preserve the value has to say so in
    /// the description it returns.
    async fn retire(&self, key: &str) -> Result<String> {
        self.delete(key).await?;
        Ok(format!("{key} (removed)"))
    }

    /// Fails when nothing can be saved to this storage, with the reason.
    /// For a caller that is about to do something costly whose result has
    /// to be stored.
    fn ensure_writable(&self) -> Result<()> {
        Ok(())
    }

    fn support_observer(&self) -> bool {
        false
    }
    fn support_history(&self) -> bool {
        false
    }
    async fn fetch_history(&self, _key: &str) -> Result<Option<Vec<History>>> {
        Ok(None)
    }
    /// Sets up a watch on the config path to observe changes
    /// Note: May miss changes if processing takes too long between updates
    /// Should be used with periodic full fetches to ensure consistency
    async fn observe(&self) -> Result<Observer> {
        Ok(Observer {
            etcd_watch_stream: None,
            _etcd_client: None,
        })
    }

    /// Attempts to acquire a distributed advisory lock for `key` with the
    /// given `ttl`. Returns `Ok(Some(lock))` when acquired, `Ok(None)` when
    /// another instance currently holds it. Single-node backends return a
    /// no-op lock immediately.
    async fn try_acquire_lock(
        &self,
        _key: &str,
        _ttl: Duration,
    ) -> Result<Option<StorageLock>> {
        Ok(Some(StorageLock::noop()))
    }

    /// Whether this backend supports cluster event publish/subscribe.
    fn support_events(&self) -> bool {
        false
    }

    /// Publishes an ephemeral event payload on `channel` with a lease TTL.
    async fn publish_event(
        &self,
        _channel: &str,
        _payload: &str,
        _ttl: Duration,
    ) -> Result<()> {
        Ok(())
    }

    /// Opens a live subscription stream for events on `channel`.
    async fn subscribe_events(
        &self,
        _channel: &str,
    ) -> Result<Option<EventObserver>> {
        Ok(None)
    }

    /// Whether this backend persists full-config snapshots across restarts.
    fn support_snapshots(&self) -> bool {
        false
    }

    /// Loads persisted full-config snapshots, ordered newest first.
    async fn load_snapshots(&self) -> Result<Vec<ConfigSnapshot>> {
        Ok(vec![])
    }

    /// Persists `snapshot` and trims older snapshots beyond `keep`.
    async fn save_snapshot(
        &self,
        _snapshot: &ConfigSnapshot,
        _keep: usize,
    ) -> Result<()> {
        Ok(())
    }

    /// Loads all keys with per-item backend revisions when the backend tracks
    /// item-level revisions (`EtcdStorage`). Returns `Ok(None)` when not supported.
    async fn fetch_all_entries(
        &self,
    ) -> Result<Option<BTreeMap<String, StoredEntry>>> {
        Ok(None)
    }

    /// Applies `ops` atomically against `guards` (`0` = absent, `> 0` =
    /// expected `mod_revision`). Returns `Ok(CasCommitOutcome::Conflict)` on race.
    async fn commit_cas_delta(
        &self,
        _guards: &[StorageRevisionGuard],
        ops: &[StorageDeltaOp],
    ) -> Result<CasCommitOutcome> {
        for op in ops {
            match op {
                StorageDeltaOp::Put { key, value } => {
                    self.save(key, value).await?;
                },
                StorageDeltaOp::Delete { key } => {
                    self.delete(key).await?;
                },
            }
        }
        Ok(CasCommitOutcome::Committed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    struct MinimalStorage {
        data: Mutex<HashMap<String, String>>,
    }

    #[async_trait]
    impl Storage for MinimalStorage {
        async fn fetch(&self, key: &str) -> Result<String> {
            Ok(self
                .data
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .unwrap_or_default())
        }
        async fn save(&self, key: &str, value: &str) -> Result<()> {
            self.data
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
            Ok(())
        }
        async fn delete(&self, key: &str) -> Result<()> {
            self.data.lock().unwrap().remove(key);
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_storage_lock_release_and_drop() {
        StorageLock::noop().release().await;

        let released = Arc::new(AtomicBool::new(false));
        let released_flag = released.clone();
        let keepalive = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let lock = StorageLock::new(
            Box::pin(async move {
                released_flag.store(true, Ordering::SeqCst);
            }),
            keepalive.abort_handle(),
        );
        lock.release().await;
        assert_eq!(true, released.load(Ordering::SeqCst));
        let join_err = keepalive.await.unwrap_err();
        assert_eq!(true, join_err.is_cancelled());

        let keepalive_drop = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let lock_drop =
            StorageLock::new(Box::pin(async {}), keepalive_drop.abort_handle());
        drop(lock_drop);
        let join_err = keepalive_drop.await.unwrap_err();
        assert_eq!(true, join_err.is_cancelled());
    }

    #[tokio::test]
    async fn test_storage_trait_defaults() {
        let storage = MinimalStorage {
            data: Mutex::new(HashMap::new()),
        };

        assert_eq!(
            StoredEntry {
                value: None,
                revision: None,
            },
            storage.fetch_entry("k").await.unwrap()
        );
        assert_eq!(
            true,
            storage.save_if_revision("k", "v", Some(0)).await.unwrap()
        );
        assert_eq!(
            StoredEntry {
                value: Some("v".to_string()),
                revision: None,
            },
            storage.fetch_entry("k").await.unwrap()
        );
        assert_eq!(true, storage.list_keys("").await.unwrap().is_empty());
        assert_eq!("k (removed)", storage.retire("k").await.unwrap().as_str());
        assert_eq!(true, storage.fetch("k").await.unwrap().is_empty());
        assert_eq!(true, storage.delete_if_revision("k", None).await.unwrap());
        assert_eq!(true, storage.ensure_writable().is_ok());
        assert_eq!(false, storage.support_observer());
        assert_eq!(false, storage.support_history());
        assert_eq!(true, storage.fetch_history("k").await.unwrap().is_none());
        let observer = storage.observe().await.unwrap();
        assert_eq!(true, observer.etcd_watch_stream.is_none());
        assert_eq!(
            true,
            storage
                .try_acquire_lock("k", Duration::from_secs(5))
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(false, storage.support_events());
        assert_eq!(
            true,
            storage
                .publish_event("chan", "payload", Duration::from_secs(5))
                .await
                .is_ok()
        );
        assert_eq!(
            true,
            storage.subscribe_events("chan").await.unwrap().is_none()
        );
        assert_eq!(false, storage.support_snapshots());
        assert_eq!(true, storage.load_snapshots().await.unwrap().is_empty());
        assert_eq!(
            true,
            storage
                .save_snapshot(
                    &ConfigSnapshot {
                        id: "1-1".to_string(),
                        created_at: 1,
                        source: "manual".to_string(),
                        remark: String::new(),
                        hash: "abc".to_string(),
                        lines: 1,
                        toml: String::new(),
                    },
                    MAX_CONFIG_SNAPSHOTS,
                )
                .await
                .is_ok()
        );
    }

    #[test]
    fn test_cmp_and_sort_snapshots_newest_first() {
        let make = |id: &str, created_at: u64, toml: &str| ConfigSnapshot {
            id: id.to_string(),
            created_at,
            source: "manual".to_string(),
            remark: String::new(),
            hash: "h".to_string(),
            lines: 1,
            toml: toml.to_string(),
        };

        // Identical snapshots return Ordering::Equal without violating strict weak ordering.
        let same_a = make("1000-2", 1000, "[basic]");
        let same_b = make("1000-2", 1000, "[basic]");
        assert_eq!(
            std::cmp::Ordering::Equal,
            cmp_snapshots_newest_first(&same_a, &same_b)
        );

        let mut list = vec![
            make("1000-2", 1000, "a"),
            make("1000-10", 1000, "b"),
            make("900-99", 900, "c"),
            make("snap_a", 1000, "d"),
            make("snap_b", 1000, "e"),
            same_a,
            same_b,
            make("1001-1", 1001, "f"),
        ];
        sort_snapshots_newest_first(&mut list);
        let ids: Vec<&str> = list.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            vec![
                "1001-1", "1000-10", "1000-2", "1000-2", "1000-2", "snap_b",
                "snap_a", "900-99",
            ],
            ids
        );
    }
}
