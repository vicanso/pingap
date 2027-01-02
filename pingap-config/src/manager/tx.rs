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

use super::{
    CommitOptions, CommitReceipt, ConfigDelta, ConfigManager, ConfigMode,
    EntryKey, PingapTomlConfig, Result, SECTION_CATEGORIES,
    check_entry_condition, compute_toml_delta, entry_conflict_error,
    format_item_toml_config, section_map, to_string_pretty,
};
use crate::storage::{CasCommitOutcome, StorageDeltaOp, StorageRevisionGuard};
use crate::{
    Category, ConflictDetail, EntryCondition, Error, entry_digest_from_toml,
};
use std::collections::{BTreeMap, HashSet};
use toml::{Value, map::Map};

/// Exclusive write-locked configuration transaction capturing the baseline
/// stored document and optional per-key backend revisions.
pub struct ConfigWriteTx<'a> {
    pub(super) manager: &'a ConfigManager,
    pub(super) _guard: tokio::sync::MutexGuard<'a, ()>,
    pub(super) stored: PingapTomlConfig,
    pub(super) stored_healthy: bool,
    pub(super) stored_error: Option<String>,
    pub(super) revisions: Option<BTreeMap<String, u64>>,
}

fn candidate_storage_keys(
    manager: &ConfigManager,
    candidate: &PingapTomlConfig,
) -> Result<HashSet<String>> {
    let mut keys = HashSet::new();
    if candidate.basic.is_some() {
        keys.insert(manager.get_key(&Category::Basic, "")?);
    }
    for cat in SECTION_CATEGORIES {
        if let Some(map) = section_map(candidate, &cat) {
            for name in map.keys() {
                keys.insert(manager.get_key(&cat, name)?);
            }
        }
    }
    Ok(keys)
}

fn collect_cas_guards(
    manager: &ConfigManager,
    revisions: &BTreeMap<String, u64>,
    ops: &[StorageDeltaOp],
    conditions: &[(Category, String, EntryCondition)],
) -> Result<Vec<StorageRevisionGuard>> {
    let mut keys = std::collections::BTreeSet::new();
    for op in ops {
        match op {
            StorageDeltaOp::Put { key, .. }
            | StorageDeltaOp::Delete { key } => {
                keys.insert(key.clone());
            },
        }
    }
    for (cat, name, _) in conditions {
        keys.insert(manager.get_key(cat, name)?);
    }
    Ok(keys
        .into_iter()
        .map(|key| {
            let expected_revision = revisions.get(&key).copied().unwrap_or(0);
            StorageRevisionGuard {
                key,
                expected_revision,
            }
        })
        .collect())
}

impl ConfigWriteTx<'_> {
    pub fn stored(&self) -> &PingapTomlConfig {
        &self.stored
    }

    pub fn is_stored_healthy(&self) -> bool {
        self.stored_healthy
    }

    pub fn stored_error(&self) -> Option<&str> {
        self.stored_error.as_deref()
    }

    pub fn mode(&self) -> &ConfigMode {
        &self.manager.mode
    }

    /// Requires a healthy, parseable stored baseline document before performing
    /// an incremental mutation outside `MultiByItem` single-file repair.
    pub fn require_stored(&self) -> Result<&PingapTomlConfig> {
        if self.stored_healthy {
            Ok(&self.stored)
        } else {
            Err(Error::Invalid {
                message: self.stored_error.clone().unwrap_or_else(|| {
                    "invalid stored configuration".to_string()
                }),
            })
        }
    }

    /// Verifies every optimistic-concurrency precondition against `self.stored`.
    pub fn check_conditions(
        &self,
        conditions: &[(Category, String, EntryCondition)],
    ) -> Result<()> {
        for (cat, name, cond) in conditions {
            check_entry_condition(&self.stored, cat, name, cond)?;
        }
        Ok(())
    }

    /// Loads every parseable item across the store in `MultiByItem` repair
    /// mode, skipping corrupted item files so security invariants can still
    /// inspect healthy entries (e.g. admin plugins, locations, servers, storages).
    pub async fn load_parseable_items_best_effort(
        &self,
    ) -> Result<PingapTomlConfig> {
        fn merge_section(
            dst: &mut Option<Map<String, Value>>,
            src: Option<Map<String, Value>>,
        ) {
            let Some(src) = src else {
                return;
            };
            dst.get_or_insert_with(Map::new).extend(src);
        }
        fn merge_doc(dst: &mut PingapTomlConfig, src: PingapTomlConfig) {
            if src.basic.is_some() {
                dst.basic = src.basic;
            }
            merge_section(&mut dst.servers, src.servers);
            merge_section(&mut dst.streams, src.streams);
            merge_section(&mut dst.upstreams, src.upstreams);
            merge_section(&mut dst.locations, src.locations);
            merge_section(&mut dst.plugins, src.plugins);
            merge_section(&mut dst.certificates, src.certificates);
            merge_section(&mut dst.storages, src.storages);
        }

        let mut partial = PingapTomlConfig::default();
        if let Some(entries) = self.manager.storage.fetch_all_entries().await? {
            for entry in entries.into_values() {
                if let Some(ref raw) = entry.value
                    && let Ok(doc) = PingapTomlConfig::from_toml(raw)
                {
                    merge_doc(&mut partial, doc);
                }
            }
            return Ok(partial);
        }
        for key in self.manager.storage.list_keys("").await? {
            if let Ok(raw) = self.manager.storage.fetch(&key).await
                && let Ok(doc) = PingapTomlConfig::from_toml(&raw)
            {
                merge_doc(&mut partial, doc);
            }
        }
        Ok(partial)
    }

    /// Loads just one canonical entry in `ConfigMode::MultiByItem` for repairing
    /// an entry when another file in the directory fails full-document parsing.
    pub async fn fetch_item_entry(
        &self,
        category: &Category,
        name: &str,
    ) -> Result<Option<Value>> {
        let key = self.manager.get_key(category, name)?;
        let entry = self.manager.storage.fetch_entry(&key).await?;
        let Some(raw) = entry.value else {
            return Ok(None);
        };
        match PingapTomlConfig::from_toml(&raw) {
            Ok(doc) => Ok(doc.get(category, name).cloned()),
            Err(Error::De { .. } | Error::Invalid { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Commits a single-entry repair in `ConfigMode::MultiByItem` when the full
    /// store did not parse cleanly (`!self.is_stored_healthy()`).
    pub async fn commit_raw_item_repair(
        self,
        category: Category,
        name: &str,
        value: Option<&Value>,
        condition: Option<&EntryCondition>,
    ) -> Result<CommitReceipt> {
        if self.manager.mode != ConfigMode::MultiByItem {
            return Err(Error::Invalid {
                message: self.stored_error.unwrap_or_else(|| {
                    "stored configuration does not parse".to_string()
                }),
            });
        }
        let key = self.manager.get_key(&category, name)?;
        self.manager
            .refuse_duplicating_write(Some(&category), Some(name))
            .await?;

        let mut guards = Vec::new();
        if let Some(cond) = condition {
            let current = self.manager.storage.fetch_entry(&key).await?;
            let doc = PingapTomlConfig::from_toml(
                current.value.as_deref().unwrap_or(""),
            )
            .unwrap_or_default();
            check_entry_condition(&doc, &category, name, cond)?;
            if let Some(rev) = current.revision {
                guards.push(StorageRevisionGuard {
                    key: key.clone(),
                    expected_revision: rev,
                });
            }
        } else if let Some(ref revs) = self.revisions {
            guards.push(StorageRevisionGuard {
                key: key.clone(),
                expected_revision: revs.get(&key).copied().unwrap_or(0),
            });
        }

        let op = match value {
            Some(val) => StorageDeltaOp::Put {
                key: key.clone(),
                value: format_item_toml_config(val, &category, name)?,
            },
            None => StorageDeltaOp::Delete { key: key.clone() },
        };
        if self
            .manager
            .storage
            .commit_cas_delta(&guards, &[op])
            .await?
            == CasCommitOutcome::Conflict
        {
            let latest = self.manager.storage.fetch_entry(&key).await?;
            let doc = PingapTomlConfig::from_toml(
                latest.value.as_deref().unwrap_or(""),
            )
            .unwrap_or_default();
            if let Some(cond) = condition {
                return Err(entry_conflict_error(&doc, &category, name, cond));
            }
            return Err(Error::Conflict {
                detail: Box::new(ConflictDetail {
                    category: category.clone(),
                    name: name.to_string(),
                    expected_digest: String::new(),
                    current_digest: entry_digest_from_toml(
                        &category,
                        doc.get(&category, name),
                    ),
                    current_value: doc.get(&category, name).cloned(),
                }),
            });
        }
        let mut delta = ConfigDelta {
            basic_changed: category == Category::Basic,
            ..Default::default()
        };
        let entry_key = EntryKey {
            category,
            name: name.to_string(),
        };
        if value.is_some() {
            delta.updated.push(entry_key);
        } else {
            delta.removed.push(entry_key);
        }
        Ok(CommitReceipt {
            changed: true,
            basic_changed: delta.basic_changed,
            delta,
            snapshot: None,
        })
    }

    async fn resolve_cas_conflict(
        &self,
        delta: &ConfigDelta,
        conditions: &[(Category, String, EntryCondition)],
    ) -> Error {
        let latest = self.manager.load_all().await.unwrap_or_default();
        for (cat, name, cond) in conditions {
            if let Err(err) = check_entry_condition(&latest, cat, name, cond) {
                return err;
            }
        }
        let candidate_keys = delta
            .updated
            .iter()
            .chain(delta.added.iter())
            .chain(delta.removed.iter());
        let chosen = candidate_keys
            .clone()
            .find(|k| {
                latest.get(&k.category, &k.name)
                    != self.stored.get(&k.category, &k.name)
            })
            .or_else(|| candidate_keys.clone().next())
            .cloned()
            .unwrap_or(EntryKey {
                category: Category::Basic,
                name: String::new(),
            });
        let raw_latest = latest.get(&chosen.category, &chosen.name);
        let raw_stored = self.stored.get(&chosen.category, &chosen.name);
        Error::Conflict {
            detail: Box::new(ConflictDetail {
                category: chosen.category.clone(),
                name: chosen.name,
                expected_digest: entry_digest_from_toml(
                    &chosen.category,
                    raw_stored,
                )
                .unwrap_or_default(),
                current_digest: entry_digest_from_toml(
                    &chosen.category,
                    raw_latest,
                ),
                current_value: raw_latest.cloned(),
            }),
        }
    }

    async fn commit_multi_by_item(
        &self,
        candidate: &PingapTomlConfig,
        delta: &ConfigDelta,
        options: &CommitOptions<'_>,
    ) -> Result<bool> {
        let mut ops = Vec::new();
        for item in delta.added.iter().chain(delta.updated.iter()) {
            let key = self.manager.get_key(&item.category, &item.name)?;
            let value = candidate.get_toml(&item.category, &item.name)?;
            ops.push(StorageDeltaOp::Put { key, value });
        }
        for item in &delta.removed {
            let key = self.manager.get_key(&item.category, &item.name)?;
            ops.push(StorageDeltaOp::Delete { key });
        }
        if !self.stored_healthy && options.full_replacement {
            let keep = candidate_storage_keys(self.manager, candidate)?;
            let existing: Vec<String> = match &self.revisions {
                Some(revs) => revs.keys().cloned().collect(),
                None => self.manager.storage.list_keys("").await?,
            };
            for key in existing {
                if self.manager.is_canonical_key(&key) && !keep.contains(&key) {
                    ops.push(StorageDeltaOp::Delete { key });
                }
            }
        }
        let guards = match &self.revisions {
            Some(revs) => collect_cas_guards(
                self.manager,
                revs,
                &ops,
                options.conditions,
            )?,
            None => Vec::new(),
        };
        if ops.is_empty() && guards.is_empty() {
            return Ok(false);
        }
        let wrote = !ops.is_empty();
        if self.manager.storage.commit_cas_delta(&guards, &ops).await?
            == CasCommitOutcome::Conflict
        {
            return Err(self
                .resolve_cas_conflict(delta, options.conditions)
                .await);
        }
        Ok(wrote)
    }

    async fn check_duplicating_writes(
        &self,
        delta: &ConfigDelta,
        full_replacement: bool,
    ) -> Result<()> {
        if full_replacement {
            return self.manager.refuse_duplicating_write(None, None).await;
        }
        for item in delta
            .added
            .iter()
            .chain(delta.updated.iter())
            .chain(delta.removed.iter())
        {
            self.manager
                .refuse_duplicating_write(
                    Some(&item.category),
                    Some(&item.name),
                )
                .await?;
        }
        Ok(())
    }

    /// Re-verifies `options.conditions`, computes the item-level delta,
    /// writes only modified keys (atomically via revision CAS on etcd), and
    /// captures `options.pre_snapshot` from the locked baseline when requested.
    pub async fn commit(
        self,
        candidate: &PingapTomlConfig,
        options: CommitOptions<'_>,
    ) -> Result<CommitReceipt> {
        if self.stored_healthy {
            self.check_conditions(options.conditions)?;
        }
        let delta = compute_toml_delta(&self.stored, candidate);
        self.check_duplicating_writes(&delta, options.full_replacement)
            .await?;

        let changed = match self.manager.mode {
            ConfigMode::Single => {
                if !delta.is_empty() || !self.stored_healthy {
                    self.manager
                        .storage
                        .save(
                            &self.manager.get_key(&Category::Basic, "")?,
                            &to_string_pretty(candidate)?,
                        )
                        .await?;
                    true
                } else {
                    false
                }
            },
            ConfigMode::MultiByType => {
                let mut dirty_cats = HashSet::new();
                for item in delta
                    .added
                    .iter()
                    .chain(delta.updated.iter())
                    .chain(delta.removed.iter())
                {
                    dirty_cats.insert(item.category.clone());
                }
                let categories: Vec<Category> =
                    if !self.stored_healthy && options.full_replacement {
                        std::iter::once(Category::Basic)
                            .chain(SECTION_CATEGORIES)
                            .collect()
                    } else {
                        dirty_cats.into_iter().collect()
                    };
                let wrote = !categories.is_empty();
                for cat in categories {
                    let value = candidate.get_category_toml(&cat)?;
                    self.manager
                        .storage
                        .save(&self.manager.get_key(&cat, "")?, &value)
                        .await?;
                }
                wrote
            },
            ConfigMode::MultiByItem => {
                self.commit_multi_by_item(candidate, &delta, &options)
                    .await?
            },
        };

        let snapshot = if self.stored_healthy
            && let Some(spec) = options.pre_snapshot
        {
            self.manager
                .record_snapshot_from_toml(
                    &self.stored,
                    spec.source,
                    spec.remark,
                    spec.dedup_auto,
                )
                .await
        } else {
            None
        };

        Ok(CommitReceipt {
            changed,
            basic_changed: delta.basic_changed,
            delta,
            snapshot,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use crate::storage::{
        CasCommitOutcome, StorageDeltaOp, StorageRevisionGuard,
    };
    use nanoid::nanoid;
    use pretty_assertions::assert_eq;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn test_begin_write_delta_multi_by_item_preserves_untouched_history()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("conf");
        std::fs::create_dir_all(&root).unwrap();
        let url =
            format!("{}?separation=true&enable_history=true", root.display());
        let mgr = new_file_config_manager(&url).unwrap();

        let init = PingapTomlConfig::from_toml(
            r#"
[basic]
name = "gw"

[upstreams.u_keep]
addrs = ["127.0.0.1:9001"]

[upstreams.u_edit]
addrs = ["127.0.0.1:9002"]

[upstreams.u_drop]
addrs = ["127.0.0.1:9003"]
"#,
        )
        .unwrap();
        mgr.save_all(&init).await.unwrap();

        // Record modify timestamps / histories after initial seed.
        assert!(
            mgr.history(Category::Upstream, "u_keep")
                .await
                .unwrap()
                .unwrap_or_default()
                .is_empty()
        );

        let tx = mgr.begin_write().await.unwrap();
        let mut candidate = tx.stored().clone();
        candidate.update(
            &Category::Upstream,
            "u_edit",
            toml::from_str::<Value>("addrs = [\"127.0.0.1:9022\"]").unwrap(),
        );
        candidate.update(
            &Category::Upstream,
            "u_add",
            toml::from_str::<Value>("addrs = [\"127.0.0.1:9004\"]").unwrap(),
        );
        candidate.delete(&Category::Upstream, "u_drop");

        let receipt = tx
            .commit(
                &candidate,
                CommitOptions {
                    conditions: &[],
                    pre_snapshot: Some(SnapshotSpec {
                        source: "before_batch",
                        remark: "partial",
                        dedup_auto: true,
                    }),
                    full_replacement: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(true, receipt.changed);
        assert_eq!(false, receipt.basic_changed);
        assert_eq!(1, receipt.delta.added.len());
        assert_eq!(1, receipt.delta.updated.len());
        assert_eq!(1, receipt.delta.removed.len());

        // Untouched items (`u_keep`, `basic`) must NOT have been rewritten or gained history.
        assert_eq!(
            0,
            mgr.history(Category::Upstream, "u_keep")
                .await
                .unwrap()
                .unwrap_or_default()
                .len()
        );
        assert_eq!(
            0,
            mgr.history(Category::Basic, "")
                .await
                .unwrap()
                .unwrap_or_default()
                .len()
        );
        // Modified item `u_edit` HAS its prior version in history.
        assert_eq!(
            1,
            mgr.history(Category::Upstream, "u_edit")
                .await
                .unwrap()
                .unwrap_or_default()
                .len()
        );
    }

    struct SimulatedCasStorage {
        entries: std::sync::Mutex<BTreeMap<String, (String, u64)>>,
        next_rev: std::sync::atomic::AtomicU64,
        lease_held: std::sync::Arc<std::sync::atomic::AtomicBool>,
        last_guard_count: std::sync::atomic::AtomicUsize,
        race_once_key: std::sync::Mutex<Option<String>>,
    }

    impl SimulatedCasStorage {
        fn new(initial: Vec<(&str, &str)>) -> Self {
            let mut map = BTreeMap::new();
            let mut rev = 1u64;
            for (k, v) in initial {
                map.insert(k.to_string(), (v.to_string(), rev));
                rev += 1;
            }
            Self {
                entries: std::sync::Mutex::new(map),
                next_rev: std::sync::atomic::AtomicU64::new(rev),
                lease_held: std::sync::Arc::new(
                    std::sync::atomic::AtomicBool::new(false),
                ),
                last_guard_count: std::sync::atomic::AtomicUsize::new(0),
                race_once_key: std::sync::Mutex::new(None),
            }
        }
    }

    #[async_trait::async_trait]
    impl Storage for SimulatedCasStorage {
        async fn fetch(&self, key: &str) -> Result<String> {
            let map = self.entries.lock().unwrap();
            if key.is_empty() {
                return Ok(map
                    .values()
                    .map(|(v, _)| v.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"));
            }
            Ok(map.get(key).map(|(v, _)| v.clone()).unwrap_or_default())
        }
        async fn save(&self, key: &str, value: &str) -> Result<()> {
            let rev = self.next_rev.fetch_add(1, Ordering::SeqCst);
            self.entries
                .lock()
                .unwrap()
                .insert(key.to_string(), (value.to_string(), rev));
            Ok(())
        }
        async fn delete(&self, key: &str) -> Result<()> {
            self.entries.lock().unwrap().remove(key);
            Ok(())
        }
        async fn try_acquire_lock(
            &self,
            _key: &str,
            _ttl: std::time::Duration,
        ) -> Result<Option<crate::StorageLock>> {
            if self.lease_held.swap(true, Ordering::SeqCst) {
                return Ok(None);
            }
            let flag = self.lease_held.clone();
            let dummy = tokio::spawn(async {});
            Ok(Some(crate::StorageLock::new(
                Box::pin(async move {
                    flag.store(false, Ordering::SeqCst);
                }),
                dummy.abort_handle(),
            )))
        }
        async fn fetch_all_entries(
            &self,
        ) -> Result<Option<BTreeMap<String, crate::StoredEntry>>> {
            let map = self.entries.lock().unwrap();
            Ok(Some(
                map.iter()
                    .map(|(k, (v, r))| {
                        (
                            k.clone(),
                            crate::StoredEntry {
                                value: Some(v.clone()),
                                revision: Some(*r),
                            },
                        )
                    })
                    .collect(),
            ))
        }
        async fn commit_cas_delta(
            &self,
            guards: &[StorageRevisionGuard],
            ops: &[StorageDeltaOp],
        ) -> Result<CasCommitOutcome> {
            self.last_guard_count.store(guards.len(), Ordering::SeqCst);
            if let Some(race_key) = self.race_once_key.lock().unwrap().take() {
                let rev = self.next_rev.fetch_add(1, Ordering::SeqCst);
                let mut map = self.entries.lock().unwrap();
                if let Some((val, _)) = map.get(&race_key).cloned() {
                    map.insert(race_key, (val, rev));
                }
            }
            if guards.len() > 64 || ops.len() > 64 {
                let lock = self
                    .try_acquire_lock("txn", std::time::Duration::from_secs(5))
                    .await?
                    .expect("lease lock");
                let outcome = {
                    let mut map = self.entries.lock().unwrap();
                    let conflict = guards.iter().any(|g| {
                        map.get(&g.key).map_or(0, |(_, r)| *r)
                            != g.expected_revision
                    });
                    if conflict {
                        CasCommitOutcome::Conflict
                    } else {
                        for op in ops {
                            match op {
                                StorageDeltaOp::Put { key, value } => {
                                    let r = self
                                        .next_rev
                                        .fetch_add(1, Ordering::SeqCst);
                                    map.insert(key.clone(), (value.clone(), r));
                                },
                                StorageDeltaOp::Delete { key } => {
                                    map.remove(key);
                                },
                            }
                        }
                        CasCommitOutcome::Committed
                    }
                };
                lock.release().await;
                return Ok(outcome);
            }
            let mut map = self.entries.lock().unwrap();
            for g in guards {
                let cur = map.get(&g.key).map_or(0, |(_, r)| *r);
                if cur != g.expected_revision {
                    return Ok(CasCommitOutcome::Conflict);
                }
            }
            for op in ops {
                match op {
                    StorageDeltaOp::Put { key, value } => {
                        let r = self.next_rev.fetch_add(1, Ordering::SeqCst);
                        map.insert(key.clone(), (value.clone(), r));
                    },
                    StorageDeltaOp::Delete { key } => {
                        map.remove(key);
                    },
                }
            }
            Ok(CasCommitOutcome::Committed)
        }
    }

    #[tokio::test]
    async fn test_begin_write_cas_conflict_and_large_delta() {
        let storage = Arc::new(SimulatedCasStorage::new(vec![
            (
                "upstreams/u1.toml",
                "[upstreams.u1]\naddrs = [\"127.0.0.1:9001\"]\n",
            ),
            (
                "upstreams/u2.toml",
                "[upstreams.u2]\naddrs = [\"127.0.0.1:9002\"]\n",
            ),
        ]));
        let mgr = ConfigManager::new(storage.clone(), ConfigMode::MultiByItem);

        // 1. Concurrent modification of u1 aborts entire multi-key commit with Error::Conflict (zero partial writes).
        let tx = mgr.begin_write().await.unwrap();
        let mut cand = tx.stored().clone();
        cand.update(
            &Category::Upstream,
            "u1",
            toml::from_str::<Value>("addrs = [\"127.0.0.1:9101\"]").unwrap(),
        );
        cand.update(
            &Category::Upstream,
            "u2",
            toml::from_str::<Value>("addrs = [\"127.0.0.1:9102\"]").unwrap(),
        );
        *storage.race_once_key.lock().unwrap() =
            Some("upstreams/u1.toml".to_string());
        let err = tx
            .commit(
                &cand,
                CommitOptions {
                    conditions: &[],
                    pre_snapshot: None,
                    full_replacement: false,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Conflict { .. }), "{err}");
        let stored_after_conflict = mgr.load_all().await.unwrap();
        assert_eq!(
            r#"["127.0.0.1:9002"]"#,
            stored_after_conflict
                .get(&Category::Upstream, "u2")
                .unwrap()["addrs"]
                .to_string()
        );

        // 2. Oversized delta (> 64 keys) uses lock fallback cleanly and commits all entries.
        let tx2 = mgr.begin_write().await.unwrap();
        let mut big_cand = tx2.stored().clone();
        for idx in 0..70 {
            big_cand.update(
                &Category::Upstream,
                &format!("bulk_{idx}"),
                toml::from_str::<Value>(&format!(
                    "addrs = [\"127.0.0.1:{}\"]",
                    10000 + idx
                ))
                .unwrap(),
            );
        }
        let receipt = tx2
            .commit(
                &big_cand,
                CommitOptions {
                    conditions: &[],
                    pre_snapshot: None,
                    full_replacement: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(70, receipt.delta.added.len());
        assert_eq!(70, storage.last_guard_count.load(Ordering::SeqCst));
        assert_eq!(false, storage.lease_held.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_multi_by_item_repair_overwrite_and_delete_broken_item() {
        // 1. FileStorage (separation=true, enable_history=true): repair overwrite & delete.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("conf");
        std::fs::create_dir_all(root.join("upstreams")).unwrap();
        std::fs::write(
            root.join("upstreams/healthy.toml"),
            "[upstreams.healthy]\naddrs = [\"127.0.0.1:9001\"]\n",
        )
        .unwrap();
        std::fs::write(root.join("upstreams/broken.toml"), "addrs = [")
            .unwrap();

        let url =
            format!("{}?separation=true&enable_history=true", root.display());
        let mgr = new_file_config_manager(&url).unwrap();

        let tx = mgr.begin_write().await.unwrap();
        assert_eq!(false, tx.is_stored_healthy());
        assert_eq!(
            None,
            tx.fetch_item_entry(&Category::Upstream, "broken")
                .await
                .unwrap()
        );
        assert_eq!(
            true,
            tx.fetch_item_entry(&Category::Upstream, "healthy")
                .await
                .unwrap()
                .is_some()
        );
        let repaired_val: Value =
            toml::from_str("addrs = [\"127.0.0.1:9002\"]").unwrap();
        tx.commit_raw_item_repair(
            Category::Upstream,
            "broken",
            Some(&repaired_val),
            None,
        )
        .await
        .unwrap();

        let loaded = mgr.load_all().await.unwrap();
        assert_eq!(true, loaded.get(&Category::Upstream, "broken").is_some());
        let hist = mgr
            .history(Category::Upstream, "broken")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(1, hist.len());
        assert_eq!("addrs = [", hist[0].data);

        // Break it again and delete via `commit_raw_item_repair`.
        std::fs::write(root.join("upstreams/broken.toml"), "addrs = [")
            .unwrap();
        let tx2 = mgr.begin_write().await.unwrap();
        assert_eq!(false, tx2.is_stored_healthy());
        assert_eq!(
            None,
            tx2.fetch_item_entry(&Category::Upstream, "broken")
                .await
                .unwrap()
        );
        tx2.commit_raw_item_repair(Category::Upstream, "broken", None, None)
            .await
            .unwrap();
        assert_eq!(false, root.join("upstreams/broken.toml").exists());
        let loaded_after_del = mgr.load_all().await.unwrap();
        assert_eq!(
            true,
            loaded_after_del
                .get(&Category::Upstream, "broken")
                .is_none()
        );

        // 2. Mock/Etcd-style key-value storage with corrupted item text and I/O error.
        struct BrokenOrIoMockStorage {
            inner: SimulatedCasStorage,
            fail_key: std::sync::Mutex<Option<String>>,
        }

        #[async_trait::async_trait]
        impl Storage for BrokenOrIoMockStorage {
            async fn fetch(&self, key: &str) -> Result<String> {
                self.inner.fetch(key).await
            }
            async fn save(&self, key: &str, value: &str) -> Result<()> {
                self.inner.save(key, value).await
            }
            async fn delete(&self, key: &str) -> Result<()> {
                self.inner.delete(key).await
            }
            async fn fetch_entry(
                &self,
                key: &str,
            ) -> Result<crate::StoredEntry> {
                if self.fail_key.lock().unwrap().as_deref() == Some(key) {
                    return Err(Error::Io {
                        source: std::io::Error::other(
                            "simulated storage io error",
                        ),
                        file: key.to_string(),
                    });
                }
                let entries = self.inner.entries.lock().unwrap();
                Ok(match entries.get(key) {
                    Some((v, r)) => crate::StoredEntry {
                        value: Some(v.clone()),
                        revision: Some(*r),
                    },
                    None => crate::StoredEntry {
                        value: None,
                        revision: Some(0),
                    },
                })
            }
            async fn fetch_all_entries(
                &self,
            ) -> Result<Option<BTreeMap<String, crate::StoredEntry>>>
            {
                self.inner.fetch_all_entries().await
            }
            async fn commit_cas_delta(
                &self,
                guards: &[StorageRevisionGuard],
                ops: &[StorageDeltaOp],
            ) -> Result<CasCommitOutcome> {
                self.inner.commit_cas_delta(guards, ops).await
            }
        }

        let mock = Arc::new(BrokenOrIoMockStorage {
            inner: SimulatedCasStorage::new(vec![(
                "upstreams/broken.toml",
                "addrs = [",
            )]),
            fail_key: std::sync::Mutex::new(None),
        });
        let mock_mgr =
            ConfigManager::new(mock.clone(), ConfigMode::MultiByItem);

        let tx_mock = mock_mgr.begin_write().await.unwrap();
        assert_eq!(false, tx_mock.is_stored_healthy());
        assert_eq!(
            None,
            tx_mock
                .fetch_item_entry(&Category::Upstream, "broken")
                .await
                .unwrap()
        );
        *mock.fail_key.lock().unwrap() =
            Some("upstreams/io_err.toml".to_string());
        assert_eq!(
            true,
            matches!(
                tx_mock
                    .fetch_item_entry(&Category::Upstream, "io_err")
                    .await,
                Err(Error::Io { .. })
            )
        );
        *mock.fail_key.lock().unwrap() = None;

        tx_mock
            .commit_raw_item_repair(
                Category::Upstream,
                "broken",
                Some(&repaired_val),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            true,
            mock_mgr
                .load_all()
                .await
                .unwrap()
                .get(&Category::Upstream, "broken")
                .is_some()
        );

        // Break key again and delete via repair.
        mock.save("upstreams/broken.toml", "addrs = [")
            .await
            .unwrap();
        let tx_mock2 = mock_mgr.begin_write().await.unwrap();
        tx_mock2
            .commit_raw_item_repair(Category::Upstream, "broken", None, None)
            .await
            .unwrap();
        assert_eq!(
            true,
            mock_mgr
                .load_all()
                .await
                .unwrap()
                .get(&Category::Upstream, "broken")
                .is_none()
        );

        // 3. Real EtcdStorage: corrupted `.toml` key overwritten & deleted via repair.
        let etcd_url =
            format!("etcd://127.0.0.1:2379/repair-{}?timeout=2s", nanoid!(10));
        let etcd_storage = EtcdStorage::new(&etcd_url).unwrap();
        let etcd_mgr = new_etcd_config_manager(&etcd_url).unwrap();
        etcd_storage
            .save("upstreams/broken.toml", "addrs = [")
            .await
            .unwrap();
        let tx_etcd = etcd_mgr.begin_write().await.unwrap();
        assert_eq!(false, tx_etcd.is_stored_healthy());
        assert_eq!(
            None,
            tx_etcd
                .fetch_item_entry(&Category::Upstream, "broken")
                .await
                .unwrap()
        );
        tx_etcd
            .commit_raw_item_repair(
                Category::Upstream,
                "broken",
                Some(&repaired_val),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            true,
            etcd_mgr
                .load_all()
                .await
                .unwrap()
                .get(&Category::Upstream, "broken")
                .is_some()
        );

        etcd_storage
            .save("upstreams/broken.toml", "addrs = [")
            .await
            .unwrap();
        let tx_etcd2 = etcd_mgr.begin_write().await.unwrap();
        assert_eq!(
            None,
            tx_etcd2
                .fetch_item_entry(&Category::Upstream, "broken")
                .await
                .unwrap()
        );
        tx_etcd2
            .commit_raw_item_repair(Category::Upstream, "broken", None, None)
            .await
            .unwrap();
        assert_eq!(
            true,
            etcd_mgr
                .load_all()
                .await
                .unwrap()
                .get(&Category::Upstream, "broken")
                .is_none()
        );
        crate::etcd_storage::test_cleanup_etcd_prefix(&etcd_url).await;
    }

    #[tokio::test]
    async fn test_commit_raw_item_repair_rejects_non_multi_by_item() {
        let single = super::super::new_memory_config_manager(
            "[basic]\nname = \"ok\"\n",
            None,
        );
        let tx = single.begin_write().await.unwrap();
        let err = tx
            .commit_raw_item_repair(Category::Upstream, "u1", None, None)
            .await
            .unwrap_err();
        match err {
            Error::Invalid { message } => {
                assert_eq!("stored configuration does not parse", message);
            },
            other => panic!("expected Error::Invalid, got {other:?}"),
        }

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("conf");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("basic.toml"), "[basic]\nname = \"gw\"\n")
            .unwrap();
        std::fs::write(root.join("upstreams.toml"), "broken = [\n").unwrap();

        let multi_by_type =
            super::super::new_file_config_manager(&root.to_string_lossy())
                .unwrap();
        assert_eq!(ConfigMode::MultiByType, *multi_by_type.mode());
        let tx2 = multi_by_type.begin_write().await.unwrap();
        assert_eq!(false, tx2.is_stored_healthy());
        let expected_err = tx2.stored_error().unwrap().to_string();
        let err2 = tx2
            .commit_raw_item_repair(Category::Upstream, "u1", None, None)
            .await
            .unwrap_err();
        match err2 {
            Error::Invalid { message } => {
                assert_eq!(expected_err, message);
            },
            other => panic!("expected Error::Invalid, got {other:?}"),
        }
    }
}
