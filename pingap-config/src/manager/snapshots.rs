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

use super::{ConfigManager, PingapTomlConfig};
use crate::secrets::mask_snapshot_toml_with_entry_referenced;
use crate::storage::{
    ConfigSnapshot, MAX_CONFIG_SNAPSHOTS, cmp_snapshots_newest_first,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

fn render_pretty_snapshot_toml(conf: &PingapTomlConfig) -> Option<String> {
    let raw = toml::to_string_pretty(conf).ok()?;
    Some(pingap_util::toml_omit_empty_value(&raw).unwrap_or(raw))
}

fn build_snapshot_item(
    source: &str,
    remark: &str,
    hash: String,
    lines: usize,
    canonical_toml: String,
) -> ConfigSnapshot {
    let created_at = pingap_core::now_sec();
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    ConfigSnapshot {
        id: format!("{created_at}-{seq}"),
        created_at,
        source: source.to_string(),
        remark: remark.to_string(),
        hash,
        lines,
        toml: canonical_toml,
    }
}
impl ConfigManager {
    fn record_memory_snapshot(
        &self,
        source: &str,
        remark: &str,
        hash: String,
        lines: usize,
        canonical_toml: String,
        dedup_auto: bool,
    ) -> ConfigSnapshot {
        let mut guard = self.memory_snapshots.write();
        if dedup_auto
            && let Some(front) = guard.front()
            && front.source != "manual"
            && front.hash == hash
        {
            return front.clone();
        }
        let item =
            build_snapshot_item(source, remark, hash, lines, canonical_toml);
        guard.push_front(item.clone());
        guard.truncate(MAX_CONFIG_SNAPSHOTS);
        item
    }

    /// Captures a full-config snapshot from `stored` (skipping empty docs).
    /// Persists via [`Storage::save_snapshot`] when supported, falling back to
    /// the manager's bounded in-memory ring buffer on backends without snapshot
    /// support or transient persistence errors.
    pub async fn record_snapshot_from_toml(
        &self,
        stored: &PingapTomlConfig,
        source: &str,
        remark: &str,
        dedup_auto: bool,
    ) -> Option<ConfigSnapshot> {
        if stored.is_empty() {
            return None;
        }
        let canonical_toml = render_pretty_snapshot_toml(stored)?;
        let lines = canonical_toml.lines().count();
        let digest = hex::encode(Sha256::digest(canonical_toml.as_bytes()));
        let hash = digest.get(..12).unwrap_or(&digest).to_string();

        if self.support_snapshots() {
            let existing = self.load_snapshots().await.unwrap_or_else(|e| {
                tracing::warn!(
                    error = %e,
                    "load persisted snapshots fail"
                );
                Vec::new()
            });
            if dedup_auto
                && let Some(front) = existing.first()
                && front.source != "manual"
                && front.hash == hash
            {
                return Some(front.clone());
            }
            let item = build_snapshot_item(
                source,
                remark,
                hash.clone(),
                lines,
                canonical_toml.clone(),
            );
            match self.save_snapshot(&item, MAX_CONFIG_SNAPSHOTS).await {
                Ok(()) => return Some(item),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "save config snapshot fail, falling back to in-memory ring"
                    );
                },
            }
        }

        Some(self.record_memory_snapshot(
            source,
            remark,
            hash,
            lines,
            canonical_toml,
            dedup_auto,
        ))
    }

    /// Captures a snapshot of the currently stored configuration.
    pub async fn record_current_snapshot(
        &self,
        source: &str,
        remark: &str,
        dedup_auto: bool,
    ) -> Option<ConfigSnapshot> {
        let stored = self.load_all().await.ok()?;
        self.record_snapshot_from_toml(&stored, source, remark, dedup_auto)
            .await
    }

    /// Lists up to [`MAX_CONFIG_SNAPSHOTS`] newest-first snapshots, masking
    /// sensitive fields when `read_only` is `true`.
    pub async fn list_snapshots(&self, read_only: bool) -> Vec<ConfigSnapshot> {
        let fallback_items: Vec<ConfigSnapshot> =
            self.memory_snapshots.read().iter().cloned().collect();

        let items = if self.support_snapshots() {
            let mut persisted = match self.load_snapshots().await {
                Ok(list) => list,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "load persisted snapshots fail"
                    );
                    Vec::new()
                },
            };
            if !fallback_items.is_empty() {
                let mut seen: HashSet<String> =
                    persisted.iter().map(|item| item.id.clone()).collect();
                for item in fallback_items {
                    if seen.insert(item.id.clone()) {
                        persisted.push(item);
                    }
                }
                persisted.sort_by(cmp_snapshots_newest_first);
                persisted.truncate(MAX_CONFIG_SNAPSHOTS);
            }
            persisted
        } else {
            fallback_items
        };

        let current = read_only.then(|| self.get_current_config());

        items
            .into_iter()
            .map(|item| {
                if let Some(ref current) = current {
                    ConfigSnapshot {
                        toml: mask_snapshot_toml_with_entry_referenced(
                            &item.toml,
                            &current.referenced,
                            &current.referenced_entries,
                        ),
                        ..item
                    }
                } else {
                    item
                }
            })
            .collect()
    }

    /// Looks up a single snapshot by ID (persisted store first, then memory ring).
    pub async fn get_snapshot(&self, id: &str) -> Option<ConfigSnapshot> {
        if self.support_snapshots()
            && let Ok(items) = self.load_snapshots().await
            && let Some(found) = items.into_iter().find(|item| item.id == id)
        {
            return Some(found);
        }
        self.memory_snapshots
            .read()
            .iter()
            .find(|item| item.id == id)
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use crate::mask_snapshot_toml;
    use nanoid::nanoid;
    use pretty_assertions::assert_eq;

    #[tokio::test]
    async fn test_file_config_manager_persists_snapshots_across_restarts() {
        use crate::storage::MAX_CONFIG_SNAPSHOTS;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, "[basic]\nname = \"first\"\n").unwrap();

        let mgr1 = new_file_config_manager(&file.to_string_lossy()).unwrap();
        assert_eq!(true, mgr1.support_snapshots());

        let snap = ConfigSnapshot {
            id: "5000-1".to_string(),
            created_at: 5000,
            source: "manual".to_string(),
            remark: "persist-check".to_string(),
            hash: "abcdef123456".to_string(),
            lines: 2,
            toml: "[basic]\nname = \"first\"\n".to_string(),
        };
        mgr1.save_snapshot(&snap, MAX_CONFIG_SNAPSHOTS)
            .await
            .unwrap();

        let mgr2 = new_file_config_manager(&file.to_string_lossy()).unwrap();
        let loaded = mgr2.load_snapshots().await.unwrap();
        assert_eq!(vec![snap], loaded);
    }

    #[tokio::test]
    async fn test_memory_dir_and_etcd_config_manager_snapshots() {
        use crate::storage::MAX_CONFIG_SNAPSHOTS;

        // 1. Memory ConfigManager (with and without persistence path) has snapshots off.
        let mem_plain =
            new_memory_config_manager("[basic]\nname = \"m\"\n", None);
        assert_eq!(false, mem_plain.support_snapshots());
        assert_eq!(true, mem_plain.load_snapshots().await.unwrap().is_empty());

        let path_dir = tempfile::tempdir().unwrap();
        let persist_file = path_dir.path().join("mem.toml");
        let mem_path = new_memory_config_manager(
            "[basic]\nname = \"m\"\n",
            Some(persist_file),
        );
        assert_eq!(false, mem_path.support_snapshots());
        assert_eq!(true, mem_path.load_snapshots().await.unwrap().is_empty());

        // 2. Directory modes (MultiByType and MultiByItem) persist snapshots cleanly
        //    without triggering stale_layout_keys or layout migration errors.
        for suffix in ["", "?separation"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("basic.toml"),
                "[basic]\nname = \"dir\"\n",
            )
            .unwrap();
            let url = format!("{}{suffix}", dir.path().to_string_lossy());
            let mgr = new_file_config_manager(&url).unwrap();
            assert_eq!(true, mgr.support_snapshots());
            let snap = ConfigSnapshot {
                id: "5100-1".to_string(),
                created_at: 5100,
                source: "manual".to_string(),
                remark: format!("dir{suffix}"),
                hash: "abc".to_string(),
                lines: 2,
                toml: "[basic]\nname = \"dir\"\n".to_string(),
            };
            mgr.save_snapshot(&snap, MAX_CONFIG_SNAPSHOTS)
                .await
                .unwrap();
            assert_eq!(true, mgr.stale_layout_keys().await.unwrap().is_empty());
            assert_eq!(true, mgr.migrate_layout().await.is_ok());

            let reopened = new_file_config_manager(&url).unwrap();
            assert_eq!(vec![snap], reopened.load_snapshots().await.unwrap());
        }

        // 3. Etcd ConfigManager persists snapshots across instances.
        let etcd_url = format!(
            "etcd://127.0.0.1:2379/mgr-snap-{}?timeout=5s",
            nanoid!(12)
        );
        let etcd_a = new_etcd_config_manager(&etcd_url).unwrap();
        let etcd_b = new_etcd_config_manager(&etcd_url).unwrap();
        assert_eq!(true, etcd_a.support_snapshots());
        let snap_e = ConfigSnapshot {
            id: "6000-1".to_string(),
            created_at: 6000,
            source: "manual".to_string(),
            remark: "etcd-mgr".to_string(),
            hash: "e123".to_string(),
            lines: 1,
            toml: "[basic]\nname = \"e\"\n".to_string(),
        };
        etcd_a
            .save_snapshot(&snap_e, MAX_CONFIG_SNAPSHOTS)
            .await
            .unwrap();
        assert_eq!(vec![snap_e], etcd_b.load_snapshots().await.unwrap());
        crate::etcd_storage::test_cleanup_etcd_prefix(&etcd_url).await;
    }

    #[tokio::test]
    async fn test_manager_snapshots_ring_fallback_and_masking() {
        let mgr = new_memory_config_manager(
            "[basic]\nwebhook_secret = \"mem-sec\"\n",
            None,
        );
        let stored = mgr.load_all().await.unwrap();
        let snap1 = mgr
            .record_snapshot_from_toml(&stored, "manual", "first", false)
            .await
            .unwrap();
        let snap2 = mgr
            .record_current_snapshot("before_update", "auto", true)
            .await
            .unwrap();
        assert_ne!(snap1.id, snap2.id);

        // Dedups identical consecutive auto-snapshot.
        let snap3 = mgr
            .record_current_snapshot("before_update", "auto2", true)
            .await
            .unwrap();
        assert_eq!(snap2.id, snap3.id);

        let rw_list = mgr.list_snapshots(false).await;
        assert_eq!(2, rw_list.len());
        assert!(rw_list[0].toml.contains("mem-sec"));

        let ro_list = mgr.list_snapshots(true).await;
        assert_eq!(2, ro_list.len());
        assert!(!ro_list[0].toml.contains("mem-sec"));
        assert!(ro_list[0].toml.contains("crc32:"));
        assert_eq!(Some(snap1.clone()), mgr.get_snapshot(&snap1.id).await);

        // `list_snapshots(true)` masks `current_config.referenced` values too.
        let mut current = PingapConfig::default();
        current
            .referenced
            .insert("resolved-snap-secret".to_string());
        mgr.set_current_config(current);
        let ref_doc = PingapTomlConfig::from_toml(
            "[basic]\nerror_template = \"resolved-snap-secret\"\n",
        )
        .unwrap();
        mgr.record_snapshot_from_toml(&ref_doc, "manual", "with-ref", false)
            .await
            .unwrap();
        let ro_ref_list = mgr.list_snapshots(true).await;
        assert!(!ro_ref_list[0].toml.contains("resolved-snap-secret"));
        assert!(ro_ref_list[0].toml.contains("crc32:"));

        // Masking snapshot with includes and partial/broken includes.
        let with_includes = r#"[basic]
name = "pingap"
webhook_secret = "wh-include-secret"

[storages.shared_pool]
category = "config"
value = 'addrs = ["127.0.0.1:9001"]'

[upstreams.u_inc]
includes = ["shared_pool"]
"#;
        let masked_inc = mask_snapshot_toml(with_includes);
        assert!(masked_inc.contains("127.0.0.1:9001"));
        assert!(masked_inc.contains(r#"includes = ["shared_pool"]"#));
        assert!(!masked_inc.contains("wh-include-secret"));
        assert!(masked_inc.contains("crc32:"));
    }
}
