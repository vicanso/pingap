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

mod delta;
mod snapshots;
mod toml_doc;
mod tx;

#[cfg(test)]
mod tests;

pub use delta::{
    ChangeCheck, CommitOptions, CommitReceipt, ConfigDelta, EntryKey,
    SnapshotSpec, check_entry_condition, check_removable_in_doc,
    compute_toml_delta,
};
pub use toml_doc::{PingapTomlConfig, format_category};
pub use tx::ConfigWriteTx;

use crate::PingapConfig;
use crate::etcd_storage::EtcdStorage;
use crate::file_storage::{FileStorage, is_config_dir};
use crate::memory_storage::MemoryStorage;
use crate::storage::{ConfigSnapshot, History, Storage};
use crate::{
    Category, EntryCondition, Error, EventObserver, Observer,
    entry_digest_from_toml, entry_digest_serializable,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use delta::{SECTION_CATEGORIES, entry_conflict_error, run_check, section_map};
use pingap_util::resolve_path;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use toml::Value;
use toml_doc::{format_item_toml_config, to_string_pretty};

type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(PartialEq, Clone, Debug)]
pub enum ConfigMode {
    /// single mode (e.g., pingap.toml)
    Single,
    /// multi by type (e.g., servers.toml, locations.toml)
    MultiByType,
    /// multi by item (e.g., servers/web.toml)
    MultiByItem,
}

static SINGLE_KEY: &str = "pingap.toml";

fn bool_from_str<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let s: Option<&str> = Deserialize::deserialize(deserializer)?;
    match s {
        Some("false") => Ok(false),
        _ => Ok(true),
    }
}

#[derive(Deserialize, Default, Debug)]
struct ConfigManagerParams {
    #[serde(default, deserialize_with = "bool_from_str")]
    separation: bool,
    #[serde(default)]
    enable_history: bool,
}

pub fn new_file_config_manager(path: &str) -> Result<ConfigManager> {
    let (file, query) = path.split_once('?').unwrap_or((path, ""));
    let file = resolve_path(file);
    let filepath = Path::new(&file);
    // The history is for every layout. It used to be for a directory with
    // a file to each entry alone: with one file for a category, or one for
    // everything, `enable_history=true` was read and nothing was kept.
    let (mode, enable_history) = if is_config_dir(filepath) {
        let params: ConfigManagerParams =
            serde_qs::from_str(query).map_err(|e| Error::Invalid {
                message: e.to_string(),
            })?;
        let mode = if params.separation {
            ConfigMode::MultiByItem
        } else {
            ConfigMode::MultiByType
        };
        (mode, params.enable_history)
    } else {
        // What follows the name of a single file was never looked at, and
        // what is wrong with it is still no reason not to start.
        let params: ConfigManagerParams =
            serde_qs::from_str(query).unwrap_or_default();
        (ConfigMode::Single, params.enable_history)
    };

    let mut storage = FileStorage::new(&file)?;
    if enable_history
        && let Err(e) = storage.with_history_path(&format!("{file}-history"))
    {
        // With a file to each entry this was always an error. In the
        // other layouts the parameter did nothing until now, and a
        // configuration that carries it started wherever it is - on a
        // mount that can not be written to, for one. It still does, and
        // says that it keeps no history.
        if mode == ConfigMode::MultiByItem {
            return Err(e);
        }
        tracing::warn!(
            error = %e,
            file,
            "the history of the configuration is not kept"
        );
    }
    Ok(ConfigManager::new(Arc::new(storage), mode))
}

/// Creates a config manager backed by an in-memory config.
///
/// `data` is the whole configuration as toml — the same layout a single config
/// file would have. Used by the command line quick start, which synthesizes the
/// config from arguments instead of reading it from disk. `path`, when given,
/// receives every write so an ACME issued certificate survives a restart.
pub fn new_memory_config_manager(
    data: &str,
    path: Option<PathBuf>,
) -> ConfigManager {
    let mut storage = MemoryStorage::new(data);
    if let Some(path) = path {
        storage = storage.with_path(path);
    }
    ConfigManager::new(Arc::new(storage), ConfigMode::Single)
}

/// Creates a memory-backed [`ConfigManager`] wired into a shared multi-node
/// [`crate::MemoryEventHub`] (`support_events() == true`) for testing cluster
/// event synchronization (`Cluster Quota Sync`, cache purge broadcast) without etcd.
pub fn new_memory_config_manager_with_events(
    data: &str,
    path: Option<PathBuf>,
    hub: crate::MemoryEventHub,
) -> ConfigManager {
    let mut storage = MemoryStorage::new(data).with_event_hub(hub);
    if let Some(path) = path {
        storage = storage.with_path(path);
    }
    ConfigManager::new(Arc::new(storage), ConfigMode::Single)
}

pub fn new_etcd_config_manager(path: &str) -> Result<ConfigManager> {
    let storage = EtcdStorage::new(path)?;
    Ok(ConfigManager::new(
        Arc::new(storage),
        ConfigMode::MultiByItem,
    ))
}

pub struct ConfigManager {
    pub(super) storage: Arc<dyn Storage>,
    pub(super) mode: ConfigMode,
    pub(super) current_config: ArcSwap<PingapConfig>,
    /// The hash of `current_config`, worked out when it is set; `None`
    /// until a configuration has been.
    pub(super) current_hash: ArcSwapOption<String>,
    // Serializes read-modify-write config mutations (update/delete/save_all/begin_write)
    // so concurrent admin/ACME writes to the same storage file cannot clobber
    // each other's changes.
    pub(super) write_lock: tokio::sync::Mutex<()>,
    // Held by whoever reads the running configuration to write it back
    // changed, see `lock_current_config`.
    pub(super) current_lock: tokio::sync::Mutex<()>,
    /// In-memory snapshot ring buffer used when the backend does not persist
    /// snapshots or when persisted snapshot writes fail transiently.
    pub(super) memory_snapshots: parking_lot::RwLock<VecDeque<ConfigSnapshot>>,
}

impl ConfigManager {
    pub fn new(storage: Arc<dyn Storage>, mode: ConfigMode) -> Self {
        Self {
            storage,
            mode,
            current_config: ArcSwap::from_pointee(PingapConfig::default()),
            current_hash: ArcSwapOption::const_empty(),
            write_lock: tokio::sync::Mutex::new(()),
            current_lock: tokio::sync::Mutex::new(()),
            memory_snapshots: parking_lot::RwLock::new(VecDeque::new()),
        }
    }
    pub fn support_observer(&self) -> bool {
        self.storage.support_observer()
    }
    /// Fails when the storage does not take writes, see
    /// [`Storage::ensure_writable`].
    pub fn ensure_writable(&self) -> Result<()> {
        self.storage.ensure_writable()
    }
    pub async fn observe(&self) -> Result<Observer> {
        self.storage.observe().await
    }
    /// Attempts to acquire a distributed advisory lock in the underlying
    /// storage (backed by an etcd lease + CAS on etcd deployments; no-op on
    /// single-node file/memory storage).
    pub async fn try_acquire_lock(
        &self,
        key: &str,
        ttl: std::time::Duration,
    ) -> Result<Option<crate::StorageLock>> {
        self.storage.try_acquire_lock(key, ttl).await
    }

    /// Whether the underlying configuration backend supports cluster events.
    pub fn support_events(&self) -> bool {
        self.storage.support_events()
    }

    /// Publishes a cluster event payload on `channel`.
    pub async fn publish_event(
        &self,
        channel: &str,
        payload: &str,
        ttl: std::time::Duration,
    ) -> Result<()> {
        self.storage.publish_event(channel, payload, ttl).await
    }

    /// Subscribes to cluster events on `channel`.
    pub async fn subscribe_events(
        &self,
        channel: &str,
    ) -> Result<Option<EventObserver>> {
        self.storage.subscribe_events(channel).await
    }

    pub fn get_current_config(&self) -> Arc<PingapConfig> {
        self.current_config.load().clone()
    }
    pub fn set_current_config(&self, config: PingapConfig) {
        // Mutates only this ConfigManager instance; process-global trusted-proxy
        // synchronization belongs to the runtime effects seam (`ProxyRuntime`)
        // and control-panel refreshes (`apply_stored_trusted_proxies`).
        //
        // Once here, not by whoever asks for it: the hash is every entry
        // written out, and the admin's home page asks every five seconds.
        let hash = config.hash().unwrap_or_default();
        self.current_config.store(Arc::new(config));
        self.current_hash.store(Some(Arc::new(hash)));
    }
    /// To be held from reading the running configuration until what was
    /// made of it is set, by everyone who does so while the process runs:
    /// a reload, and the ACME service putting a certificate into its
    /// entry. Each used to set what it had made of a configuration the
    /// other had replaced meanwhile, and the other's change was gone: a
    /// renewed certificate out of the running configuration, to be ordered
    /// again at the next check.
    ///
    /// It is not the lock the writes to the storage are made under, and
    /// it is not taken again by who holds it.
    pub async fn lock_current_config(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.current_lock.lock().await
    }
    /// The hash of the running configuration, `None` when none has been
    /// set: a control panel node stores a configuration and runs none.
    pub fn current_config_hash(&self) -> Option<Arc<String>> {
        self.current_hash.load_full()
    }

    /// get storage key
    pub(super) fn get_key(
        &self,
        category: &Category,
        name: &str,
    ) -> Result<String> {
        // Config item names are single path segments, so a path separator (or
        // NUL) can only come from an attacker crafting a traversal such as
        // `../../etc/foo`. Reject those before the name is joined onto the
        // storage directory: without a separator the name stays one path
        // component and cannot climb out of the category directory.
        if name.contains('/') || name.contains('\\') || name.contains('\0') {
            return Err(Error::Invalid {
                message: format!("invalid config name: {name:?}"),
            });
        }
        let key = match self.mode {
            ConfigMode::Single => SINGLE_KEY.to_string(),
            ConfigMode::MultiByType => {
                format!("{}.toml", format_category(category))
            },
            ConfigMode::MultiByItem => {
                if *category == Category::Basic {
                    format!("{}.toml", format_category(category))
                } else {
                    format!("{}/{}.toml", format_category(category), name)
                }
            },
        };
        Ok(key)
    }

    /// The whole configuration as the storage holds it, one TOML document.
    /// Cheaper than [`ConfigManager::load_all`] when the caller only wants
    /// to know whether anything changed since it last looked.
    pub async fn load_all_raw(&self) -> Result<String> {
        self.storage.fetch("").await
    }

    pub async fn load_all(&self) -> Result<PingapTomlConfig> {
        PingapTomlConfig::from_toml(&self.load_all_raw().await?)
    }

    /// Whether `key` is a file this `ConfigMode` itself writes.
    ///
    /// Reads accept any layout the loader can glob, but every write -
    /// `get`/`update`/`delete`, the admin panel, the ACME certificate save -
    /// only ever addresses these canonical names. A file outside this set is
    /// therefore configuration the write path cannot see or maintain: `get`
    /// misses it (an ACME certificate defined there was silently never
    /// saved), and a category write puts a second copy of its tables next to
    /// it, after which the concatenated document stops parsing with a
    /// `duplicate key` whose line number matches no individual file.
    pub(super) fn is_canonical_key(&self, key: &str) -> bool {
        const CATEGORIES: [Category; 8] = [
            Category::Basic,
            Category::Server,
            Category::Stream,
            Category::Location,
            Category::Upstream,
            Category::Plugin,
            Category::Certificate,
            Category::Storage,
        ];
        match self.mode {
            ConfigMode::Single => true,
            // One `<category>.toml` per category, all at the top level.
            ConfigMode::MultiByType => CATEGORIES.iter().any(|category| {
                key == format!("{}.toml", format_category(category))
            }),
            // `basic.toml` at the top level, everything else as one
            // `<category>/<name>.toml` per item.
            ConfigMode::MultiByItem => {
                if key == "basic.toml" {
                    return true;
                }
                let Some((dir, name)) = key.split_once('/') else {
                    return false;
                };
                !name.contains('/')
                    && CATEGORIES.iter().any(|category| {
                        *category != Category::Basic
                            && dir == format_category(category)
                    })
            },
        }
    }

    /// Config files the current mode would never have written itself: another
    /// mode's layout (`pingap.toml` from the days the directory did not exist
    /// yet, `certificates.toml` in a by item directory) or a hand combined
    /// file holding several categories. The loader reads them all the same,
    /// which is exactly the trap - everything works until the first write.
    async fn stale_layout_keys(&self) -> Result<Vec<String>> {
        // Everything lives in the one file the user pointed at, so there is
        // no directory around it to hold a competing layout.
        if self.mode == ConfigMode::Single {
            return Ok(vec![]);
        }
        let keys = self.storage.list_keys("").await?;
        Ok(keys
            .into_iter()
            .filter(|key| !self.is_canonical_key(key))
            .collect())
    }

    /// Refuses a write that would leave an entry defined twice, or drop
    /// one it was not about.
    ///
    /// The loader reads every `.toml` file of the directory; a write goes
    /// to the files of the layout and to no other (`is_canonical_key`),
    /// and rewrites the one it goes to with what belongs there. A file
    /// beside them is merged into the layout when the process starts
    /// ([`ConfigManager::migrate_layout`]), but one that is put there
    /// while it runs is read like the rest, and what it defines is part
    /// of what a write puts into the file of its category: the same table
    /// in two files. From then on the storage does not load - not for a
    /// reload, not for the next write, not for the next start - and the
    /// write that did it was answered with a success. The same goes for
    /// a table that was put into a file of the layout it does not belong
    /// in, `[locations.x]` in `upstreams.toml`: written a second time by
    /// the next write of a location, dropped by the next one of an
    /// upstream.
    ///
    /// What a write touches is its category where a category is one file,
    /// and its entry where an entry is; `None` for all of it. A file that
    /// has nothing to do with that is no reason to refuse. Nor is anything
    /// refused in a storage that does not load as it is, where the write
    /// may be the one that repairs it: of an entry that is a file of its
    /// own, or of everything at once. (A write of a category that is one
    /// file reads the whole storage first, and fails there.)
    ///
    /// Where an entry is a file, the files of the other entries are not
    /// read for this: that would be all of them, at every write.
    pub(super) async fn refuse_duplicating_write(
        &self,
        category: Option<&Category>,
        name: Option<&str>,
    ) -> Result<()> {
        if self.mode == ConfigMode::Single {
            return Ok(());
        }
        let by_item = self.mode == ConfigMode::MultiByItem;
        // An item of its own, except for the basic settings: they are one
        // table in one file in every layout.
        let name = name.filter(|_| {
            by_item && category.is_some_and(|c| *c != Category::Basic)
        });
        let target = match category {
            Some(category) => {
                Some(self.get_key(category, name.unwrap_or_default())?)
            },
            None => None,
        };
        let mut problems = vec![];
        // Whether one of them is about a file that is not of the layout,
        // which a start merges into it.
        let mut beside_the_layout = false;
        for key in self.storage.list_keys("").await? {
            let is_target = Some(&key) == target.as_ref();
            // The file that is written, the ones that are not of the
            // layout, and - where there are only a few - all the others.
            let looked_at = is_target
                || !self.is_canonical_key(&key)
                || (!by_item && category.is_some());
            if !looked_at {
                continue;
            }
            // A file that does not read or parse is nothing this can
            // speak for: the configuration does not load with it either.
            let Ok(data) = self.storage.fetch(&key).await else {
                continue;
            };
            let Ok(document) = PingapTomlConfig::from_toml(&data) else {
                continue;
            };
            let written = document.entry_names(category, name);
            if !is_target {
                if !written.is_empty() {
                    beside_the_layout |= !self.is_canonical_key(&key);
                    problems.push(format!(
                        "{key} defines {}, which this would write a second time or leave as it is",
                        written.join(", ")
                    ));
                }
                continue;
            }
            let written: HashSet<String> = written.into_iter().collect();
            let others: Vec<String> = document
                .entry_names(None, None)
                .into_iter()
                .filter(|entry| !written.contains(entry))
                .collect();
            if !others.is_empty() {
                problems.push(format!(
                    "{key} also holds {}, which this would drop from it",
                    others.join(", ")
                ));
            }
        }
        if problems.is_empty() {
            return Ok(());
        }
        let repairs = by_item || category.is_none();
        if repairs && self.load_all().await.is_err() {
            return Ok(());
        }
        let advice = if beside_the_layout {
            "; a file that is not one of the layout's is merged into it when a server starts on this directory"
        } else {
            ""
        };
        Err(Error::Invalid {
            message: format!(
                "refused: {}. Move these entries into the files this config layout writes{advice}.",
                problems.join("; ")
            ),
        })
    }

    /// Whether the entry `name` of `category` can be written, as far as
    /// can be told without writing it. For who has something to do first
    /// that is not undone when the write is refused: an ACME order, whose
    /// certificate was issued and then dropped, at every attempt.
    pub async fn ensure_entry_writable(
        &self,
        category: Category,
        name: &str,
    ) -> Result<()> {
        self.ensure_writable()?;
        // The key is checked as a write checks it.
        self.get_key(&category, name)?;
        self.refuse_duplicating_write(Some(&category), Some(name))
            .await
    }

    /// Rewrites the configuration in canonical form and retires the files the
    /// current mode would never have written itself - another mode's leftovers
    /// or hand combined files.
    ///
    /// Call this once, before the first read, and never after a write. The
    /// admin panel edits a single entry through [`ConfigManager::update`],
    /// which only holds that entry and so cannot safely clean up a file
    /// containing all the others - it is that write which turns a directory
    /// carrying one non-canonical file into a directory carrying two copies
    /// of its tables. Doing the migration up front is also the last moment
    /// the directory still parses.
    ///
    /// Returns a description of every retired file. An empty vec means there
    /// was nothing to migrate, which is the normal case and costs one
    /// directory listing.
    pub async fn migrate_layout(&self) -> Result<Vec<String>> {
        let stale = self.stale_layout_keys().await?;
        if stale.is_empty() {
            return Ok(vec![]);
        }
        let config = match self.load_all().await {
            Ok(config) => config,
            Err(e) => {
                // Both layouts are already present, so the concatenated
                // document no longer parses and there is nothing to migrate
                // from. Which copy of a table should win is not ours to guess,
                // so name the files and let the operator merge them.
                return Err(Error::Invalid {
                    message: format!(
                        "config directory holds more than one layout and no longer parses ({e}); files written by the previous layout: {}. Merge what is still needed into the current layout and remove them.",
                        stale.join(", ")
                    ),
                });
            },
        };
        // Write the new layout before retiring the old one: interrupted the
        // other way round, the configuration would be gone. Without the
        // check of a write: the files it would refuse for are the ones
        // that are retired next.
        {
            let _guard = self.write_lock.lock().await;
            self.save_all_locked(&config, true).await?;
        }
        let mut retired = Vec::with_capacity(stale.len());
        for key in stale {
            retired.push(self.storage.retire(&key).await?);
        }
        Ok(retired)
    }
    pub async fn save_all(&self, config: &PingapTomlConfig) -> Result<()> {
        let _guard = self.write_lock.lock().await;
        self.refuse_duplicating_write(None, None).await?;
        self.save_all_locked(config, false).await
    }
    /// [`ConfigManager::save_all`], by who holds the write lock.
    async fn save_all_locked(
        &self,
        config: &PingapTomlConfig,
        write_all: bool,
    ) -> Result<()> {
        match self.mode {
            ConfigMode::Single => {
                self.storage
                    .save(
                        &self.get_key(&Category::Basic, "")?,
                        &to_string_pretty(config)?,
                    )
                    .await?;
            },
            ConfigMode::MultiByType => {
                for category in [
                    Category::Basic,
                    Category::Server,
                    Category::Stream,
                    Category::Location,
                    Category::Upstream,
                    Category::Plugin,
                    Category::Certificate,
                    Category::Storage,
                ]
                .iter()
                {
                    let value = config.get_category_toml(category)?;
                    self.storage
                        .save(&self.get_key(category, "")?, &value)
                        .await?;
                }
            },
            ConfigMode::MultiByItem => {
                let existing = self.load_all().await.ok();
                if !write_all && let Some(ref existing) = existing {
                    let delta = compute_toml_delta(existing, config);
                    for item in delta.added.iter().chain(delta.updated.iter()) {
                        let key = self.get_key(&item.category, &item.name)?;
                        let value =
                            config.get_toml(&item.category, &item.name)?;
                        self.storage.save(&key, &value).await?;
                    }
                    for item in &delta.removed {
                        let key = self.get_key(&item.category, &item.name)?;
                        self.storage.delete(&key).await?;
                    }
                    return Ok(());
                }
                let basic_config = config.get_toml(&Category::Basic, "")?;
                self.storage
                    .save(&self.get_key(&Category::Basic, "")?, &basic_config)
                    .await?;

                for (category, value) in [
                    (Category::Server, config.servers.clone()),
                    (Category::Stream, config.streams.clone()),
                    (Category::Location, config.locations.clone()),
                    (Category::Upstream, config.upstreams.clone()),
                    (Category::Plugin, config.plugins.clone()),
                    (Category::Certificate, config.certificates.clone()),
                    (Category::Storage, config.storages.clone()),
                ] {
                    let Some(value) = value else {
                        continue;
                    };
                    for name in value.keys() {
                        let value = config.get_toml(&category, name)?;
                        self.storage
                            .save(&self.get_key(&category, name)?, &value)
                            .await?;
                    }
                }
                // Each item is a file (or key) of its own, so one that the
                // new config drops has to be removed: saving the rest left
                // it in place, and an import brought back nothing less than
                // what was there before. The other layouts rewrite a whole
                // category at a time and lose it on their own.
                if let Some(existing) = existing {
                    for (category, old, new) in [
                        (Category::Server, existing.servers, &config.servers),
                        (Category::Stream, existing.streams, &config.streams),
                        (
                            Category::Location,
                            existing.locations,
                            &config.locations,
                        ),
                        (
                            Category::Upstream,
                            existing.upstreams,
                            &config.upstreams,
                        ),
                        (Category::Plugin, existing.plugins, &config.plugins),
                        (
                            Category::Certificate,
                            existing.certificates,
                            &config.certificates,
                        ),
                        (
                            Category::Storage,
                            existing.storages,
                            &config.storages,
                        ),
                    ] {
                        for name in old.iter().flat_map(|old| old.keys()) {
                            let kept = new
                                .as_ref()
                                .is_some_and(|new| new.contains_key(name));
                            if !kept {
                                self.storage
                                    .delete(&self.get_key(&category, name)?)
                                    .await?;
                            }
                        }
                    }
                }
            },
        }

        Ok(())
    }
    pub async fn update<T: Serialize + Send + Sync>(
        &self,
        category: Category,
        name: &str,
        value: &T,
    ) -> Result<()> {
        self.update_checked(category, name, value, None).await
    }
    /// [`ConfigManager::update`], with `check` asked about the change
    /// first. It sees the stored configuration and the one the change
    /// leads to, both read under the write lock, so what it approves is
    /// what gets written.
    pub async fn update_checked<T: Serialize + Send + Sync>(
        &self,
        category: Category,
        name: &str,
        value: &T,
        check: Option<ChangeCheck>,
    ) -> Result<()> {
        self.update_checked_with_condition(category, name, value, check, None)
            .await
            .map(|_| ())
    }
    /// Conditional [`ConfigManager::update_checked`] that enforces an
    /// optional [`EntryCondition`] atomically (using revision CAS on etcd in
    /// [`ConfigMode::MultiByItem`]) and returns the written entry digest.
    pub async fn update_checked_with_condition<T: Serialize + Send + Sync>(
        &self,
        category: Category,
        name: &str,
        value: &T,
        check: Option<ChangeCheck>,
        condition: Option<&EntryCondition>,
    ) -> Result<String> {
        let _guard = self.write_lock.lock().await;
        self.update_locked(category, name, value, check, condition)
            .await
    }
    /// Changes the entry `name` of `category` as it is stored now: `change`
    /// is given the entry, read under the write lock, and what it makes of
    /// it is written before the lock is let go - when it returns `true`;
    /// with `false` it has looked at the entry and wants nothing written.
    /// `Ok(false)`, and nothing written, in that case and when there is no
    /// such entry.
    ///
    /// For who has only a part of the entry to write, and took its time
    /// getting it: a `get` followed by an `update` writes back whatever
    /// the entry was when it was read, over every change made since.
    ///
    /// The lock is this process's. Another one on the same storage is not
    /// kept out between the read and the write, which are moments apart.
    pub async fn modify<T, F>(
        &self,
        category: Category,
        name: &str,
        change: F,
    ) -> Result<bool>
    where
        T: Serialize + DeserializeOwned + Send + Sync,
        F: FnOnce(&mut T) -> bool + Send,
    {
        let _guard = self.write_lock.lock().await;
        let Some(mut value) = self.get::<T>(category.clone(), name).await?
        else {
            return Ok(false);
        };
        if !change(&mut value) {
            return Ok(false);
        }
        self.update_locked(category, name, &value, None, None)
            .await?;
        Ok(true)
    }
    async fn save_item_with_condition(
        &self,
        key: &str,
        category: &Category,
        name: &str,
        value: &Value,
        check: Option<ChangeCheck>,
        condition: &EntryCondition,
    ) -> Result<()> {
        let current = self.storage.fetch_entry(key).await?;
        let current_doc = PingapTomlConfig::from_toml(
            current.value.as_deref().unwrap_or(""),
        )?;
        check_entry_condition(&current_doc, category, name, condition)?;
        if let Some(check) = check
            && let Ok(stored) = self.load_all().await
        {
            let mut candidate = stored.clone();
            candidate.update(category, name, value.clone());
            run_check(check, stored, candidate).await?;
        }
        let encoded = format_item_toml_config(value, category, name)?;
        if self
            .storage
            .save_if_revision(key, &encoded, current.revision)
            .await?
        {
            return Ok(());
        }
        let latest = self.storage.fetch_entry(key).await?;
        let latest_doc =
            PingapTomlConfig::from_toml(latest.value.as_deref().unwrap_or(""))
                .unwrap_or_default();
        Err(entry_conflict_error(&latest_doc, category, name, condition))
    }
    /// [`ConfigManager::update_checked_with_condition`], by who holds the write lock.
    async fn update_locked<T: Serialize + Send + Sync>(
        &self,
        category: Category,
        name: &str,
        value: &T,
        check: Option<ChangeCheck>,
        condition: Option<&EntryCondition>,
    ) -> Result<String> {
        let key = self.get_key(&category, name)?;
        self.refuse_duplicating_write(Some(&category), Some(name))
            .await?;
        let raw_value =
            Value::try_from(value).map_err(|e| Error::Ser { source: e })?;
        let new_digest = entry_digest_from_toml(&category, Some(&raw_value))
            .unwrap_or_else(|| entry_digest_serializable(value));
        // update by item
        if self.mode == ConfigMode::MultiByItem {
            if let Some(cond) = condition {
                self.save_item_with_condition(
                    &key, &category, name, &raw_value, check, cond,
                )
                .await?;
                return Ok(new_digest);
            }
            // An item is a file of its own and is written without reading
            // the others. A check needs them; when they do not load there
            // is nothing to compare with, and the item is written as
            // before - it may be the very one that repairs the storage.
            if let Some(check) = check
                && let Ok(stored) = self.load_all().await
            {
                let mut candidate = stored.clone();
                candidate.update(&category, name, raw_value.clone());
                run_check(check, stored, candidate).await?;
            }
            let encoded = format_item_toml_config(&raw_value, &category, name)?;
            self.storage.save(&key, &encoded).await?;
            return Ok(new_digest);
        }
        // load all config
        let mut config = self.load_all().await?;
        if let Some(cond) = condition {
            check_entry_condition(&config, &category, name, cond)?;
        }
        if let Some(check) = check {
            let stored = config.clone();
            config.update(&category, name, raw_value);
            config = run_check(check, stored, config).await?;
        } else {
            config.update(&category, name, raw_value);
        }
        // update by type
        let encoded = if self.mode == ConfigMode::MultiByType {
            config.get_category_toml(&category)?
        } else {
            to_string_pretty(&config)?
        };

        self.storage.save(&key, &encoded).await?;
        Ok(new_digest)
    }
    /// Every entry of `category` as the storage holds it.
    ///
    /// Where the layout keeps the categories apart only this one is read,
    /// so what is wrong with an entry of another does not stand in the
    /// way; with the whole configuration in one file it is that file.
    pub async fn load_category(
        &self,
        category: Category,
    ) -> Result<PingapTomlConfig> {
        let name = format_category(&category);
        let key = match self.mode {
            ConfigMode::Single => SINGLE_KEY.to_string(),
            ConfigMode::MultiByType => format!("{name}.toml"),
            ConfigMode::MultiByItem if category == Category::Basic => {
                format!("{name}.toml")
            },
            ConfigMode::MultiByItem => format!("{name}/"),
        };
        let data = self.storage.fetch(&key).await?;
        PingapTomlConfig::from_toml(&data)
    }
    pub async fn get<T: DeserializeOwned + Send>(
        &self,
        category: Category,
        name: &str,
    ) -> Result<Option<T>> {
        let key = self.get_key(&category, name)?;
        let data = self.storage.fetch(&key).await?;
        let config = PingapTomlConfig::from_toml(&data)?;

        match config.get(&category, name) {
            Some(value) => value
                .clone()
                .try_into()
                .map(Some)
                .map_err(|e| Error::De { source: e }),
            None => Ok(None),
        }
    }
    async fn delete_item_with_condition(
        &self,
        key: &str,
        category: &Category,
        name: &str,
        condition: &EntryCondition,
    ) -> Result<()> {
        let current = self.storage.fetch_entry(key).await?;
        let current_doc = PingapTomlConfig::from_toml(
            current.value.as_deref().unwrap_or(""),
        )?;
        check_entry_condition(&current_doc, category, name, condition)?;
        if let Ok(stored) = self.load_all().await {
            check_removable_in_doc(&stored, category, name)?;
        }
        if self
            .storage
            .delete_if_revision(key, current.revision)
            .await?
        {
            return Ok(());
        }
        let latest = self.storage.fetch_entry(key).await?;
        let latest_doc =
            PingapTomlConfig::from_toml(latest.value.as_deref().unwrap_or(""))
                .unwrap_or_default();
        Err(entry_conflict_error(&latest_doc, category, name, condition))
    }
    pub async fn delete(&self, category: Category, name: &str) -> Result<()> {
        self.delete_with_condition(category, name, None).await
    }
    /// Conditional [`ConfigManager::delete`] enforcing an optional
    /// [`EntryCondition`] before removing the item.
    pub async fn delete_with_condition(
        &self,
        category: Category,
        name: &str,
        condition: Option<&EntryCondition>,
    ) -> Result<()> {
        let _guard = self.write_lock.lock().await;
        let key = self.get_key(&category, name)?;
        // Also for the entry that is to go: where it is defined in a file
        // of another layout, removing it from the files of this one
        // removes nothing.
        self.refuse_duplicating_write(Some(&category), Some(name))
            .await?;

        if self.mode == ConfigMode::MultiByItem {
            if let Some(cond) = condition {
                return self
                    .delete_item_with_condition(&key, &category, name, cond)
                    .await;
            }
            if let Ok(stored) = self.load_all().await {
                check_removable_in_doc(&stored, &category, name)?;
            }
            return self.storage.delete(&key).await;
        }

        // Refuse to remove something still referenced - in the storage,
        // read here under the write lock. The config this process runs
        // is another matter: a node without auto reload still runs the one
        // it started with, and a control panel node (`--cp`) none at all,
        // so there an upstream could be deleted from under its location
        // and the stored config no longer loaded anywhere.
        //
        // With the includes replaced, for what an entry takes from a
        // fragment (its `upstream`, its `plugins`), and as written, for
        // the `includes` themselves. A storage that does not load cannot
        // be asked, and removing an entry may be what repairs it.
        if let Some(cond) = condition {
            let mut config = self.load_all().await?;
            check_entry_condition(&config, &category, name, cond)?;
            check_removable_in_doc(&config, &category, name)?;
            config.delete(&category, name);
            let value = if self.mode == ConfigMode::MultiByType {
                config.get_category_toml(&category)?
            } else {
                to_string_pretty(&config)?
            };
            return self.storage.save(&key, &value).await;
        }
        if let Ok(stored) = self.load_all().await {
            check_removable_in_doc(&stored, &category, name)?;
        }
        let mut config = self.load_all().await?;
        config.delete(&category, name);
        let value = if self.mode == ConfigMode::MultiByType {
            config.get_category_toml(&category)?
        } else {
            to_string_pretty(&config)?
        };
        self.storage.save(&key, &value).await
    }
    pub fn support_history(&self) -> bool {
        self.storage.support_history()
    }
    pub fn support_snapshots(&self) -> bool {
        self.storage.support_snapshots()
    }
    pub async fn load_snapshots(&self) -> Result<Vec<ConfigSnapshot>> {
        self.storage.load_snapshots().await
    }
    pub async fn save_snapshot(
        &self,
        snapshot: &ConfigSnapshot,
        keep: usize,
    ) -> Result<()> {
        self.storage.save_snapshot(snapshot, keep).await
    }
    /// What the storage holds under the key of an entry, as it is: the
    /// entry itself, or the file it is one part of - of its category, or
    /// of the whole configuration. That is also what a version of its
    /// history is.
    pub async fn fetch_raw(
        &self,
        category: Category,
        name: &str,
    ) -> Result<String> {
        let key = self.get_key(&category, name)?;
        self.storage.fetch(&key).await
    }
    pub async fn history(
        &self,
        category: Category,
        name: &str,
    ) -> Result<Option<Vec<History>>> {
        if !self.storage.support_history() {
            return Ok(None);
        }
        let key = self.get_key(&category, name)?;
        self.storage.fetch_history(&key).await
    }

    pub fn mode(&self) -> &ConfigMode {
        &self.mode
    }

    /// Acquires `write_lock`, loads the full stored document (plus per-item
    /// backend revisions when supported), and returns an RAII transaction guard.
    pub async fn begin_write(&self) -> Result<ConfigWriteTx<'_>> {
        let guard = self.write_lock.lock().await;
        self.ensure_writable()?;

        let (parsed, revisions) = match self.storage.fetch_all_entries().await?
        {
            Some(entries) => {
                let mut revs = BTreeMap::new();
                let mut raw = String::new();
                for (k, entry) in &entries {
                    revs.insert(k.clone(), entry.revision.unwrap_or(0));
                    if let Some(ref val) = entry.value {
                        if !raw.is_empty() {
                            raw.push('\n');
                        }
                        raw.push_str(val);
                    }
                }
                (PingapTomlConfig::from_toml(&raw), Some(revs))
            },
            None => {
                let res = match self.load_all_raw().await {
                    Ok(raw) => PingapTomlConfig::from_toml(&raw),
                    Err(e) => Err(e),
                };
                (res, None)
            },
        };

        let (stored, stored_healthy, stored_error) = match parsed {
            Ok(doc) => (doc, true, None),
            Err(err) => {
                (PingapTomlConfig::default(), false, Some(err.to_string()))
            },
        };

        Ok(ConfigWriteTx {
            manager: self,
            _guard: guard,
            stored,
            stored_healthy,
            stored_error,
            revisions,
        })
    }
}
