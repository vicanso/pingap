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

use crate::PingapConfig;
use crate::common::convert_running_config;
use crate::convert_toml_config;
use crate::etcd_storage::EtcdStorage;
use crate::file_storage::{FileStorage, is_config_dir};
use crate::memory_storage::MemoryStorage;
use crate::reference::MissingReference;
use crate::secrets::mask_snapshot_toml_with_entry_referenced;
use crate::storage::{
    CasCommitOutcome, ConfigSnapshot, History, MAX_CONFIG_SNAPSHOTS, Storage,
    StorageDeltaOp, StorageRevisionGuard, cmp_snapshots_newest_first,
};
use crate::{
    Category, ConflictDetail, EntryCondition, Error, EventObserver, Observer,
    entry_digest_from_toml, entry_digest_serializable,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use pingap_util::resolve_path;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use toml::{Value, map::Map};

type Result<T, E = Error> = std::result::Result<T, E>;

pub fn format_category(category: &Category) -> &str {
    match category {
        Category::Basic => "basic",
        Category::Server => "servers",
        Category::Stream => "streams",
        Category::Location => "locations",
        Category::Upstream => "upstreams",
        Category::Plugin => "plugins",
        Category::Certificate => "certificates",
        Category::Storage => "storages",
    }
}

fn to_string_pretty<T>(value: &T) -> Result<String>
where
    T: serde::ser::Serialize + ?Sized,
{
    toml::to_string_pretty(value).map_err(|e| Error::Ser { source: e })
}

/// Serializes `value` as the one table `key` of a document, by reference:
/// `[key]` / `[key.name]` sections without first cloning the value into a
/// `toml::Value` wrapper.
fn wrap_toml<T>(key: &str, value: &T) -> Result<String>
where
    T: serde::ser::Serialize + ?Sized,
{
    to_string_pretty(&BTreeMap::from([(key, value)]))
}

#[derive(Deserialize, Debug, Serialize, Clone, Default)]
pub struct PingapTomlConfig {
    pub basic: Option<Value>,
    pub servers: Option<Map<String, Value>>,
    pub streams: Option<Map<String, Value>>,
    pub upstreams: Option<Map<String, Value>>,
    pub locations: Option<Map<String, Value>>,
    pub plugins: Option<Map<String, Value>>,
    pub certificates: Option<Map<String, Value>>,
    pub storages: Option<Map<String, Value>>,
    /// What the document has at its top level besides the sections above.
    /// Kept so that it can be reported ([`PingapTomlConfig::unknown_keys`]);
    /// it is not written back.
    #[serde(flatten, skip_serializing)]
    pub unknown: Map<String, Value>,
}

/// The document holding just `value` as `[category]` (basic) or
/// `[category.name]` (everything else).
fn format_item_toml_config(
    value: &Value,
    category: &Category,
    name: &str,
) -> Result<String> {
    let key = format_category(category);
    if name.is_empty() {
        return wrap_toml(key, value);
    }
    wrap_toml(key, &BTreeMap::from([(name, value)]))
}

impl PingapTomlConfig {
    /// Parses a whole configuration document.
    pub fn from_toml(data: &str) -> Result<Self> {
        toml::from_str(data).map_err(|e| Error::De { source: e })
    }
    /// The loose form of a resolved configuration: what `--sync` writes to
    /// another storage and what a validation round trip reads back. Goes
    /// through `toml::Value`, not through text.
    pub fn from_pingap_config(config: &PingapConfig) -> Result<Self> {
        Value::try_from(config)
            .map_err(|e| Error::Ser { source: e })?
            .try_into()
            .map_err(|e| Error::De { source: e })
    }
    pub fn to_toml(&self) -> Result<String> {
        to_string_pretty(self)
    }
    /// The configuration as it is written, its includes replaced by what
    /// they name or left in place. A `$ENV:` or `$FILE:` reference stays
    /// the text it is: this is what the admin shows and stores, and what
    /// is printed or copied elsewhere.
    pub fn to_pingap_config(
        &self,
        replace_include: bool,
    ) -> Result<PingapConfig> {
        convert_toml_config(self, replace_include)
    }
    /// The configuration to run with: includes replaced, and then every
    /// value written `$ENV:NAME` or `$FILE:/path` replaced by what it
    /// names. `missing` says what a reference that names nothing here is:
    /// an error where the configuration is to run, left as it is on a
    /// node that only stores it.
    ///
    /// Reads files; not for a thread that serves requests.
    pub fn to_running_config(
        &self,
        missing: MissingReference,
    ) -> Result<PingapConfig> {
        convert_running_config(self, missing)
    }
    /// A hash of what the files named by the `$FILE:` references of this
    /// document hold now, `0` when it names none. The document itself
    /// stays the same when such a file changes, so whoever goes by the
    /// document to tell whether there is something to reload looks at this
    /// too.
    ///
    /// Reads those files; not for a thread that serves requests.
    pub fn referenced_files_hash(&self) -> u64 {
        // What a storage holds is a fragment that ends up in the entries
        // including it, its references with it.
        let fragments: Vec<Value> = self
            .storages
            .iter()
            .flatten()
            .filter_map(|(_, storage)| storage.get("value")?.as_str())
            .filter_map(|value| toml::from_str::<Value>(value).ok())
            .collect();
        let sections = [
            &self.servers,
            &self.streams,
            &self.upstreams,
            &self.locations,
            &self.plugins,
            &self.certificates,
        ];
        crate::reference::files_hash(
            self.basic
                .iter()
                .chain(sections.into_iter().flatten().flat_map(Map::values))
                .chain(fragments.iter()),
        )
    }

    /// The entries this document has, as `category.name` (`basic` for
    /// the basic settings): all of them, the ones of `category`, or the
    /// one entry `name` of it.
    fn entry_names(
        &self,
        category: Option<&Category>,
        name: Option<&str>,
    ) -> Vec<String> {
        let wanted = |of: &Category| category.is_none_or(|c| c == of);
        let mut names = vec![];
        if wanted(&Category::Basic) && self.basic.is_some() {
            names.push(format_category(&Category::Basic).to_string());
        }
        for (of, entries) in [
            (Category::Server, &self.servers),
            (Category::Stream, &self.streams),
            (Category::Location, &self.locations),
            (Category::Upstream, &self.upstreams),
            (Category::Plugin, &self.plugins),
            (Category::Certificate, &self.certificates),
            (Category::Storage, &self.storages),
        ] {
            if !wanted(&of) {
                continue;
            }
            let section = format_category(&of);
            for entry in entries.iter().flat_map(|entries| entries.keys()) {
                if name.is_none_or(|name| name == entry) {
                    names.push(format!("{section}.{entry}"));
                }
            }
        }
        names
    }

    pub fn get_toml(&self, category: &Category, name: &str) -> Result<String> {
        match self.get(category, name) {
            Some(value) => format_item_toml_config(value, category, name),
            None => Ok(String::new()),
        }
    }
    pub fn get_category_toml(&self, category: &Category) -> Result<String> {
        let key = format_category(category);
        fn wrap<T: Serialize>(key: &str, value: Option<&T>) -> Result<String> {
            match value {
                Some(value) => wrap_toml(key, value),
                None => Ok(String::new()),
            }
        }
        match category {
            Category::Basic => wrap(key, self.basic.as_ref()),
            Category::Server => wrap(key, self.servers.as_ref()),
            Category::Stream => wrap(key, self.streams.as_ref()),
            Category::Location => wrap(key, self.locations.as_ref()),
            Category::Upstream => wrap(key, self.upstreams.as_ref()),
            Category::Plugin => wrap(key, self.plugins.as_ref()),
            Category::Certificate => wrap(key, self.certificates.as_ref()),
            Category::Storage => wrap(key, self.storages.as_ref()),
        }
    }
    pub fn update(&mut self, category: &Category, name: &str, value: Value) {
        let name = name.to_string();
        match category {
            Category::Basic => {
                self.basic = Some(value);
            },
            Category::Server => {
                self.servers.get_or_insert_default().insert(name, value);
            },
            Category::Stream => {
                self.streams.get_or_insert_default().insert(name, value);
            },
            Category::Location => {
                self.locations.get_or_insert_default().insert(name, value);
            },
            Category::Upstream => {
                self.upstreams.get_or_insert_default().insert(name, value);
            },
            Category::Plugin => {
                self.plugins.get_or_insert_default().insert(name, value);
            },
            Category::Certificate => {
                self.certificates
                    .get_or_insert_default()
                    .insert(name, value);
            },
            Category::Storage => {
                self.storages.get_or_insert_default().insert(name, value);
            },
        };
    }
    /// The entry that names the storage `name` in its `includes`, as its
    /// kind and its own name.
    pub fn including(&self, name: &str) -> Option<(&'static str, &str)> {
        [
            ("upstream", &self.upstreams),
            ("location", &self.locations),
            ("server", &self.servers),
            ("stream", &self.streams),
        ]
        .into_iter()
        .find_map(|(kind, section)| {
            let (by, _) = section.iter().flatten().find(|(_, entry)| {
                entry
                    .get("includes")
                    .and_then(|list| list.as_array())
                    .is_some_and(|list| {
                        list.iter().any(|item| item.as_str() == Some(name))
                    })
            })?;
            Some((kind, by.as_str()))
        })
    }
    pub fn get(&self, category: &Category, name: &str) -> Option<&Value> {
        let section = match category {
            Category::Basic => return self.basic.as_ref(),
            Category::Server => &self.servers,
            Category::Stream => &self.streams,
            Category::Location => &self.locations,
            Category::Upstream => &self.upstreams,
            Category::Plugin => &self.plugins,
            Category::Certificate => &self.certificates,
            Category::Storage => &self.storages,
        };
        section.as_ref()?.get(name)
    }

    pub fn is_empty(&self) -> bool {
        self.basic.is_none()
            && self.servers.as_ref().is_none_or(Map::is_empty)
            && self.streams.as_ref().is_none_or(Map::is_empty)
            && self.upstreams.as_ref().is_none_or(Map::is_empty)
            && self.locations.as_ref().is_none_or(Map::is_empty)
            && self.plugins.as_ref().is_none_or(Map::is_empty)
            && self.certificates.as_ref().is_none_or(Map::is_empty)
            && self.storages.as_ref().is_none_or(Map::is_empty)
    }
    pub fn delete(&mut self, category: &Category, name: &str) {
        match category {
            Category::Basic => self.basic = None,
            Category::Server => {
                self.servers.get_or_insert_default().remove(name);
            },
            Category::Stream => {
                self.streams.get_or_insert_default().remove(name);
            },
            Category::Location => {
                self.locations.get_or_insert_default().remove(name);
            },
            Category::Upstream => {
                self.upstreams.get_or_insert_default().remove(name);
            },
            Category::Plugin => {
                self.plugins.get_or_insert_default().remove(name);
            },
            Category::Certificate => {
                self.certificates.get_or_insert_default().remove(name);
            },
            Category::Storage => {
                self.storages.get_or_insert_default().remove(name);
            },
        };
    }
}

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

/// A look at a change before it is stored: the configuration the storage
/// holds, and the one it would hold with the change. An error refuses the
/// change, and is what the caller of [`ConfigManager::update_checked`]
/// gets.
///
/// A plain function, so that it can be handed to the blocking pool: a
/// check that builds what the configuration describes resolves names and
/// reads files, which is not work for the thread that serves requests.
pub type ChangeCheck = fn(&PingapTomlConfig, &PingapTomlConfig) -> Result<()>;

fn entry_conflict_error(
    stored: &PingapTomlConfig,
    category: &Category,
    name: &str,
    condition: &EntryCondition,
) -> Error {
    let raw = stored.get(category, name);
    Error::Conflict {
        detail: Box::new(ConflictDetail {
            category: category.clone(),
            name: name.to_string(),
            expected_digest: condition.expected_label(),
            current_digest: entry_digest_from_toml(category, raw),
            current_value: raw.cloned(),
        }),
    }
}

/// Verifies an entry-level optimistic-concurrency precondition against a loaded
/// TOML document, returning [`Error::Conflict`] with current entry state when
/// unmet.
pub fn check_entry_condition(
    stored: &PingapTomlConfig,
    category: &Category,
    name: &str,
    condition: &EntryCondition,
) -> Result<()> {
    let raw = stored.get(category, name);
    let current_digest = entry_digest_from_toml(category, raw);
    if !condition.matches(category, current_digest.as_deref(), raw.is_some()) {
        return Err(Error::Conflict {
            detail: Box::new(ConflictDetail {
                category: category.clone(),
                name: name.to_string(),
                expected_digest: condition.expected_label(),
                current_digest,
                current_value: raw.cloned(),
            }),
        });
    }
    Ok(())
}

pub fn check_removable_in_doc(
    stored: &PingapTomlConfig,
    category: &Category,
    name: &str,
) -> Result<()> {
    if *category == Category::Storage
        && let Some((kind, by)) = stored.including(name)
    {
        return Err(Error::Invalid {
            message: format!("storage({name}) is in used by {kind}({by})"),
        });
    }
    let category = category.to_string();
    for replace_include in [true, false] {
        if let Ok(config) = stored.to_pingap_config(replace_include) {
            config.check_removable(&category, name)?;
        }
    }
    Ok(())
}

/// Runs `check` on the blocking pool and gives `candidate` back with its
/// answer. A check that panics refuses the change.
async fn run_check(
    check: ChangeCheck,
    stored: PingapTomlConfig,
    candidate: PingapTomlConfig,
) -> Result<PingapTomlConfig> {
    tokio::task::spawn_blocking(move || {
        check(&stored, &candidate).map(|_| candidate)
    })
    .await
    .map_err(|e| Error::Invalid {
        message: format!("check of the config change failed: {e}"),
    })?
}

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Identifies a single stored configuration item (or `[basic]` when `name` is empty).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryKey {
    pub category: Category,
    pub name: String,
}

/// Structural diff between a stored configuration document and a candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigDelta {
    pub added: Vec<EntryKey>,
    pub updated: Vec<EntryKey>,
    pub removed: Vec<EntryKey>,
    pub unchanged_count: usize,
    pub basic_changed: bool,
}

impl ConfigDelta {
    /// Returns `true` when zero entries were added, updated, or removed.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.updated.is_empty()
            && self.removed.is_empty()
    }
}

/// Metadata describing an automatic or manual snapshot captured on commit.
#[derive(Debug, Clone, Copy)]
pub struct SnapshotSpec<'a> {
    pub source: &'a str,
    pub remark: &'a str,
    pub dedup_auto: bool,
}

/// Options controlling a [`ConfigWriteTx::commit`] execution.
pub struct CommitOptions<'a> {
    pub conditions: &'a [(Category, String, EntryCondition)],
    pub pre_snapshot: Option<SnapshotSpec<'a>>,
    pub full_replacement: bool,
}

/// Result returned after committing a [`ConfigWriteTx`].
#[derive(Debug, Clone)]
pub struct CommitReceipt {
    pub changed: bool,
    pub basic_changed: bool,
    pub delta: ConfigDelta,
    pub snapshot: Option<ConfigSnapshot>,
}

const SECTION_CATEGORIES: [Category; 7] = [
    Category::Server,
    Category::Stream,
    Category::Location,
    Category::Upstream,
    Category::Plugin,
    Category::Certificate,
    Category::Storage,
];

fn section_map<'a>(
    doc: &'a PingapTomlConfig,
    category: &Category,
) -> Option<&'a Map<String, Value>> {
    match category {
        Category::Basic => None,
        Category::Server => doc.servers.as_ref(),
        Category::Stream => doc.streams.as_ref(),
        Category::Location => doc.locations.as_ref(),
        Category::Upstream => doc.upstreams.as_ref(),
        Category::Plugin => doc.plugins.as_ref(),
        Category::Certificate => doc.certificates.as_ref(),
        Category::Storage => doc.storages.as_ref(),
    }
}

fn diff_section(
    category: &Category,
    stored: Option<&Map<String, Value>>,
    candidate: Option<&Map<String, Value>>,
    delta: &mut ConfigDelta,
) {
    if let Some(cand_map) = candidate {
        for (name, cand_val) in cand_map {
            match stored.and_then(|m| m.get(name)) {
                None => delta.added.push(EntryKey {
                    category: category.clone(),
                    name: name.clone(),
                }),
                Some(st_val) if st_val != cand_val => {
                    delta.updated.push(EntryKey {
                        category: category.clone(),
                        name: name.clone(),
                    });
                },
                Some(_) => delta.unchanged_count += 1,
            }
        }
    }
    if let Some(st_map) = stored {
        for name in st_map.keys() {
            let kept = candidate.is_some_and(|m| m.contains_key(name));
            if !kept {
                delta.removed.push(EntryKey {
                    category: category.clone(),
                    name: name.clone(),
                });
            }
        }
    }
}

/// Computes an item-level structural delta between `stored` and `candidate`.
pub fn compute_toml_delta(
    stored: &PingapTomlConfig,
    candidate: &PingapTomlConfig,
) -> ConfigDelta {
    let mut delta = ConfigDelta::default();
    match (&stored.basic, &candidate.basic) {
        (None, Some(_)) => {
            delta.basic_changed = true;
            delta.added.push(EntryKey {
                category: Category::Basic,
                name: String::new(),
            });
        },
        (Some(a), Some(b)) if a != b => {
            delta.basic_changed = true;
            delta.updated.push(EntryKey {
                category: Category::Basic,
                name: String::new(),
            });
        },
        (Some(_), None) => {
            delta.basic_changed = true;
            delta.removed.push(EntryKey {
                category: Category::Basic,
                name: String::new(),
            });
        },
        (Some(_), Some(_)) => delta.unchanged_count += 1,
        (None, None) => {},
    }
    for cat in SECTION_CATEGORIES {
        diff_section(
            &cat,
            section_map(stored, &cat),
            section_map(candidate, &cat),
            &mut delta,
        );
    }
    delta
}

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

pub struct ConfigManager {
    storage: Arc<dyn Storage>,
    mode: ConfigMode,
    current_config: ArcSwap<PingapConfig>,
    /// The hash of `current_config`, worked out when it is set; `None`
    /// until a configuration has been.
    current_hash: ArcSwapOption<String>,
    // Serializes read-modify-write config mutations (update/delete/save_all/begin_write)
    // so concurrent admin/ACME writes to the same storage file cannot clobber
    // each other's changes.
    write_lock: tokio::sync::Mutex<()>,
    // Held by whoever reads the running configuration to write it back
    // changed, see `lock_current_config`.
    current_lock: tokio::sync::Mutex<()>,
    /// In-memory snapshot ring buffer used when the backend does not persist
    /// snapshots or when persisted snapshot writes fail transiently.
    memory_snapshots: parking_lot::RwLock<VecDeque<ConfigSnapshot>>,
}

/// Exclusive write-locked configuration transaction capturing the baseline
/// stored document and optional per-key backend revisions.
pub struct ConfigWriteTx<'a> {
    manager: &'a ConfigManager,
    _guard: tokio::sync::MutexGuard<'a, ()>,
    stored: PingapTomlConfig,
    stored_healthy: bool,
    stored_error: Option<String>,
    revisions: Option<BTreeMap<String, u64>>,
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
    fn get_key(&self, category: &Category, name: &str) -> Result<String> {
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
    fn is_canonical_key(&self, key: &str) -> bool {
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
    async fn refuse_duplicating_write(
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
    use super::*;
    use crate::{CertificateConf, mask_snapshot_toml};
    use nanoid::nanoid;
    use pretty_assertions::assert_eq;

    fn new_pingap_config() -> PingapTomlConfig {
        let basic_config = r#"auto_restart_check_interval = "1s"
        name = "pingap"
        pid_file = "/tmp/pingap.pid"
        "#;

        let server_config = r#"[server1]
        addr = "127.0.0.1:8080"
        locations = ["location1"]
        threads = 1
        
        [server2]
        addr = "127.0.0.1:8081"
        locations = ["location2"]
        threads = 2
        "#;

        let upstream_config = r#"[upstream1]
        addrs = ["127.0.0.1:7080"]
        
        [upstream2]
        addrs = ["127.0.0.1:7081"]
        "#;

        let location_config = r#"[location1]
        upstream = "upstream1"
        
        [location2]
        upstream = "upstream2"
        "#;

        let plugin_config = r#"[plugin1]
        value = "/plugin1"
        category = "plugin1"
        
        [plugin2]
        value = "/plugin2"
        category = "plugin2"
        "#;

        let certificate_config = r#"[certificate1]
        cert = "/certificate1"
        key = "/key1"
        
        [certificate2]
        cert = "/certificate2"
        key = "/key2"
        "#;
        let storage_config = r#"[storage1]
        value = "/storage1"
        category = "storage1"
        
        [storage2]
        value = "/storage2"
        category = "storage2"
        "#;

        PingapTomlConfig {
            basic: Some(toml::from_str(basic_config).unwrap()),
            servers: Some(toml::from_str(server_config).unwrap()),
            upstreams: Some(toml::from_str(upstream_config).unwrap()),
            locations: Some(toml::from_str(location_config).unwrap()),
            plugins: Some(toml::from_str(plugin_config).unwrap()),
            certificates: Some(toml::from_str(certificate_config).unwrap()),
            storages: Some(toml::from_str(storage_config).unwrap()),
            ..Default::default()
        }
    }

    async fn test_config_manger(manager: ConfigManager, mode: ConfigMode) {
        assert_eq!(true, mode == manager.mode);

        let config = new_pingap_config();

        manager.save_all(&config).await.unwrap();

        // get all data from file
        let data = manager.storage.fetch("").await.unwrap();
        let new_config = toml::from_str::<PingapTomlConfig>(&data).unwrap();

        assert_eq!(toml::to_string(&config), toml::to_string(&new_config));

        let current_config = manager.load_all().await.unwrap();
        assert_eq!(
            toml::to_string(&config).unwrap(),
            toml::to_string(&current_config).unwrap()
        );

        // ----- basic config test start ----- //
        // get basic config
        let value: Value =
            manager.get(Category::Basic, "").await.unwrap().unwrap();
        assert_eq!(
            r#"auto_restart_check_interval = "1s"
name = "pingap"
pid_file = "/tmp/pingap.pid"
"#,
            toml::to_string(&value).unwrap()
        );
        // update basic config
        let new_basic_config: Value = toml::from_str(
            r#"auto_restart_check_interval = "2s"
name = "pingap2"
pid_file = "/tmp/pingap2.pid"
"#,
        )
        .unwrap();
        manager
            .update(Category::Basic, "", &new_basic_config)
            .await
            .unwrap();
        // get new basic config
        let value: Value =
            manager.get(Category::Basic, "").await.unwrap().unwrap();
        assert_eq!(
            toml::to_string(&new_basic_config).unwrap(),
            toml::to_string(&value).unwrap()
        );
        // ----- basic config test end ----- //

        // ----- server config test start ----- //
        // get server config
        let value: Value = manager
            .get(Category::Server, "server1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            r#"addr = "127.0.0.1:8080"
locations = ["location1"]
threads = 1
"#,
            toml::to_string(&value).unwrap()
        );
        // update server config
        let new_server_config: Value = toml::from_str(
            r#"addr = "192.186.1.1:8080"
locations = ["location1"]
threads = 1
"#,
        )
        .unwrap();
        manager
            .update(Category::Server, "server2", &new_server_config)
            .await
            .unwrap();
        // get new server config
        let value: Value = manager
            .get(Category::Server, "server2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            toml::to_string(&new_server_config).unwrap(),
            toml::to_string(&value).unwrap()
        );
        // ----- server config test end ----- //

        // ----- upstream config test start ----- //
        // get upstream config
        let value: Value = manager
            .get(Category::Upstream, "upstream2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            r#"addrs = ["127.0.0.1:7081"]
"#,
            toml::to_string(&value).unwrap()
        );
        // update upstream config
        let new_upstream_config: Value = toml::from_str(
            r#"addrs = ["192.168.1.1:7081"]
"#,
        )
        .unwrap();
        manager
            .update(Category::Upstream, "upstream2", &new_upstream_config)
            .await
            .unwrap();

        // get new upstream config
        let value: Value = manager
            .get(Category::Upstream, "upstream2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            toml::to_string(&new_upstream_config).unwrap(),
            toml::to_string(&value).unwrap()
        );

        // ----- upstream config test end ----- //

        // ----- location config test start ----- //
        // get location config
        let value: Value = manager
            .get(Category::Location, "location2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            r#"upstream = "upstream2"
"#,
            toml::to_string(&value).unwrap()
        );

        // update location config
        let new_location_config: Value = toml::from_str(
            r#"upstream = "upstream22"
"#,
        )
        .unwrap();
        manager
            .update(Category::Location, "location2", &new_location_config)
            .await
            .unwrap();

        // get new location config
        let value: Value = manager
            .get(Category::Location, "location2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            toml::to_string(&new_location_config).unwrap(),
            toml::to_string(&value).unwrap()
        );

        // ----- location config test end ----- //

        // ----- plugin config test start ----- //
        // get plugin config
        let value: Value = manager
            .get(Category::Plugin, "plugin2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            r#"category = "plugin2"
value = "/plugin2"
"#,
            toml::to_string(&value).unwrap()
        );

        // update plugin config
        let new_plugin_config: Value = toml::from_str(
            r#"category = "plugin22"
value = "/plugin22"
"#,
        )
        .unwrap();
        manager
            .update(Category::Plugin, "plugin2", &new_plugin_config)
            .await
            .unwrap();
        // get new plugin config
        let value: Value = manager
            .get(Category::Plugin, "plugin2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            toml::to_string(&new_plugin_config).unwrap(),
            toml::to_string(&value).unwrap()
        );

        // ----- plugin config test end ----- //

        // ----- certificate config test start ----- //
        // get certificate config
        let value: Value = manager
            .get(Category::Certificate, "certificate2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            r#"cert = "/certificate2"
key = "/key2"
"#,
            toml::to_string(&value).unwrap()
        );

        // update certificate config
        let new_certificate_config: Value = toml::from_str(
            r#"cert = "/certificate22"
key = "/key22"
"#,
        )
        .unwrap();
        manager
            .update(
                Category::Certificate,
                "certificate2",
                &new_certificate_config,
            )
            .await
            .unwrap();
        // get new certificate config
        let value: Value = manager
            .get(Category::Certificate, "certificate2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            toml::to_string(&new_certificate_config).unwrap(),
            toml::to_string(&value).unwrap()
        );
        // ----- certificate config test end ----- //

        // ----- storage config test start ----- //
        // get storage config
        let value: Value = manager
            .get(Category::Storage, "storage2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            r#"category = "storage2"
value = "/storage2"
"#,
            toml::to_string(&value).unwrap()
        );
        // update storage config
        let new_storage_config: Value = toml::from_str(
            r#"category = "storage22"
value = "/storage22"
"#,
        )
        .unwrap();
        manager
            .update(Category::Storage, "storage2", &new_storage_config)
            .await
            .unwrap();
        // get new storage config
        let value: Value = manager
            .get(Category::Storage, "storage2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            toml::to_string(&new_storage_config).unwrap(),
            toml::to_string(&value).unwrap()
        );
        // The category on its own: every entry of it, and where the layout
        // keeps the categories apart nothing of the others.
        let stored = manager.load_category(Category::Storage).await.unwrap();
        let mut names: Vec<_> = stored
            .storages
            .iter()
            .flatten()
            .map(|(name, _)| name)
            .collect();
        names.sort();
        assert_eq!(vec!["storage1", "storage2"], names);
        assert_eq!(
            Some(&new_storage_config),
            stored.get(&Category::Storage, "storage2")
        );
        assert_eq!(mode == ConfigMode::Single, stored.upstreams.is_some());
        let basic = manager.load_category(Category::Basic).await.unwrap();
        assert_eq!(true, basic.basic.is_some());
        assert_eq!(mode == ConfigMode::Single, basic.storages.is_some());
        // ----- storage config test end ----- //

        // ----- delete config test start ----- //

        // delete basic config
        manager.delete(Category::Basic, "").await.unwrap();
        let basic_config: Option<Value> =
            manager.get(Category::Basic, "").await.unwrap();
        assert_eq!(None, basic_config);

        // delete server config
        manager.delete(Category::Server, "server1").await.unwrap();
        let server_config: Option<Value> =
            manager.get(Category::Server, "server1").await.unwrap();
        assert_eq!(None, server_config);

        // delete location config: refused while a server in the storage
        // lists it, whatever config this process is running (none, here)
        let err = manager
            .delete(Category::Location, "location1")
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            "Invalid error location(location1) is in used by server(server2)",
            err
        );
        let err = manager
            .delete(Category::Upstream, "upstream1")
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            "Invalid error upstream(upstream1) is in used by location(location1)",
            err
        );
        let server_config: Value = toml::from_str(
            r#"addr = "192.186.1.1:8080"
locations = ["location2"]
threads = 1
"#,
        )
        .unwrap();
        manager
            .update(Category::Server, "server2", &server_config)
            .await
            .unwrap();
        manager
            .delete(Category::Location, "location1")
            .await
            .unwrap();
        let location_config: Option<Value> =
            manager.get(Category::Location, "location1").await.unwrap();
        assert_eq!(None, location_config);

        // delete upstream config
        manager
            .delete(Category::Upstream, "upstream1")
            .await
            .unwrap();
        let upstream_config: Option<Value> =
            manager.get(Category::Upstream, "upstream1").await.unwrap();
        assert_eq!(None, upstream_config);

        // delete plugin config
        manager.delete(Category::Plugin, "plugin1").await.unwrap();
        let plugin_config: Option<Value> =
            manager.get(Category::Plugin, "plugin1").await.unwrap();
        assert_eq!(None, plugin_config);

        // delete certificate config
        manager
            .delete(Category::Certificate, "certificate1")
            .await
            .unwrap();
        let certificate_config: Option<Value> = manager
            .get(Category::Certificate, "certificate1")
            .await
            .unwrap();
        assert_eq!(None, certificate_config);

        // delete storage config
        manager.delete(Category::Storage, "storage1").await.unwrap();
        let storage_config: Option<Value> =
            manager.get(Category::Storage, "storage1").await.unwrap();
        assert_eq!(None, storage_config);

        let current_config = manager.load_all().await.unwrap();
        assert_eq!(
            r#"[servers.server2]
addr = "192.186.1.1:8080"
locations = ["location2"]
threads = 1

[upstreams.upstream2]
addrs = ["192.168.1.1:7081"]

[locations.location2]
upstream = "upstream22"

[plugins.plugin2]
category = "plugin22"
value = "/plugin22"

[certificates.certificate2]
cert = "/certificate22"
key = "/key22"

[storages.storage2]
category = "storage22"
value = "/storage22"
"#,
            toml::to_string(&current_config).unwrap()
        );

        // ----- delete config test end ----- //
    }

    /// Regression: whether an entry may be deleted was decided by the
    /// config this process runs. A control panel node runs none and let a
    /// referenced upstream go, after which the stored config loaded
    /// nowhere; a storage named by an `includes` was not looked at at all.
    #[tokio::test]
    async fn test_delete_goes_by_the_stored_references() {
        let dir = tempfile::TempDir::new().unwrap();
        for path in [
            dir.path().join("pingap.toml").to_string_lossy().to_string(),
            dir.path().to_string_lossy().to_string(),
            format!("{}?separation=true", dir.path().join("items").display()),
        ] {
            if path.contains("items") {
                std::fs::create_dir_all(dir.path().join("items")).unwrap();
            }
            // Never told what config is running: nothing calls
            // `set_current_config` on a control panel node.
            let manager = new_file_config_manager(&path).unwrap();
            let entry = |data: &str| toml::from_str::<Value>(data).unwrap();
            manager
                .update(
                    Category::Storage,
                    "shared",
                    &entry(
                        "category = \"config\"\nvalue = 'upstream = \"u2\"'",
                    ),
                )
                .await
                .unwrap();
            for name in ["u1", "u2"] {
                manager
                    .update(
                        Category::Upstream,
                        name,
                        &entry("addrs = [\"127.0.0.1:9001\"]"),
                    )
                    .await
                    .unwrap();
            }
            manager
                .update(Category::Location, "l1", &entry("upstream = \"u1\""))
                .await
                .unwrap();
            // Its upstream comes out of the fragment.
            manager
                .update(
                    Category::Location,
                    "l2",
                    &entry("includes = [\"shared\"]"),
                )
                .await
                .unwrap();
            // Its addresses do too, and without them it does not read as
            // an upstream: the fragment is still found to be in use.
            manager
                .update(
                    Category::Storage,
                    "pool",
                    &entry("category = \"config\"\nvalue = 'addrs = [\"127.0.0.1:9003\"]'"),
                )
                .await
                .unwrap();
            manager
                .update(
                    Category::Upstream,
                    "u3",
                    &entry("includes = [\"pool\"]"),
                )
                .await
                .unwrap();

            let refused = async |category: Category, name: &str| {
                manager
                    .delete(category, name)
                    .await
                    .unwrap_err()
                    .to_string()
            };
            assert_eq!(
                "Invalid error upstream(u1) is in used by location(l1)",
                refused(Category::Upstream, "u1").await,
                "{path}"
            );
            assert_eq!(
                "Invalid error upstream(u2) is in used by location(l2)",
                refused(Category::Upstream, "u2").await
            );
            assert_eq!(
                "Invalid error storage(shared) is in used by location(l2)",
                refused(Category::Storage, "shared").await
            );

            assert_eq!(
                "Invalid error storage(pool) is in used by upstream(u3)",
                refused(Category::Storage, "pool").await
            );
            manager.delete(Category::Upstream, "u3").await.unwrap();
            manager.delete(Category::Storage, "pool").await.unwrap();

            // Once nothing refers to them they go.
            manager.delete(Category::Location, "l2").await.unwrap();
            manager.delete(Category::Storage, "shared").await.unwrap();
            manager.delete(Category::Upstream, "u2").await.unwrap();
            manager.delete(Category::Location, "l1").await.unwrap();
            manager.delete(Category::Upstream, "u1").await.unwrap();
            let stored = manager.load_all().await.unwrap();
            assert_eq!(
                true,
                stored.upstreams.unwrap_or_default().is_empty(),
                "{path}"
            );
        }
    }

    /// `update_checked` shows its check the stored config and the one the
    /// change leads to, and writes nothing the check refuses.
    #[tokio::test]
    async fn test_update_checked() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("items")).unwrap();
        for path in [
            dir.path().join("pingap.toml").to_string_lossy().to_string(),
            format!("{}?separation=true", dir.path().join("items").display()),
        ] {
            let manager = new_file_config_manager(&path).unwrap();
            let entry = |data: &str| toml::from_str::<Value>(data).unwrap();
            manager
                .update(
                    Category::Upstream,
                    "u1",
                    &entry("addrs = [\"127.0.0.1:9001\"]"),
                )
                .await
                .unwrap();

            fn addrs(config: &PingapTomlConfig) -> Option<String> {
                config
                    .get(&Category::Upstream, "u1")
                    .and_then(|value| value.get("addrs"))
                    .map(|value| value.to_string())
            }
            fn refuse(
                stored: &PingapTomlConfig,
                candidate: &PingapTomlConfig,
            ) -> Result<()> {
                Err(Error::Invalid {
                    message: format!(
                        "{:?} -> {:?}",
                        addrs(stored),
                        addrs(candidate)
                    ),
                })
            }
            let changed = entry("addrs = [\"127.0.0.1:9002\"]");
            let message = manager
                .update_checked(
                    Category::Upstream,
                    "u1",
                    &changed,
                    Some(refuse),
                )
                .await
                .unwrap_err()
                .to_string();
            assert_eq!(
                r#"Invalid error Some("[\"127.0.0.1:9001\"]") -> Some("[\"127.0.0.1:9002\"]")"#,
                message,
                "{path}"
            );
            let stored = manager.load_all().await.unwrap();
            assert_eq!(
                Some(r#"["127.0.0.1:9001"]"#.to_string()),
                addrs(&stored)
            );

            fn accept(
                _: &PingapTomlConfig,
                _: &PingapTomlConfig,
            ) -> Result<()> {
                Ok(())
            }
            manager
                .update_checked(
                    Category::Upstream,
                    "u1",
                    &changed,
                    Some(accept),
                )
                .await
                .unwrap();
            let stored = manager.load_all().await.unwrap();
            assert_eq!(
                Some(r#"["127.0.0.1:9002"]"#.to_string()),
                addrs(&stored)
            );
        }
    }

    #[tokio::test]
    async fn test_single_config_manger() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();

        let manager =
            new_file_config_manager(&file.path().to_string_lossy()).unwrap();
        test_config_manger(manager, ConfigMode::Single).await;
    }

    #[tokio::test]
    async fn test_multi_by_type_config_manger() {
        let file = tempfile::TempDir::new().unwrap();

        let manager =
            new_file_config_manager(&file.path().to_string_lossy()).unwrap();
        test_config_manger(manager, ConfigMode::MultiByType).await;
    }

    #[tokio::test]
    async fn test_multi_by_item_config_manger() {
        let file = tempfile::TempDir::new().unwrap();

        let manager = new_file_config_manager(&format!(
            "{}?separation",
            file.path().to_string_lossy()
        ))
        .unwrap();
        test_config_manger(manager, ConfigMode::MultiByItem).await;
    }

    /// The hash of the running configuration is worked out when it is
    /// set, not each time somebody asks.
    #[test]
    fn test_current_config_hash() {
        let dir = tempfile::TempDir::new().unwrap();
        let manager =
            new_file_config_manager(&dir.path().to_string_lossy()).unwrap();
        // Nothing runs yet, as on a control panel node.
        assert_eq!(true, manager.current_config_hash().is_none());

        let config = PingapTomlConfig::from_toml(
            "[upstreams.u1]\naddrs = [\"127.0.0.1:7080\"]\n",
        )
        .unwrap()
        .to_pingap_config(true)
        .unwrap();
        let expected = config.hash().unwrap();
        manager.set_current_config(config);
        assert_eq!(
            Some(expected),
            manager
                .current_config_hash()
                .map(|hash| hash.as_ref().clone())
        );
    }

    #[tokio::test]
    async fn test_etcd_config_manger() {
        let url = format!(
            "etcd://127.0.0.1:2379/{}?timeout=10s&connect_timeout=5s",
            nanoid!(16)
        );
        let manager = new_etcd_config_manager(&url).unwrap();
        test_config_manger(manager, ConfigMode::MultiByItem).await;
    }

    /// Regression: with one file per item, importing a config kept the
    /// items it no longer has. An import is a replacement in every layout.
    #[tokio::test]
    async fn test_import_removes_dropped_items() {
        for separation in ["?separation", ""] {
            let dir = tempfile::TempDir::new().unwrap();
            let manager = new_file_config_manager(&format!(
                "{}{separation}",
                dir.path().to_string_lossy()
            ))
            .unwrap();
            let before = PingapTomlConfig::from_toml(
                r#"
[upstreams.keep]
addrs = ["127.0.0.1:7080"]

[upstreams.gone]
addrs = ["127.0.0.1:7081"]

[plugins.gone]
category = "ping"
"#,
            )
            .unwrap();
            manager.save_all(&before).await.unwrap();
            let loaded = manager.load_all().await.unwrap();
            assert_eq!(2, loaded.upstreams.unwrap().len(), "{separation}");

            let after = PingapTomlConfig::from_toml(
                r#"
[upstreams.keep]
addrs = ["127.0.0.1:7082"]

[upstreams.added]
addrs = ["127.0.0.1:7083"]
"#,
            )
            .unwrap();
            manager.save_all(&after).await.unwrap();
            let loaded = manager.load_all().await.unwrap();
            let mut names: Vec<String> =
                loaded.upstreams.unwrap().keys().cloned().collect();
            names.sort();
            assert_eq!(vec!["added", "keep"], names, "{separation}");
            assert_eq!(
                true,
                loaded.plugins.is_none_or(|plugins| plugins.is_empty()),
                "{separation}"
            );
        }
    }

    #[tokio::test]
    async fn test_config_name_rejects_path_traversal() {
        let dir = tempfile::TempDir::new().unwrap();
        let manager = new_file_config_manager(&format!(
            "{}?separation",
            dir.path().to_string_lossy()
        ))
        .unwrap();
        let value: toml::Value =
            toml::from_str(r#"addrs = ["127.0.0.1:7080"]"#).unwrap();

        // A name with a path separator (or NUL) must be rejected so it cannot
        // escape the storage directory via traversal.
        for name in ["../../evil", "..\\evil", "a/b", "x\0y"] {
            assert_eq!(
                true,
                manager
                    .update(Category::Upstream, name, &value)
                    .await
                    .is_err(),
                "update must reject {name:?}"
            );
            assert_eq!(
                true,
                manager.delete(Category::Upstream, name).await.is_err(),
                "delete must reject {name:?}"
            );
            assert_eq!(
                true,
                manager
                    .get::<toml::Value>(Category::Upstream, name)
                    .await
                    .is_err(),
                "get must reject {name:?}"
            );
        }

        // Nothing escaped the storage directory.
        assert_eq!(
            false,
            dir.path().parent().unwrap().join("evil.toml").exists()
        );

        // A dotted-but-safe name (e.g. a certificate domain) is still accepted.
        assert_eq!(
            true,
            manager
                .update(Category::Upstream, "example.com", &value)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_mode_of_a_path_that_does_not_exist_yet() {
        let dir = tempfile::TempDir::new().unwrap();

        // A directory pingap is asked to manage before it has been created has
        // to be treated as a directory, or the very first run writes a layout
        // no later run would produce.
        for (path, expected) in [
            ("conf", ConfigMode::MultiByType),
            ("nested/conf", ConfigMode::MultiByType),
            // An extension the loader understands means a single config file.
            ("pingap.toml", ConfigMode::Single),
            ("pingap.hcl", ConfigMode::Single),
            ("pingap.kdl", ConfigMode::Single),
        ] {
            let target = dir.path().join(path);
            assert_eq!(false, target.exists(), "{path} must not exist yet");
            let manager =
                new_file_config_manager(&target.to_string_lossy()).unwrap();
            assert_eq!(expected, manager.mode, "{path}");
        }

        // And `separation` is honoured rather than silently dropped.
        let manager = new_file_config_manager(&format!(
            "{}?separation=true",
            dir.path().join("fresh").to_string_lossy()
        ))
        .unwrap();
        assert_eq!(ConfigMode::MultiByItem, manager.mode);
        // Only the exact string `false` turns separation off. `FALSE`,
        // `0` and a bare `separation` are on.
        for (query, expected) in [
            ("separation=false", ConfigMode::MultiByType),
            ("separation=FALSE", ConfigMode::MultiByItem),
            ("separation=0", ConfigMode::MultiByItem),
            ("separation", ConfigMode::MultiByItem),
        ] {
            let manager = new_file_config_manager(&format!(
                "{}?{query}",
                dir.path().join("flags").to_string_lossy()
            ))
            .unwrap();
            assert_eq!(expected, manager.mode, "{query}");
        }

        // Writing it produces the separated layout, not a `pingap.toml` that
        // the next run would then have to migrate away.
        manager.save_all(&new_pingap_config()).await.unwrap();
        assert_eq!(true, dir.path().join("fresh/basic.toml").exists());
        assert_eq!(false, dir.path().join("fresh").join(SINGLE_KEY).exists());
    }

    #[tokio::test]
    async fn test_single_config_file_is_not_created_as_a_directory() {
        let dir = tempfile::TempDir::new().unwrap();
        let target = dir.path().join("pingap.toml");

        let manager =
            new_file_config_manager(&target.to_string_lossy()).unwrap();
        assert_eq!(ConfigMode::Single, manager.mode);

        // Reading a config file that has not been written yet is empty, not an
        // error.
        let config = manager.load_all().await.unwrap();
        assert_eq!(true, config.basic.is_none());

        manager.save_all(&new_pingap_config()).await.unwrap();

        // The whole point: the key resolves to the file itself. Resolving it
        // underneath the path instead turned `pingap.toml` into a directory
        // holding a second `pingap.toml`.
        assert_eq!(true, target.is_file());
        assert_eq!(false, target.join(SINGLE_KEY).exists());

        let config = manager.load_all().await.unwrap();
        assert_eq!(true, config.basic.is_some());
    }

    /// Config written by a `Single` mode run, which is what pingap falls back
    /// to when the directory it was pointed at did not exist yet.
    const SINGLE_LAYOUT: &str = r#"
[basic]
name = "pingap"

[upstreams.demo]
addrs = ["127.0.0.1:7080"]
"#;

    #[tokio::test]
    async fn test_migrate_single_layout_to_by_item() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join(SINGLE_KEY), SINGLE_LAYOUT).unwrap();

        let manager = new_file_config_manager(&format!(
            "{}?separation=true",
            dir.path().to_string_lossy()
        ))
        .unwrap();

        let retired = manager.migrate_layout().await.unwrap();
        assert_eq!(1, retired.len(), "{retired:?}");
        assert_eq!(true, retired[0].contains(SINGLE_KEY), "{retired:?}");

        // The single file is out of the way and the by item layout replaced it.
        assert_eq!(false, dir.path().join(SINGLE_KEY).exists());
        assert_eq!(true, dir.path().join("basic.toml").exists());
        assert_eq!(true, dir.path().join("upstreams/demo.toml").exists());

        // Without history the bytes stay one rename away.
        assert_eq!(true, dir.path().join("pingap.toml.bak").exists());

        // And the configuration itself survived the move intact.
        let config = manager.load_all().await.unwrap();
        let config = config.to_pingap_config(true).unwrap();
        assert_eq!(Some("pingap".to_string()), config.basic.name);
        assert_eq!(1, config.upstreams.len());

        // Re-running is a no-op, so a restart does not keep rewriting.
        assert_eq!(true, manager.migrate_layout().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_migrate_by_type_layout_to_by_item() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("basic.toml"), "[basic]\n").unwrap();
        std::fs::write(
            dir.path().join("upstreams.toml"),
            "[upstreams.demo]\naddrs = [\"127.0.0.1:7080\"]\n",
        )
        .unwrap();

        let manager = new_file_config_manager(&format!(
            "{}?separation=true",
            dir.path().to_string_lossy()
        ))
        .unwrap();

        let retired = manager.migrate_layout().await.unwrap();
        assert_eq!(1, retired.len(), "{retired:?}");
        assert_eq!(true, retired[0].contains("upstreams.toml"), "{retired:?}");

        // `basic.toml` is shared by both multi modes, so it must be left alone.
        assert_eq!(true, dir.path().join("basic.toml").exists());
        assert_eq!(false, dir.path().join("upstreams.toml").exists());
        assert_eq!(true, dir.path().join("upstreams/demo.toml").exists());
    }

    #[tokio::test]
    async fn test_migrate_by_item_layout_to_by_type() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("upstreams")).unwrap();
        std::fs::write(
            dir.path().join("upstreams/demo.toml"),
            "[upstreams.demo]\naddrs = [\"127.0.0.1:7080\"]\n",
        )
        .unwrap();

        // No `separation`, so this run wants one file per category.
        let manager =
            new_file_config_manager(&dir.path().to_string_lossy()).unwrap();

        let retired = manager.migrate_layout().await.unwrap();
        assert_eq!(1, retired.len(), "{retired:?}");
        assert_eq!(
            true,
            retired[0].contains("upstreams/demo.toml"),
            "{retired:?}"
        );
        assert_eq!(false, dir.path().join("upstreams/demo.toml").exists());
        assert_eq!(true, dir.path().join("upstreams.toml").exists());
    }

    #[tokio::test]
    async fn test_migrate_keeps_retired_config_in_history() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join(SINGLE_KEY), SINGLE_LAYOUT).unwrap();

        let manager = new_file_config_manager(&format!(
            "{}?separation=true&enable_history=true",
            dir.path().to_string_lossy()
        ))
        .unwrap();

        let retired = manager.migrate_layout().await.unwrap();
        assert_eq!(1, retired.len(), "{retired:?}");
        assert_eq!(true, retired[0].contains("history"), "{retired:?}");

        // History holds the bytes, so no `.bak` is needed next to the config.
        assert_eq!(false, dir.path().join("pingap.toml.bak").exists());
        let history = std::fs::read_dir(format!(
            "{}-history",
            dir.path().to_string_lossy()
        ))
        .unwrap()
        .count();
        assert_eq!(1, history);
    }

    #[tokio::test]
    async fn test_migrate_reports_a_directory_that_already_holds_two_layouts() {
        let dir = tempfile::TempDir::new().unwrap();
        // What a directory looks like once an `update` wrote the second layout
        // next to the first: two `[basic]` tables, so the concatenation of
        // every toml file no longer parses.
        std::fs::write(dir.path().join(SINGLE_KEY), SINGLE_LAYOUT).unwrap();
        std::fs::write(dir.path().join("basic.toml"), "[basic]\n").unwrap();

        let manager = new_file_config_manager(&format!(
            "{}?separation=true",
            dir.path().to_string_lossy()
        ))
        .unwrap();

        let message = manager.migrate_layout().await.unwrap_err().to_string();
        // The operator gets the file to look at, not a line number from a
        // buffer that exists only in memory.
        assert_eq!(true, message.contains(SINGLE_KEY), "{message}");
        assert_eq!(true, message.contains("more than one layout"), "{message}");

        // Nothing was touched, so merging by hand is still possible.
        assert_eq!(true, dir.path().join(SINGLE_KEY).exists());
        assert_eq!(true, dir.path().join("basic.toml").exists());
    }

    /// The layout behind issue #213: a directory holding one combined file
    /// with every section in it. The loader globs all toml files so this
    /// starts up and serves fine - but `get`/`update` address categories by
    /// their canonical files, so an ACME issued certificate was looked up as
    /// `certificates.toml`/`certificates/<name>.toml`, found nothing, and was
    /// silently dropped; every cycle then re-issued from scratch until the
    /// CA's duplicate-certificate rate limit cut it off.
    const COMBINED_LAYOUT: &str = r#"
[basic]
name = "pingap"

[certificates.panel]
domains = "example.com"
acme = "lets_encrypt"

[upstreams.demo]
addrs = ["127.0.0.1:7080"]
"#;

    #[tokio::test]
    async fn test_migrate_normalizes_a_combined_file() {
        for query in ["", "?separation=true"] {
            let dir = tempfile::TempDir::new().unwrap();
            // Any file name that is not a canonical one.
            std::fs::write(dir.path().join("my-proxy.toml"), COMBINED_LAYOUT)
                .unwrap();
            let manager = new_file_config_manager(&format!(
                "{}{query}",
                dir.path().to_string_lossy()
            ))
            .unwrap();

            // Before the migration the certificate cannot be addressed - this
            // miss is what used to lose the issued certificate.
            let cert: Option<toml::Value> =
                manager.get(Category::Certificate, "panel").await.unwrap();
            assert_eq!(true, cert.is_none(), "{query}");

            let retired = manager.migrate_layout().await.unwrap();
            assert_eq!(1, retired.len(), "{query}: {retired:?}");
            assert_eq!(
                true,
                retired[0].contains("my-proxy.toml"),
                "{query}: {retired:?}"
            );

            // Now every write path can find it.
            let cert: Option<toml::Value> =
                manager.get(Category::Certificate, "panel").await.unwrap();
            assert_eq!(true, cert.is_some(), "{query}");

            // And the ACME save itself round-trips: update the certificate,
            // reload, and the stored value is visible to the loader.
            let mut cert = cert.unwrap();
            cert.as_table_mut().unwrap().insert(
                "tls_cert".to_string(),
                toml::Value::String("PEM".to_string()),
            );
            manager
                .update(Category::Certificate, "panel", &cert)
                .await
                .unwrap();
            let config = manager.load_all().await.unwrap();
            let value = config.get(&Category::Certificate, "panel").unwrap();
            assert_eq!(
                "PEM",
                value.get("tls_cert").and_then(|v| v.as_str()).unwrap(),
                "{query}"
            );
            // The rest of the combined file survived the normalization.
            assert_eq!(
                true,
                config.get(&Category::Upstream, "demo").is_some(),
                "{query}"
            );
            assert_eq!(true, config.basic.is_some(), "{query}");

            // Re-running is a no-op.
            assert_eq!(
                true,
                manager.migrate_layout().await.unwrap().is_empty(),
                "{query}"
            );
        }
    }

    #[tokio::test]
    async fn test_migrate_normalizes_a_stray_nested_file() {
        let dir = tempfile::TempDir::new().unwrap();
        // A nested path no mode writes: loaded by the recursive glob, but
        // unreachable for every write.
        std::fs::create_dir_all(dir.path().join("sites")).unwrap();
        std::fs::write(
            dir.path().join("sites/demo.toml"),
            "[upstreams.demo]\naddrs = [\"127.0.0.1:7080\"]\n",
        )
        .unwrap();

        let manager = new_file_config_manager(&format!(
            "{}?separation=true",
            dir.path().to_string_lossy()
        ))
        .unwrap();
        let retired = manager.migrate_layout().await.unwrap();
        assert_eq!(1, retired.len(), "{retired:?}");
        assert_eq!(false, dir.path().join("sites/demo.toml").exists());
        assert_eq!(true, dir.path().join("upstreams/demo.toml").exists());
    }

    /// The layout check reads the directory the way the loader does. Shown
    /// the copies under `..data` of a mounted ConfigMap, it took every
    /// start for a layout to migrate, and on a writable copy of such a
    /// directory the migration renamed files through one of their paths
    /// and left the others dangling.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_migrate_on_a_config_map_layout() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::TempDir::new().unwrap();
        let version = dir.path().join("..2026_10_06_08_00_00.123456789");
        std::fs::create_dir(&version).unwrap();
        // The layout this manager writes itself: nothing to migrate.
        for (name, data) in [
            ("basic.toml", "[basic]\nname = \"pingap\"\n"),
            (
                "upstreams.toml",
                "[upstreams.main]\naddrs = [\"127.0.0.1:9001\"]\n",
            ),
        ] {
            std::fs::write(version.join(name), data).unwrap();
            symlink(format!("..data/{name}"), dir.path().join(name)).unwrap();
        }
        symlink(&version, dir.path().join("..data")).unwrap();

        let manager =
            new_file_config_manager(&dir.path().to_string_lossy()).unwrap();
        assert_eq!(true, manager.migrate_layout().await.unwrap().is_empty());
        let config = manager.load_all().await.unwrap();
        assert_eq!(1, config.upstreams.unwrap_or_default().len());
        // Nothing renamed, nothing left dangling.
        assert_eq!(true, version.join("upstreams.toml").exists());
        assert_eq!(true, dir.path().join("upstreams.toml").exists());
    }

    #[tokio::test]
    async fn test_migrate_is_noop_for_a_clean_directory() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("basic.toml"), "[basic]\n").unwrap();

        let manager = new_file_config_manager(&format!(
            "{}?separation=true",
            dir.path().to_string_lossy()
        ))
        .unwrap();
        assert_eq!(true, manager.migrate_layout().await.unwrap().is_empty());

        // A single config file has no directory to hold a second layout.
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        std::fs::write(file.path(), SINGLE_LAYOUT).unwrap();
        let manager =
            new_file_config_manager(&file.path().to_string_lossy()).unwrap();
        assert_eq!(true, manager.migrate_layout().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_concurrent_update_no_lost_write() {
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        // A plain `.toml` file is Single mode: every upstream lives in one
        // file, so concurrent read-modify-write updates would clobber each
        // other without the manager's write lock.
        let manager = Arc::new(
            new_file_config_manager(&file.path().to_string_lossy()).unwrap(),
        );
        let value: toml::Value =
            toml::from_str(r#"addrs = ["127.0.0.1:7080"]"#).unwrap();

        let mut handles = Vec::new();
        for i in 0..12 {
            let manager = manager.clone();
            let value = value.clone();
            handles.push(tokio::spawn(async move {
                manager
                    .update(Category::Upstream, &format!("up{i}"), &value)
                    .await
                    .unwrap();
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }

        // Every concurrently-written upstream must have survived.
        let config = manager.load_all().await.unwrap();
        let upstreams = config.upstreams.unwrap_or_default();
        for i in 0..12 {
            assert_eq!(
                true,
                upstreams.contains_key(format!("up{i}").as_str()),
                "upstream up{i} was lost to a concurrent write"
            );
        }
    }

    /// Regression: a file put beside the files of the layout while the
    /// process runs is read like them, and a write of its category wrote
    /// what it defines into the file of the layout as well. The write was
    /// answered with a success, and the storage did not load any more.
    #[tokio::test]
    async fn test_write_beside_a_file_of_another_layout() {
        let upstream = |addr: &str| -> toml::Value {
            toml::from_str(&format!("addrs = [\"{addr}\"]")).unwrap()
        };
        let location: toml::Value =
            toml::from_str("upstream = \"a\"\npath = \"/\"").unwrap();
        let refused = |result: Result<()>| {
            let message = result.unwrap_err().to_string();
            assert_eq!(true, message.contains("extra.toml"), "{message}");
            assert_eq!(true, message.contains("upstreams.x"), "{message}");
            message
        };
        for layout in ["by-type", "by-item"] {
            let dir = tempfile::TempDir::new().unwrap();
            let mut url = dir.path().to_string_lossy().to_string();
            if layout == "by-item" {
                url.push_str("?separation=true");
            }
            let manager = new_file_config_manager(&url).unwrap();
            manager
                .update(Category::Upstream, "a", &upstream("127.0.0.1:1"))
                .await
                .unwrap();
            // What somebody puts there by hand, with the process running.
            std::fs::write(
                dir.path().join("extra.toml"),
                "[upstreams.x]\naddrs = [\"127.0.0.1:2\"]\n",
            )
            .unwrap();
            let stored = manager.load_all_raw().await.unwrap();

            // The entry of that file itself, in every layout.
            refused(
                manager
                    .update(Category::Upstream, "x", &upstream("127.0.0.1:3"))
                    .await,
            );
            refused(manager.delete(Category::Upstream, "x").await);
            // Everything at once.
            let all = manager.load_all().await.unwrap();
            refused(manager.save_all(&all).await);
            // Another entry of its category is written with it where a
            // category is a file, and by itself where an entry is.
            let other = manager
                .update(Category::Upstream, "y", &upstream("127.0.0.1:4"))
                .await;
            let removed = manager.delete(Category::Upstream, "a").await;
            if layout == "by-type" {
                refused(other);
                refused(removed);
                // Nothing was written.
                assert_eq!(stored, manager.load_all_raw().await.unwrap());
            } else {
                other.unwrap();
                removed.unwrap();
            }
            // What the file has nothing of is written as ever.
            manager
                .update(Category::Location, "l", &location)
                .await
                .unwrap();
            let changed = manager
                .modify(Category::Location, "l", |entry: &mut toml::Value| {
                    entry
                        .as_table_mut()
                        .unwrap()
                        .insert("path".to_string(), "/l".into());
                    true
                })
                .await
                .unwrap();
            assert_eq!(true, changed, "{layout}");

            // And the storage loads, with the entry of the file in it
            // once.
            let config = manager.load_all().await.unwrap();
            assert_eq!(
                true,
                config.upstreams.unwrap().contains_key("x"),
                "{layout}"
            );
            assert_eq!(
                Some("/l"),
                config.locations.unwrap()["l"]
                    .get("path")
                    .and_then(|v| v.as_str()),
                "{layout}"
            );

            // Merged in, as at a start, it is an entry like any other.
            let retired = manager.migrate_layout().await.unwrap();
            assert_eq!(1, retired.len(), "{layout}: {retired:?}");
            manager
                .update(Category::Upstream, "x", &upstream("127.0.0.1:3"))
                .await
                .unwrap();
            manager.delete(Category::Upstream, "x").await.unwrap();
            let config = manager.load_all().await.unwrap();
            assert_eq!(
                false,
                config.upstreams.unwrap_or_default().contains_key("x"),
                "{layout}"
            );
        }

        // One file for everything has nothing beside it.
        let file = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
        let manager =
            new_file_config_manager(&file.path().to_string_lossy()).unwrap();
        manager
            .update(Category::Upstream, "a", &upstream("127.0.0.1:1"))
            .await
            .unwrap();
    }

    /// The same for a table that is in a file of the layout it does not
    /// belong in; and a storage that is broken already is not kept from
    /// being repaired.
    #[tokio::test]
    async fn test_write_beside_entries_out_of_place() {
        let upstream = |addr: &str| -> toml::Value {
            toml::from_str(&format!("addrs = [\"{addr}\"]")).unwrap()
        };
        let location: toml::Value =
            toml::from_str("upstream = \"a\"\npath = \"/\"").unwrap();
        let message = |result: Result<()>| result.unwrap_err().to_string();

        // A category to a file: a location in the file of the upstreams.
        let dir = tempfile::TempDir::new().unwrap();
        let manager =
            new_file_config_manager(&dir.path().to_string_lossy()).unwrap();
        manager
            .update(Category::Upstream, "a", &upstream("127.0.0.1:1"))
            .await
            .unwrap();
        manager
            .update(Category::Location, "l", &location)
            .await
            .unwrap();
        let file = dir.path().join("upstreams.toml");
        let mut hand_edited = std::fs::read_to_string(&file).unwrap();
        hand_edited.push_str("\n[locations.x]\nupstream = \"a\"\n");
        std::fs::write(&file, &hand_edited).unwrap();
        let stored = manager.load_all_raw().await.unwrap();
        // The next write of a location would write it a second time.
        let refused =
            message(manager.update(Category::Location, "l", &location).await);
        assert_eq!(
            true,
            refused.contains("upstreams.toml defines locations.x"),
            "{refused}"
        );
        // The next one of an upstream would drop it.
        let refused = message(
            manager
                .update(Category::Upstream, "b", &upstream("127.0.0.1:2"))
                .await,
        );
        assert_eq!(
            true,
            refused.contains("upstreams.toml also holds locations.x"),
            "{refused}"
        );
        let refused = message(
            manager
                .ensure_entry_writable(Category::Location, "new")
                .await,
        );
        assert_eq!(true, refused.contains("locations.x"), "{refused}");
        assert_eq!(stored, manager.load_all_raw().await.unwrap());
        // A category it has nothing to do with is written as ever.
        manager
            .ensure_entry_writable(Category::Certificate, "site")
            .await
            .unwrap();
        // Put where it belongs, by hand.
        std::fs::write(
            &file,
            hand_edited.replace("[locations.x]", "[upstreams.x]"),
        )
        .unwrap();
        manager
            .update(Category::Location, "l", &location)
            .await
            .unwrap();
        manager
            .update(Category::Upstream, "b", &upstream("127.0.0.1:2"))
            .await
            .unwrap();

        // An entry to a file: the file of one entry holds another too.
        let dir = tempfile::TempDir::new().unwrap();
        let url = format!("{}?separation=true", dir.path().to_string_lossy());
        let manager = new_file_config_manager(&url).unwrap();
        manager
            .update(Category::Upstream, "a", &upstream("127.0.0.1:1"))
            .await
            .unwrap();
        let file = dir.path().join("upstreams/a.toml");
        let mut hand_edited = std::fs::read_to_string(&file).unwrap();
        hand_edited.push_str("\n[upstreams.b]\naddrs = [\"127.0.0.1:2\"]\n");
        std::fs::write(&file, &hand_edited).unwrap();
        let refused = message(
            manager
                .update(Category::Upstream, "a", &upstream("127.0.0.1:3"))
                .await,
        );
        assert_eq!(
            true,
            refused.contains("upstreams/a.toml also holds upstreams.b"),
            "{refused}"
        );
        manager
            .update(Category::Upstream, "c", &upstream("127.0.0.1:4"))
            .await
            .unwrap();

        // A directory that does not load as it is - a copy of a category
        // beside it, every entry twice - is repaired through the writes
        // that are otherwise refused.
        let dir = tempfile::TempDir::new().unwrap();
        let url = format!("{}?separation=true", dir.path().to_string_lossy());
        let manager = new_file_config_manager(&url).unwrap();
        manager
            .update(Category::Upstream, "a", &upstream("127.0.0.1:1"))
            .await
            .unwrap();
        std::fs::create_dir(dir.path().join("copy")).unwrap();
        std::fs::copy(
            dir.path().join("upstreams/a.toml"),
            dir.path().join("copy/a.toml"),
        )
        .unwrap();
        assert_eq!(true, manager.load_all().await.is_err());
        manager.delete(Category::Upstream, "a").await.unwrap();
        let config = manager.load_all().await.unwrap();
        assert_eq!(true, config.upstreams.unwrap().contains_key("a"));
    }

    /// A part of an entry is written into the entry as it is stored, not
    /// as it was when somebody last read it; and an entry that is gone is
    /// not written back.
    #[tokio::test]
    async fn test_modify_changes_the_entry_as_it_is_stored() {
        for layout in ["file", "by-type", "by-item"] {
            let dir = tempfile::TempDir::new().unwrap();
            let path = match layout {
                "file" => dir.path().join("pingap.toml"),
                _ => dir.path().to_path_buf(),
            };
            let mut url = path.to_string_lossy().to_string();
            if layout == "by-item" {
                url.push_str("?separation=true");
            }
            let manager = new_file_config_manager(&url).unwrap();
            let conf = |domains: &str| CertificateConf {
                domains: Some(domains.to_string()),
                acme: Some("lets_encrypt".to_string()),
                ..Default::default()
            };
            manager
                .update(Category::Certificate, "site", &conf("a.test"))
                .await
                .unwrap();
            // What is stored beside it stays as it is.
            let upstream: toml::Value =
                toml::from_str(r#"addrs = ["127.0.0.1:7080"]"#).unwrap();
            manager
                .update(Category::Upstream, "app", &upstream)
                .await
                .unwrap();
            manager
                .update(Category::Certificate, "other", &conf("other.test"))
                .await
                .unwrap();
            let beside = manager.load_all().await.unwrap();
            // Read by one, changed by another, and then a part of it is
            // written by the first.
            manager
                .update(Category::Certificate, "site", &conf("a.test,b.test"))
                .await
                .unwrap();
            let changed = manager
                .modify(
                    Category::Certificate,
                    "site",
                    |entry: &mut CertificateConf| {
                        entry.tls_cert = Some("pem".to_string());
                        true
                    },
                )
                .await
                .unwrap();
            assert_eq!(true, changed, "{layout}");
            let stored: CertificateConf = manager
                .get(Category::Certificate, "site")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                CertificateConf {
                    tls_cert: Some("pem".to_string()),
                    ..conf("a.test,b.test")
                },
                stored,
                "{layout}"
            );
            let after = manager.load_all().await.unwrap();
            assert_eq!(beside.upstreams, after.upstreams, "{layout}");
            assert_eq!(
                beside.certificates.as_ref().and_then(|c| c.get("other")),
                after.certificates.as_ref().and_then(|c| c.get("other")),
                "{layout}"
            );
            // Looked at, and nothing to write.
            let changed = manager
                .modify(
                    Category::Certificate,
                    "site",
                    |entry: &mut CertificateConf| {
                        entry.tls_cert = Some("another".to_string());
                        false
                    },
                )
                .await
                .unwrap();
            assert_eq!(false, changed, "{layout}");
            let stored: CertificateConf = manager
                .get(Category::Certificate, "site")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(Some("pem".to_string()), stored.tls_cert, "{layout}");

            manager.delete(Category::Certificate, "site").await.unwrap();
            let changed = manager
                .modify(
                    Category::Certificate,
                    "site",
                    |entry: &mut CertificateConf| {
                        entry.tls_cert = Some("pem".to_string());
                        true
                    },
                )
                .await
                .unwrap();
            assert_eq!(false, changed, "{layout}");
            assert_eq!(
                None,
                manager
                    .get::<CertificateConf>(Category::Certificate, "site")
                    .await
                    .unwrap(),
                "{layout}"
            );
        }
    }

    /// `enable_history=true` keeps the versions of every layout. It used
    /// to be read and to do nothing where the configuration is one file,
    /// or one file to a category.
    #[tokio::test]
    async fn test_history_in_every_layout() {
        let dir = tempfile::TempDir::new().unwrap();
        // One file for everything.
        let file = dir.path().join("pingap.toml");
        std::fs::write(&file, "[upstreams.api]\naddrs = [\"127.0.0.1:1\"]\n")
            .unwrap();
        // A directory with a file to each category.
        let by_type = dir.path().join("by-type");
        std::fs::create_dir(&by_type).unwrap();
        std::fs::write(
            by_type.join("upstreams.toml"),
            "[upstreams.api]\naddrs = [\"127.0.0.1:1\"]\n",
        )
        .unwrap();
        // And one with a file to each entry.
        let by_item = dir.path().join("by-item");
        std::fs::create_dir_all(by_item.join("upstreams")).unwrap();
        std::fs::write(
            by_item.join("upstreams/api.toml"),
            "[upstreams.api]\naddrs = [\"127.0.0.1:1\"]\n",
        )
        .unwrap();

        for (path, params) in [
            (&file, "?enable_history=true"),
            (&by_type, "?enable_history=true"),
            (&by_item, "?separation=true&enable_history=true"),
        ] {
            let url = format!("{}{params}", path.to_string_lossy());
            let manager = new_file_config_manager(&url).unwrap();
            assert_eq!(true, manager.support_history(), "{url}");
            let conf = crate::UpstreamConf {
                addrs: vec!["127.0.0.1:2".to_string()],
                ..Default::default()
            };
            manager
                .update(Category::Upstream, "api", &conf)
                .await
                .unwrap();
            let history = manager
                .history(Category::Upstream, "api")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(1, history.len(), "{url}");
            // The version from before the change, in a document that has
            // the entry under its category and name.
            assert_eq!(
                true,
                history[0].data.contains("127.0.0.1:1")
                    && history[0].data.contains("[upstreams.api]"),
                "{url}: {}",
                history[0].data
            );
            let now =
                manager.fetch_raw(Category::Upstream, "api").await.unwrap();
            assert_eq!(true, now.contains("127.0.0.1:2"), "{url}: {now}");
        }
        // Not asked for, there is none - in any layout.
        for path in [&file, &by_type] {
            let manager =
                new_file_config_manager(&path.to_string_lossy()).unwrap();
            assert_eq!(false, manager.support_history());
        }
        // What follows the name of a single file and is not understood is
        // no reason not to start, as before.
        let url = format!("{}?separation=maybe", file.to_string_lossy());
        assert_eq!(true, new_file_config_manager(&url).is_ok());

        // A history that can not be set up - a file is where its
        // directory would be. In the layouts where the parameter did
        // nothing until now the configuration is used without one, as it
        // was; with a file to each entry it is an error, as it was.
        let other = dir.path().join("other.toml");
        std::fs::write(&other, "[basic]\n").unwrap();
        std::fs::write(dir.path().join("other.toml-history"), "taken").unwrap();
        let manager = new_file_config_manager(&format!(
            "{}?enable_history=true",
            other.to_string_lossy()
        ))
        .unwrap();
        assert_eq!(false, manager.support_history());
        let items = dir.path().join("items");
        std::fs::create_dir(&items).unwrap();
        std::fs::write(dir.path().join("items-history"), "taken").unwrap();
        assert_eq!(
            true,
            new_file_config_manager(&format!(
                "{}?separation=true&enable_history=true",
                items.to_string_lossy()
            ))
            .is_err()
        );
    }

    #[tokio::test]
    async fn test_entry_digest_optimistic_concurrency_across_layouts() {
        let up = |addr: &str| crate::UpstreamConf {
            addrs: vec![addr.to_string()],
            ..Default::default()
        };
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("pingap.toml");
        let by_type = dir.path().join("by-type");
        let by_item = dir.path().join("by-item");
        std::fs::create_dir(&by_type).unwrap();
        std::fs::create_dir(&by_item).unwrap();

        let managers = vec![
            ("memory", new_memory_config_manager("", None)),
            (
                "file",
                new_file_config_manager(&file.to_string_lossy()).unwrap(),
            ),
            (
                "by-type",
                new_file_config_manager(&by_type.to_string_lossy()).unwrap(),
            ),
            (
                "by-item",
                new_file_config_manager(&format!(
                    "{}?separation=true",
                    by_item.to_string_lossy()
                ))
                .unwrap(),
            ),
        ];

        for (label, manager) in managers {
            let api_v1 = manager
                .update_checked_with_condition(
                    Category::Upstream,
                    "api",
                    &up("127.0.0.1:8080"),
                    None,
                    Some(&EntryCondition::Absent),
                )
                .await
                .unwrap_or_else(|e| panic!("{label} create failed: {e}"));

            // Creating again with `Absent` conflicts and returns current state.
            let create_again = manager
                .update_checked_with_condition(
                    Category::Upstream,
                    "api",
                    &up("127.0.0.1:8081"),
                    None,
                    Some(&EntryCondition::Absent),
                )
                .await;
            match create_again {
                Err(Error::Conflict { detail }) => {
                    assert_eq!(
                        Some(api_v1.clone()),
                        detail.current_digest,
                        "{label}"
                    );
                },
                other => panic!("{label}: expected conflict, got {other:?}"),
            }

            // Updating a different item does not affect `api`'s digest.
            let _ = manager
                .update_checked_with_condition(
                    Category::Upstream,
                    "other",
                    &up("127.0.0.1:9000"),
                    None,
                    Some(&EntryCondition::Absent),
                )
                .await
                .unwrap();

            let api_v2 = manager
                .update_checked_with_condition(
                    Category::Upstream,
                    "api",
                    &up("127.0.0.1:8081"),
                    None,
                    Some(&EntryCondition::Match(vec![api_v1.clone()])),
                )
                .await
                .unwrap();
            assert_ne!(api_v1, api_v2, "{label}");

            // Stale digest update fails cleanly.
            let stale = manager
                .update_checked_with_condition(
                    Category::Upstream,
                    "api",
                    &up("127.0.0.1:8082"),
                    None,
                    Some(&EntryCondition::Match(vec![api_v1.clone()])),
                )
                .await;
            assert_eq!(true, matches!(stale, Err(Error::Conflict { .. })));

            // Stale digest delete fails cleanly, current digest succeeds.
            let stale_del = manager
                .delete_with_condition(
                    Category::Upstream,
                    "api",
                    Some(&EntryCondition::Match(vec![api_v1])),
                )
                .await;
            assert_eq!(true, matches!(stale_del, Err(Error::Conflict { .. })));
            manager
                .delete_with_condition(
                    Category::Upstream,
                    "api",
                    Some(&EntryCondition::Match(vec![api_v2])),
                )
                .await
                .unwrap();
            assert_eq!(
                true,
                manager
                    .get::<crate::UpstreamConf>(Category::Upstream, "api")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn test_etcd_atomic_revision_cas() {
        let prefix = format!("cas-{}", nanoid!(10));
        let url = format!("etcd://127.0.0.1:2379/{prefix}?timeout=2s");
        let storage_a = EtcdStorage::new(&url).unwrap();
        let storage_b = EtcdStorage::new(&url).unwrap();
        let manager_a = new_etcd_config_manager(&url).unwrap();

        let up = |addr: &str| crate::UpstreamConf {
            addrs: vec![addr.to_string()],
            ..Default::default()
        };

        // 1. High-level ConfigManager CAS works against etcd.
        let d1 = manager_a
            .update_checked_with_condition(
                Category::Upstream,
                "api",
                &up("127.0.0.1:7001"),
                None,
                Some(&EntryCondition::Absent),
            )
            .await
            .unwrap();
        let d2 = manager_a
            .update_checked_with_condition(
                Category::Upstream,
                "api",
                &up("127.0.0.1:7002"),
                None,
                Some(&EntryCondition::Match(vec![d1.clone()])),
            )
            .await
            .unwrap();
        assert_ne!(d1, d2);

        // Stale condition returns Error::Conflict with latest etcd value.
        let conflict = manager_a
            .update_checked_with_condition(
                Category::Upstream,
                "api",
                &up("127.0.0.1:7003"),
                None,
                Some(&EntryCondition::Match(vec![d1])),
            )
            .await;
        match conflict {
            Err(Error::Conflict { detail }) => {
                assert_eq!(Some(d2.clone()), detail.current_digest);
            },
            other => panic!("expected etcd conflict, got {other:?}"),
        }

        // 2. Storage-level atomic revision CAS catches concurrent TOCTOU write.
        let entry_a =
            storage_a.fetch_entry("upstreams/api.toml").await.unwrap();
        assert_eq!(true, entry_a.revision.is_some_and(|r| r > 0));
        // Concurrent node B writes between node A's fetch and commit.
        storage_b
            .save(
                "upstreams/api.toml",
                "[upstreams.api]\naddrs = [\"127.0.0.1:7999\"]\n",
            )
            .await
            .unwrap();
        // Node A's stale mod_revision Txn must fail without overwriting B!
        let won = storage_a
            .save_if_revision(
                "upstreams/api.toml",
                "[upstreams.api]\naddrs = [\"127.0.0.1:7004\"]\n",
                entry_a.revision,
            )
            .await
            .unwrap();
        assert_eq!(false, won);
        let latest = storage_b.fetch("upstreams/api.toml").await.unwrap();
        assert_eq!(true, latest.contains("127.0.0.1:7999"), "{latest}");

        // Stale delete_if_revision also refuses to delete B's newer write.
        let deleted = storage_a
            .delete_if_revision("upstreams/api.toml", entry_a.revision)
            .await
            .unwrap();
        assert_eq!(false, deleted);

        let entry_latest =
            storage_b.fetch_entry("upstreams/api.toml").await.unwrap();
        assert_eq!(
            true,
            storage_b
                .delete_if_revision("upstreams/api.toml", entry_latest.revision)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_manager_cas_race_conflict_modify_and_load_category() {
        use std::collections::HashMap;
        use std::sync::Mutex;

        struct CasRaceStorage {
            entries: Mutex<HashMap<String, String>>,
            fail_cas: Mutex<bool>,
        }

        #[async_trait::async_trait]
        impl Storage for CasRaceStorage {
            async fn fetch(&self, key: &str) -> Result<String> {
                if let Some(val) = self.entries.lock().unwrap().get(key) {
                    return Ok(val.clone());
                }
                let mut combined = String::new();
                for (k, v) in self.entries.lock().unwrap().iter() {
                    if key.is_empty() || k.starts_with(key) {
                        combined.push_str(v);
                        combined.push('\n');
                    }
                }
                Ok(combined)
            }
            async fn save(&self, key: &str, value: &str) -> Result<()> {
                self.entries
                    .lock()
                    .unwrap()
                    .insert(key.to_string(), value.to_string());
                Ok(())
            }
            async fn delete(&self, key: &str) -> Result<()> {
                self.entries.lock().unwrap().remove(key);
                Ok(())
            }
            async fn fetch_entry(
                &self,
                key: &str,
            ) -> Result<crate::StoredEntry> {
                let data = self.entries.lock().unwrap().get(key).cloned();
                Ok(crate::StoredEntry {
                    revision: Some(if data.is_some() { 5 } else { 0 }),
                    value: data,
                })
            }
            async fn save_if_revision(
                &self,
                key: &str,
                value: &str,
                _expected_revision: Option<u64>,
            ) -> Result<bool> {
                if *self.fail_cas.lock().unwrap() {
                    self.entries.lock().unwrap().insert(
                        key.to_string(),
                        "[upstreams.api]\naddrs = [\"127.0.0.1:9999\"]\n"
                            .to_string(),
                    );
                    return Ok(false);
                }
                self.save(key, value).await?;
                Ok(true)
            }
            async fn delete_if_revision(
                &self,
                key: &str,
                _expected_revision: Option<u64>,
            ) -> Result<bool> {
                if *self.fail_cas.lock().unwrap() {
                    self.entries.lock().unwrap().insert(
                        key.to_string(),
                        "[upstreams.api]\naddrs = [\"127.0.0.1:9998\"]\n"
                            .to_string(),
                    );
                    return Ok(false);
                }
                self.delete(key).await?;
                Ok(true)
            }
        }

        let storage = Arc::new(CasRaceStorage {
            entries: Mutex::new(HashMap::new()),
            fail_cas: Mutex::new(true),
        });
        let manager =
            ConfigManager::new(storage.clone(), ConfigMode::MultiByItem);

        // Concurrent save_if_revision failure maps to Error::Conflict with latest stored value.
        let up = crate::UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            ..Default::default()
        };
        let conflict = manager
            .update_checked_with_condition(
                Category::Upstream,
                "api",
                &up,
                None,
                Some(&EntryCondition::Absent),
            )
            .await;
        match conflict {
            Err(Error::Conflict { detail }) => {
                assert_eq!(Category::Upstream, detail.category);
                assert_eq!("api", detail.name);
                assert_eq!(true, detail.current_digest.is_some());
            },
            other => panic!("expected CAS update conflict, got {other:?}"),
        }

        // Concurrent delete_if_revision failure returns Error::Conflict.
        let conflict_del = manager
            .delete_with_condition(
                Category::Upstream,
                "api",
                Some(&EntryCondition::AnyExisting),
            )
            .await;
        assert_eq!(true, matches!(conflict_del, Err(Error::Conflict { .. })));

        // Allow CAS to pass; modify returns false for absent or no-op, true on edit.
        *storage.fail_cas.lock().unwrap() = false;
        assert_eq!(
            false,
            manager
                .modify::<crate::UpstreamConf, _>(
                    Category::Upstream,
                    "missing",
                    |_| true
                )
                .await
                .unwrap()
        );
        assert_eq!(
            false,
            manager
                .modify::<crate::UpstreamConf, _>(
                    Category::Upstream,
                    "api",
                    |_| false
                )
                .await
                .unwrap()
        );
        assert_eq!(
            true,
            manager
                .modify::<crate::UpstreamConf, _>(
                    Category::Upstream,
                    "api",
                    |u| {
                        u.addrs = vec!["127.0.0.1:7777".to_string()];
                        true
                    }
                )
                .await
                .unwrap()
        );
        assert_eq!(
            vec!["127.0.0.1:7777".to_string()],
            manager
                .get::<crate::UpstreamConf>(Category::Upstream, "api")
                .await
                .unwrap()
                .unwrap()
                .addrs
        );

        let cat = manager.load_category(Category::Upstream).await.unwrap();
        assert_eq!(true, cat.get(&Category::Upstream, "api").is_some());
        assert_eq!(
            true,
            manager
                .ensure_entry_writable(Category::Upstream, "api")
                .await
                .is_ok()
        );
    }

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
}
