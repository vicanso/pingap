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

//! Local snapshot persistence and runtime toggle coordination for Pingap's
//! multi-window in-memory traffic analytics.

use super::exit_mark::conf_id;
use async_trait::async_trait;
use parking_lot::Mutex;
use pingap_config::{
    BasicConf, ConfigManager, MissingReference, PingapTomlConfig,
};
use pingap_core::{BackgroundTask, Error as ServiceError};
use pingap_performance::{
    TrafficPersistedState, clear_traffic, import_traffic_persisted_state,
    is_traffic_enabled, is_traffic_persist_dirty, mark_traffic_persist_dirty,
    set_traffic_enabled, take_traffic_persisted_state_if_dirty,
};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use tracing::{debug, info, warn};

static LOG_TARGET: &str = "main::traffic";

#[derive(Debug, Default)]
struct TrafficPersistRuntime {
    initialized: bool,
    control_panel: bool,
    conf_source: String,
    pid_file: String,
    candidates: Vec<PathBuf>,
    create_parent_dir: bool,
    active_path: Option<PathBuf>,
}

#[derive(Default)]
struct TrafficPersistStore {
    runtime: Mutex<TrafficPersistRuntime>,
    io_lock: Mutex<()>,
}

static TRAFFIC_PERSIST_STORE: LazyLock<TrafficPersistStore> =
    LazyLock::new(TrafficPersistStore::default);

fn make_absolute(path: PathBuf) -> PathBuf {
    std::path::absolute(&path).unwrap_or(path)
}

fn push_unique(candidates: &mut Vec<PathBuf>, path: PathBuf) {
    if !candidates.iter().any(|existing| existing == &path) {
        candidates.push(path);
    }
}

fn is_persistence_disabled_setting(traffic_file: Option<&str>) -> bool {
    traffic_file.is_some_and(|raw| raw.trim().eq_ignore_ascii_case("off"))
}

fn config_dir_candidate(conf_source: &str) -> Option<PathBuf> {
    let (without_query, _) =
        conf_source.split_once('?').unwrap_or((conf_source, ""));
    let raw_path = without_query
        .strip_prefix("file://")
        .unwrap_or(without_query);
    if raw_path.is_empty() || raw_path.contains("://") {
        return None;
    }
    let resolved = PathBuf::from(pingap_util::resolve_path(raw_path));
    let abs = make_absolute(resolved);
    if std::fs::metadata(&abs).is_ok_and(|meta| meta.is_dir()) {
        return Some(abs.join(".pingap.traffic.json"));
    }
    let parent = abs.parent().filter(|p| !p.as_os_str().is_empty())?;
    let name = abs.file_name()?.to_string_lossy();
    Some(parent.join(format!(".{name}.traffic.json")))
}

fn resolve_candidates_for(
    initialized: bool,
    control_panel: bool,
    conf_source: &str,
    pid_file: &str,
    traffic_file: Option<&str>,
) -> (Vec<PathBuf>, bool) {
    if control_panel || is_persistence_disabled_setting(traffic_file) {
        return (Vec::new(), false);
    }
    if let Some(raw) = traffic_file.map(str::trim).filter(|s| !s.is_empty()) {
        let resolved = PathBuf::from(pingap_util::resolve_path(raw));
        return (vec![make_absolute(resolved)], true);
    }
    if !initialized {
        return (Vec::new(), false);
    }
    let mut candidates = Vec::new();
    if let Some(conf_path) = config_dir_candidate(conf_source) {
        push_unique(&mut candidates, conf_path);
    }
    let id = conf_id(conf_source);
    let file_name = format!("pingap-{id}.traffic.json");
    let pid_dir = Path::new(pid_file)
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    push_unique(&mut candidates, make_absolute(pid_dir.join(&file_name)));
    push_unique(&mut candidates, std::env::temp_dir().join(file_name));
    (candidates, false)
}

fn load_first_snapshot(
    candidates: &[PathBuf],
) -> Option<(PathBuf, TrafficPersistedState)> {
    for path in candidates {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        match serde_json::from_slice::<TrafficPersistedState>(&bytes) {
            Ok(state) if state.version == 1 => {
                return Some((path.clone(), state));
            },
            Ok(state) => {
                warn!(
                    target: LOG_TARGET,
                    path = %path.display(),
                    version = state.version,
                    "ignoring unsupported persisted traffic snapshot version"
                );
            },
            Err(err) => {
                warn!(
                    target: LOG_TARGET,
                    path = %path.display(),
                    error = %err,
                    "ignoring unreadable persisted traffic snapshot"
                );
            },
        }
    }
    None
}

fn write_atomic_json(
    path: &Path,
    data: &[u8],
    create_parent: bool,
) -> std::io::Result<()> {
    if create_parent
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let write_result = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(data)?;
        file.flush()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn write_snapshot_to_candidates(
    candidates: &[PathBuf],
    preferred: Option<&Path>,
    create_parent: bool,
    state: &TrafficPersistedState,
) -> Option<PathBuf> {
    if candidates.is_empty() {
        return None;
    }
    let Ok(bytes) = serde_json::to_vec(state) else {
        return None;
    };
    let mut order: Vec<&PathBuf> = Vec::with_capacity(candidates.len());
    if let Some(pref) = preferred
        && let Some(found) = candidates.iter().find(|p| p.as_path() == pref)
    {
        order.push(found);
    }
    for path in candidates {
        if preferred != Some(path.as_path()) {
            order.push(path);
        }
    }
    for path in order {
        match write_atomic_json(path, &bytes, create_parent) {
            Ok(()) => return Some(path.clone()),
            Err(err) => {
                debug!(
                    target: LOG_TARGET,
                    path = %path.display(),
                    error = %err,
                    "unable to persist traffic snapshot to candidate path"
                );
            },
        }
    }
    None
}

fn load_and_restore(candidates: &[PathBuf]) -> Option<PathBuf> {
    let (path, state) = load_first_snapshot(candidates)?;
    import_traffic_persisted_state(&state);
    info!(
        target: LOG_TARGET,
        path = %path.display(),
        "restored persisted traffic analytics snapshot"
    );
    Some(path)
}

impl TrafficPersistStore {
    fn init(
        &self,
        conf_source: &str,
        basic: &BasicConf,
        is_control_panel: bool,
    ) {
        let _io = self.io_lock.lock();
        let enabled = basic.traffic_enabled.unwrap_or(true);
        let pid_file = basic.get_pid_file();
        let (candidates, create_parent_dir) = resolve_candidates_for(
            true,
            is_control_panel,
            conf_source,
            &pid_file,
            basic.traffic_file.as_deref(),
        );

        set_traffic_enabled(enabled);
        let active_path = if enabled {
            load_and_restore(&candidates)
        } else {
            None
        };

        let mut runtime = self.runtime.lock();
        runtime.initialized = true;
        runtime.control_panel = is_control_panel;
        runtime.conf_source = conf_source.to_string();
        runtime.pid_file = pid_file;
        runtime.candidates = candidates;
        runtime.create_parent_dir = create_parent_dir;
        runtime.active_path = active_path;
    }

    fn apply_basic(&self, basic: &BasicConf) {
        let _io = self.io_lock.lock();
        let is_initialized = self.runtime.lock().initialized;
        // Skip unrelated unit-test reloads when runtime was never initialized
        // and the config leaves both traffic options unset.
        if !is_initialized
            && basic.traffic_enabled.is_none()
            && basic.traffic_file.is_none()
        {
            return;
        }
        let wanted_enabled = basic.traffic_enabled.unwrap_or(true);
        let was_enabled = is_traffic_enabled();

        let (candidates, create_parent_dir) = {
            let runtime = self.runtime.lock();
            let pid_file = if runtime.pid_file.is_empty() {
                basic.get_pid_file()
            } else {
                runtime.pid_file.clone()
            };
            resolve_candidates_for(
                runtime.initialized,
                runtime.control_panel,
                &runtime.conf_source,
                &pid_file,
                basic.traffic_file.as_deref(),
            )
        };

        set_traffic_enabled(wanted_enabled);
        let mut restored_path = None;
        if wanted_enabled && !was_enabled && !candidates.is_empty() {
            restored_path = load_and_restore(&candidates);
        }

        let mut runtime = self.runtime.lock();
        runtime.candidates = candidates;
        runtime.create_parent_dir = create_parent_dir;
        if let Some(path) = restored_path {
            runtime.active_path = Some(path);
        } else if runtime.candidates.is_empty()
            || runtime
                .active_path
                .as_ref()
                .is_some_and(|p| !runtime.candidates.contains(p))
        {
            runtime.active_path = None;
        }
    }

    fn flush_if_dirty(&self) {
        if !is_traffic_enabled() || !is_traffic_persist_dirty() {
            return;
        }
        let _io = self.io_lock.lock();
        let (candidates, preferred, create_parent) = {
            let runtime = self.runtime.lock();
            if runtime.candidates.is_empty() {
                return;
            }
            (
                runtime.candidates.clone(),
                runtime.active_path.clone(),
                runtime.create_parent_dir,
            )
        };
        let Some(state) = take_traffic_persisted_state_if_dirty() else {
            return;
        };
        let written = write_snapshot_to_candidates(
            &candidates,
            preferred.as_deref(),
            create_parent,
            &state,
        );
        if let Some(path) = written {
            self.runtime.lock().active_path = Some(path);
        } else {
            mark_traffic_persist_dirty();
        }
    }

    fn clear_all(&self) -> Result<(), String> {
        let _io = self.io_lock.lock();
        clear_traffic();
        let paths: Vec<PathBuf> = {
            let runtime = self.runtime.lock();
            let mut all = runtime.candidates.clone();
            if let Some(active) = &runtime.active_path {
                push_unique(&mut all, active.clone());
            }
            all
        };
        for path in paths {
            if let Err(err) = std::fs::remove_file(&path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(format!(
                    "remove persisted traffic snapshot {}: {err}",
                    path.display()
                ));
            }
        }
        self.runtime.lock().active_path = None;
        Ok(())
    }

    fn persistence_meta(&self) -> (bool, Option<String>) {
        let runtime = self.runtime.lock();
        if runtime.candidates.is_empty() {
            return (false, None);
        }
        let path = runtime
            .active_path
            .as_ref()
            .or_else(|| runtime.candidates.first())
            .map(|p| p.display().to_string());
        (true, path)
    }
}

/// Initializes traffic analytics collection & optional disk snapshot recovery
/// during server startup (resolved before daemonization changes directories).
pub fn init_traffic_runtime(
    conf_source: &str,
    basic: &BasicConf,
    is_control_panel: bool,
) {
    TRAFFIC_PERSIST_STORE.init(conf_source, basic, is_control_panel);
}

/// Applies runtime changes to `basic.traffic_enabled` and `basic.traffic_file`.
pub fn apply_traffic_basic_conf(basic: &BasicConf) {
    TRAFFIC_PERSIST_STORE.apply_basic(basic);
}

fn resolve_stored_basic_conf(
    document: PingapTomlConfig,
) -> Result<BasicConf, String> {
    let basic_doc = PingapTomlConfig {
        basic: document.basic,
        ..Default::default()
    };
    let config = match basic_doc.to_running_config(MissingReference::Refuse) {
        Ok(cfg) => cfg,
        Err(_) => basic_doc
            .to_running_config(MissingReference::Keep)
            .map_err(|e| e.to_string())?,
    };
    Ok(config.basic)
}

/// Reads stored `[basic]` settings after an Admin UI/MCP mutation and applies
/// `traffic_enabled` / `traffic_file` to the live collector immediately.
pub async fn apply_stored_traffic_config(manager: &ConfigManager) {
    let basic = match manager.load_all().await {
        Ok(document) => tokio::task::spawn_blocking(move || {
            resolve_stored_basic_conf(document)
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string())),
        Err(e) => Err(e.to_string()),
    };
    match basic {
        Ok(conf) => apply_traffic_basic_conf(&conf),
        Err(err) => warn!(
            target: LOG_TARGET,
            error = %err,
            "unable to apply stored traffic config, keeping current settings"
        ),
    }
}

/// Atomically flushes the current traffic snapshot to disk when enabled and
/// dirty since the last flush.
pub fn flush_traffic_if_dirty() {
    TRAFFIC_PERSIST_STORE.flush_if_dirty();
}

/// Clears all in-memory traffic buckets and deletes persisted snapshot files.
pub fn clear_traffic_all() -> Result<(), String> {
    TRAFFIC_PERSIST_STORE.clear_all()
}

/// Returns `(persistence_enabled, persisted_path)` for Admin API / UI status.
pub fn traffic_persistence_meta() -> (bool, Option<String>) {
    TRAFFIC_PERSIST_STORE.persistence_meta()
}

struct TrafficPersistTask;

#[async_trait]
impl BackgroundTask for TrafficPersistTask {
    async fn execute(&self, _count: u32) -> Result<bool, ServiceError> {
        let _ = tokio::task::spawn_blocking(flush_traffic_if_dirty).await;
        Ok(true)
    }
}

/// Periodic background task that flushes dirty traffic snapshots every minute.
pub fn new_traffic_persist_task() -> Box<dyn BackgroundTask> {
    Box::new(TrafficPersistTask)
}

/// Flushes dirty traffic snapshots on graceful shutdown (`SIGTERM`).
pub struct TrafficFlushService;

#[async_trait]
impl BackgroundService for TrafficFlushService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let _ = shutdown.changed().await;
        info!(target: LOG_TARGET, "flushing traffic snapshot before shutdown");
        let _ = tokio::task::spawn_blocking(flush_traffic_if_dirty).await;
    }
}

#[cfg(test)]
pub(crate) static TRAFFIC_RUNTIME_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_performance::{
        TrafficWindow, record_traffic, traffic_snapshot_for,
    };
    use pretty_assertions::assert_eq;

    #[test]
    fn test_resolve_candidates_modes() {
        let dir = tempfile::TempDir::new().unwrap();
        let conf_file = dir.path().join("pingap.toml");
        std::fs::write(&conf_file, "").unwrap();
        let pid_file = dir.path().join("run/pingap.pid");

        // Control panel disables persistence unconditionally.
        let (cp_cands, _) = resolve_candidates_for(
            true,
            true,
            &conf_file.to_string_lossy(),
            &pid_file.to_string_lossy(),
            None,
        );
        assert_eq!(true, cp_cands.is_empty());

        // "off" (case-insensitive) disables persistence.
        let (off_cands, _) = resolve_candidates_for(
            true,
            false,
            &conf_file.to_string_lossy(),
            &pid_file.to_string_lossy(),
            Some(" OFF "),
        );
        assert_eq!(true, off_cands.is_empty());

        // Explicit traffic_file returns that single candidate and sets create_parent = true.
        let custom = dir.path().join("custom/metrics.json");
        let (custom_cands, create_parent) = resolve_candidates_for(
            true,
            false,
            &conf_file.to_string_lossy(),
            &pid_file.to_string_lossy(),
            Some(&custom.to_string_lossy()),
        );
        assert_eq!(true, create_parent);
        assert_eq!(1, custom_cands.len());
        assert_eq!(make_absolute(custom), custom_cands[0]);

        // Zero-config file layout puts hidden snapshot next to conf, then pid dir, then temp.
        let (auto_cands, create_parent) = resolve_candidates_for(
            true,
            false,
            &conf_file.to_string_lossy(),
            &pid_file.to_string_lossy(),
            None,
        );
        assert_eq!(false, create_parent);
        assert_eq!(3, auto_cands.len());
        assert_eq!(
            make_absolute(dir.path().join(".pingap.toml.traffic.json")),
            auto_cands[0]
        );

        // etcd:// skips conf_dir and uses pid_dir + temp_dir.
        let (etcd_cands, _) = resolve_candidates_for(
            true,
            false,
            "etcd://127.0.0.1:2379/pingap",
            &pid_file.to_string_lossy(),
            None,
        );
        assert_eq!(2, etcd_cands.len());
        assert_eq!(
            true,
            etcd_cands[0].starts_with(make_absolute(dir.path().join("run")))
        );
    }

    #[tokio::test]
    async fn test_traffic_persist_flush_reload_and_clear() {
        let _guard = TRAFFIC_RUNTIME_TEST_LOCK.lock().await;
        let dir = tempfile::TempDir::new().unwrap();
        let snap_file = dir.path().join("state/traffic.json");
        let store = TrafficPersistStore::default();

        let mut basic = BasicConf {
            traffic_enabled: Some(true),
            traffic_file: Some(snap_file.to_string_lossy().to_string()),
            ..Default::default()
        };
        store.init("", &basic, false);
        store.clear_all().unwrap();

        let mut ctx = pingap_core::Ctx::default();
        ctx.state.status = Some(http::StatusCode::OK);
        ctx.upstream.location = "web".into();
        record_traffic(&ctx, None);
        assert_eq!(true, is_traffic_persist_dirty());

        store.flush_if_dirty();
        assert_eq!(true, snap_file.exists());
        assert_eq!(false, is_traffic_persist_dirty());
        let (enabled, path) = store.persistence_meta();
        assert_eq!(true, enabled);
        assert_eq!(
            Some(make_absolute(snap_file.clone()).display().to_string()),
            path
        );

        // Disable via apply_basic releases memory while leaving snapshot intact.
        basic.traffic_enabled = Some(false);
        store.apply_basic(&basic);
        assert_eq!(false, is_traffic_enabled());
        assert_eq!(false, is_traffic_persist_dirty());
        assert_eq!(true, snap_file.exists());

        // Re-enable restores snapshot into memory without marking dirty again.
        basic.traffic_enabled = Some(true);
        store.apply_basic(&basic);
        assert_eq!(true, is_traffic_enabled());
        assert_eq!(false, is_traffic_persist_dirty());
        let restored = traffic_snapshot_for(TrafficWindow::SevenDays);
        assert!(restored.requests.iter().sum::<u64>() >= 1);
        assert_eq!(false, is_traffic_persist_dirty());

        // Clear wipes memory and deletes snapshot file.
        store.clear_all().unwrap();
        assert_eq!(false, snap_file.exists());
        assert_eq!(false, is_traffic_persist_dirty());
        assert_eq!(
            0,
            traffic_snapshot_for(TrafficWindow::SevenDays)
                .requests
                .iter()
                .sum::<u64>()
        );
    }

    #[test]
    fn test_traffic_persist_unwritable_candidate_fallback_and_corrupt_skip() {
        let dir = tempfile::TempDir::new().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"not-a-directory").unwrap();
        let unwritable_parent_file = blocker.join("traffic.json");
        let missing_dir_no_create = dir.path().join("absent/traffic.json");
        let writable = dir.path().join("fallback/traffic.json");

        let state: TrafficPersistedState =
            serde_json::from_value(serde_json::json!({
                "version": 1,
                "saved_at": 1_700_000_000_u64,
            }))
            .unwrap();

        // Without `create_parent`, `missing_dir_no_create` and `unwritable_parent_file` fail.
        assert_eq!(
            None,
            write_snapshot_to_candidates(
                &[
                    unwritable_parent_file.clone(),
                    missing_dir_no_create.clone(),
                ],
                None,
                false,
                &state,
            )
        );

        // With `create_parent = true`, unwritable file-parent fails and falls back
        // to `writable`, creating its parent directory and persisting valid JSON.
        let written = write_snapshot_to_candidates(
            &[unwritable_parent_file, writable.clone()],
            None,
            true,
            &state,
        );
        assert_eq!(Some(writable.clone()), written);
        assert_eq!(true, writable.exists());

        // `load_first_snapshot` skips missing, corrupt JSON, and unsupported
        // version snapshots, returning the first valid v1 snapshot.
        let missing = dir.path().join("does-not-exist.json");
        let corrupt = dir.path().join("corrupt.json");
        std::fs::write(&corrupt, b"{broken json").unwrap();
        let unsupported_v2 = dir.path().join("v2.json");
        std::fs::write(
            &unsupported_v2,
            serde_json::json!({ "version": 2, "saved_at": 10 }).to_string(),
        )
        .unwrap();

        assert_eq!(
            true,
            load_first_snapshot(&[
                missing.clone(),
                corrupt.clone(),
                unsupported_v2.clone(),
            ])
            .is_none()
        );
        let (loaded_path, loaded_state) = load_first_snapshot(&[
            missing,
            corrupt,
            unsupported_v2,
            writable.clone(),
        ])
        .expect("must fall back to valid v1 snapshot");
        assert_eq!(writable, loaded_path);
        assert_eq!(1, loaded_state.version);
        assert_eq!(1_700_000_000, loaded_state.saved_at);
    }
}
