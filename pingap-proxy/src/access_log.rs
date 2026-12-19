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

use arc_swap::{ArcSwap, ArcSwapOption};
use bytes::BytesMut;
use parking_lot::RwLock;
use pingap_logger::{
    AsyncLoggerTask, LogFiles, is_file_log_target, new_application_logger,
    open_async_logger, parse_access_log_directive,
};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc::Sender;
use tracing::warn;

/// Query parameter names on an access log target that only configure the
/// per-request [`AccessLogFilter`](pingap_logger::AccessLogFilter) and do not
/// affect the underlying writer task.
const ACCESS_LOG_FILTER_PARAMS: &[&str] =
    &["skip", "min_status", "min_latency", "sample"];

/// Computes the sink identity for a server's or stream's `access_log` directive,
/// returning `None` when lines go to the application log (or access logging is
/// disabled) and `Some(sink_key)` when a dedicated writer task (`file`,
/// `stdout`, `stderr`, or `syslog://`) is required.
///
/// Filter-only parameters (`skip`, `min_status`, `min_latency`, `sample`) are
/// stripped so filter and format edits share the same `sink_key`, whereas path
/// changes and writer parameters (`rolling`, `keep`, `channel_buffer`,
/// `flush_timeout`, syslog transport params) produce a distinct key.
pub fn access_log_sink_key(access_log: Option<&String>) -> Option<String> {
    let (_, target) = parse_access_log_directive(access_log);
    let target = target?;
    let (base, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
    let normalized_base = match base {
        "stdout" | "/dev/stdout" => "stdout",
        "stderr" | "/dev/stderr" => "stderr",
        _ => base,
    };
    let mut writer_params: Vec<&str> = query
        .split('&')
        .map(str::trim)
        .filter(|pair| {
            if pair.is_empty() {
                return false;
            }
            let key = pair.split_once('=').map_or(*pair, |(k, _)| k).trim();
            !key.is_empty() && !ACCESS_LOG_FILTER_PARAMS.contains(&key)
        })
        .collect();
    writer_params.sort_unstable();
    if writer_params.is_empty() {
        Some(normalized_base.to_string())
    } else {
        Some(format!("{normalized_base}?{}", writer_params.join("&")))
    }
}

/// Snapshot of a server or stream's active access-log sink and sender.
#[derive(Debug, Clone)]
pub struct ActiveAccessLogger {
    pub sink_key: Option<String>,
    pub to_application: bool,
    pub sender: Option<Sender<BytesMut>>,
}

impl Default for ActiveAccessLogger {
    fn default() -> Self {
        Self {
            sink_key: None,
            to_application: true,
            sender: None,
        }
    }
}

impl ActiveAccessLogger {
    /// Builds the initial [`ActiveAccessLogger`] state matching `access_log`
    /// and startup `sender`.
    pub fn from_conf(
        access_log: Option<&String>,
        sender: Option<Sender<BytesMut>>,
    ) -> Self {
        let (_, target) = parse_access_log_directive(access_log);
        Self {
            sink_key: access_log_sink_key(access_log),
            to_application: target.is_none(),
            sender,
        }
    }
}

struct AccessLogRuntime {
    handle: tokio::runtime::Handle,
    shutdown: ShutdownWatch,
}

type LogFilesHook = Arc<dyn Fn(LogFiles) + Send + Sync>;

static ACCESS_LOG_BASE_DIR: RwLock<Option<PathBuf>> = RwLock::new(None);
static ACCESS_LOG_FILES_HOOK: RwLock<Option<LogFilesHook>> = RwLock::new(None);
static ACCESS_LOG_RUNTIME: ArcSwapOption<AccessLogRuntime> =
    ArcSwapOption::const_empty();

/// Sets the base directory used to resolve relative access-log file paths on
/// hot reload after daemonization has changed `cwd` to `/`.
pub fn set_access_log_base_dir(dir: Option<PathBuf>) {
    *ACCESS_LOG_BASE_DIR.write() = dir;
}

/// Registers a callback invoked with the [`LogFiles`] handle of every
/// dynamically opened file access-log task so log compression tracks them.
pub fn set_access_log_files_hook(
    hook: impl Fn(LogFiles) + Send + Sync + 'static,
) {
    *ACCESS_LOG_FILES_HOOK.write() = Some(Arc::new(hook));
}

/// Registers the post-fork Tokio runtime handle and shutdown watch used to
/// spawn hot-reloaded [`AsyncLoggerTask`]s.
pub fn register_access_log_runtime(
    handle: tokio::runtime::Handle,
    shutdown: ShutdownWatch,
) {
    ACCESS_LOG_RUNTIME
        .store(Some(Arc::new(AccessLogRuntime { handle, shutdown })));
}

/// Clears the registered dynamic access-log runtime handle.
pub fn clear_access_log_runtime() {
    ACCESS_LOG_RUNTIME.store(None);
}

fn resolve_target_with_base_dir(target: &str) -> String {
    if !is_file_log_target(target) {
        return target.to_string();
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path.is_empty()
        || path.starts_with('~')
        || !Path::new(path).is_relative()
    {
        return target.to_string();
    }
    let base_dir = ACCESS_LOG_BASE_DIR.read().clone();
    let Some(base_dir) = base_dir else {
        return target.to_string();
    };
    let resolved = base_dir.join(path);
    if query.is_empty() {
        resolved.to_string_lossy().into_owned()
    } else {
        format!("{}?{query}", resolved.display())
    }
}

fn spawn_async_logger_task(task: AsyncLoggerTask) {
    if let Some(runtime) = ACCESS_LOG_RUNTIME.load_full() {
        let shutdown = runtime.shutdown.clone();
        let handle = runtime.handle.clone();
        handle.spawn(async move {
            task.start(shutdown).await;
        });
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let (tx, rx) = tokio::sync::watch::channel(false);
        handle.spawn(async move {
            let _keep = tx;
            task.start(rx).await;
        });
    } else {
        warn!(
            target: super::LOG_TARGET,
            "no tokio runtime available to spawn access logger task"
        );
    }
}

pub(crate) enum PreparedAccessLogger {
    Unchanged,
    Swap {
        next: ActiveAccessLogger,
        task: Option<Box<AsyncLoggerTask>>,
    },
}

impl PreparedAccessLogger {
    pub(crate) fn apply(self, slot: &ArcSwap<ActiveAccessLogger>) {
        match self {
            Self::Unchanged => {},
            Self::Swap { next, task } => {
                if let Some(task) = task {
                    if let Some(files) = task.get_log_files()
                        && let Some(hook) =
                            ACCESS_LOG_FILES_HOOK.read().as_ref()
                    {
                        hook(files);
                    }
                    spawn_async_logger_task(*task);
                }
                slot.store(Arc::new(next));
            },
        }
    }
}

pub(crate) fn prepare_access_logger_reload(
    current: &ActiveAccessLogger,
    access_log: Option<&String>,
) -> std::result::Result<PreparedAccessLogger, String> {
    let (format, target) = parse_access_log_directive(access_log);
    if format.is_none() {
        if current.sender.is_none()
            && current.sink_key.is_none()
            && current.to_application
        {
            return Ok(PreparedAccessLogger::Unchanged);
        }
        return Ok(PreparedAccessLogger::Swap {
            next: ActiveAccessLogger::default(),
            task: None,
        });
    }

    let sink_key = access_log_sink_key(access_log);
    let to_application = target.is_none();
    if current.sink_key == sink_key
        && current.to_application == to_application
        && current.sender.is_some()
    {
        return Ok(PreparedAccessLogger::Unchanged);
    }

    let (tx, task) = match target {
        Some(target) => {
            let resolved = resolve_target_with_base_dir(&target);
            open_async_logger(&resolved).map_err(|e| e.to_string())?
        },
        None => new_application_logger(),
    };
    Ok(PreparedAccessLogger::Swap {
        next: ActiveAccessLogger {
            sink_key,
            to_application,
            sender: Some(tx),
        },
        task: Some(Box::new(task)),
    })
}

#[cfg(test)]
pub(crate) static ACCESS_LOG_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use std::sync::Mutex;

    #[tokio::test]
    async fn test_resolve_relative_target_and_files_hook_on_apply() {
        let _lock = ACCESS_LOG_TEST_LOCK.lock().await;

        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                set_access_log_base_dir(None);
                *ACCESS_LOG_FILES_HOOK.write() = None;
                clear_access_log_runtime();
            }
        }
        let _reset = Reset;

        let dir = tempfile::tempdir().unwrap();
        set_access_log_base_dir(Some(dir.path().to_path_buf()));

        assert_eq!(
            format!("{}/sub/access.log?rolling=never", dir.path().display()),
            resolve_target_with_base_dir("sub/access.log?rolling=never")
        );
        assert_eq!(
            "/abs/access.log?rolling=never",
            resolve_target_with_base_dir("/abs/access.log?rolling=never")
        );
        assert_eq!(
            "stdout?keep=1d",
            resolve_target_with_base_dir("stdout?keep=1d")
        );
        assert_eq!(
            "syslog://127.0.0.1:514?protocol=tcp",
            resolve_target_with_base_dir("syslog://127.0.0.1:514?protocol=tcp")
        );

        let recorded_files: Arc<Mutex<Vec<LogFiles>>> =
            Arc::new(Mutex::new(Vec::new()));
        let hook_files = recorded_files.clone();
        set_access_log_files_hook(move |files| {
            hook_files.lock().unwrap().push(files);
        });

        let slot = ArcSwap::from_pointee(ActiveAccessLogger::default());
        let rel_directive = "rel.log?rolling=never tiny".to_string();
        let prepared =
            prepare_access_logger_reload(&slot.load(), Some(&rel_directive))
                .unwrap();
        assert_eq!(true, matches!(prepared, PreparedAccessLogger::Swap { .. }));
        // Hook must not fire until `apply` commits.
        assert_eq!(0, recorded_files.lock().unwrap().len());

        prepared.apply(&slot);
        assert_eq!(1, recorded_files.lock().unwrap().len());
        let active = slot.load();
        assert_eq!(false, active.to_application);
        assert_eq!(true, active.sender.is_some());

        // Same sink with different format/filter keeps existing sender.
        let same_sink = "rel.log?rolling=never&skip=^/ping$ json".to_string();
        let unchanged =
            prepare_access_logger_reload(&active, Some(&same_sink)).unwrap();
        assert_eq!(true, matches!(unchanged, PreparedAccessLogger::Unchanged));

        // Disabling clears sender.
        let disable = prepare_access_logger_reload(&active, None).unwrap();
        disable.apply(&slot);
        assert_eq!(true, slot.load().sender.is_none());
    }
}
