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

use super::file_appender::{
    APPLICATION_LOG_PARAMS, LogFiles, new_rolling_file_writer,
    unknown_file_log_params,
};
use super::new_env_filter;
#[cfg(unix)]
use super::syslog::new_syslog_writer;
use super::target::{LogTarget, parse_log_target};
use super::{Error, LOG_TARGET};
use async_trait::async_trait;
use bytesize::ByteSize;
use flate2::write::GzEncoder;
use parking_lot::{Mutex, MutexGuard};
use pingap_core::BackgroundTask;
use pingap_core::Error as ServiceError;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use std::time::{Duration, SystemTime};
use tracing::{Subscriber, error, info, warn};
use tracing_appender::rolling::RollingFileAppender;
use tracing_log::LogTracer;
use tracing_subscriber::Layer as _;
use tracing_subscriber::fmt::writer::{BoxMakeWriter, MakeWriter};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload::Handle;
use tracing_subscriber::reload::Layer;
use tracing_subscriber::{EnvFilter, Registry};

const DEFAULT_COMPRESSION_LEVEL: u8 = 9;
const DEFAULT_DAYS_AGO: u16 = 7;
/// Minimum capacity in bytes for buffered log writing. When capacity is specified
/// below this value, no buffering will be used.
const MIN_BUFFER_CAPACITY: u64 = 4096;

static GZIP_EXT: &str = "gz";
static ZSTD_EXT: &str = "zst";

type Result<T, E = Error> = std::result::Result<T, E>;

pub type LoggerReloadHandle = Handle<EnvFilter, Registry>;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Compression {
    Gzip,
    Zstd,
}

impl Compression {
    fn ext(self) -> &'static str {
        match self {
            Self::Gzip => GZIP_EXT,
            Self::Zstd => ZSTD_EXT,
        }
    }
}

/// Where the compressed copy of `file` goes: the extension is added to the
/// whole name, `access.log.2026-10-05.zst`.
///
/// It used to replace what follows the last dot, and for a rolled log that
/// is the date: every day of `access.log` was to become `access.log.zst`.
/// The first one took the name, and all the others failed on it at each
/// run, uncompressed for good.
fn compressed_path(file: &Path, compression: Compression) -> PathBuf {
    let mut target = file.as_os_str().to_owned();
    target.push(".");
    target.push(compression.ext());
    PathBuf::from(target)
}

/// Compresses `file` next to itself as `<file>.gz` / `<file>.zst`, and
/// returns `(compressed_size, original_size)`. Level 0 means the default
/// (gzip: best, zstd: 9); higher levels are clamped to what the codec
/// accepts.
fn compress_file(
    file: &Path,
    compression: Compression,
    level: u8,
) -> Result<(u64, u64)> {
    let target = compressed_path(file, compression);
    let mut original =
        fs::File::open(file).map_err(|e| Error::Io { source: e })?;
    let output = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&target)
        .map_err(|e| Error::Io { source: e })?;
    let result = compress_to(&mut original, &output, compression, level);
    if result.is_err() {
        // Half a file under the final name would keep the next run from
        // creating it.
        let _ = fs::remove_file(&target);
    }
    let original_size = result?;
    let size = output.metadata().map(|m| m.len()).unwrap_or_default();
    Ok((size, original_size))
}

/// Writes `original` compressed to `output`, returns the bytes read.
fn compress_to(
    original: &mut fs::File,
    output: &fs::File,
    compression: Compression,
    level: u8,
) -> Result<u64> {
    match compression {
        Compression::Gzip => {
            let level = if level == 0 {
                flate2::Compression::best()
            } else {
                flate2::Compression::new(level.min(9) as u32)
            };
            let mut encoder = GzEncoder::new(output, level);
            let size = io::copy(original, &mut encoder)
                .map_err(|e| Error::Io { source: e })?;
            encoder.finish().map_err(|e| Error::Io { source: e })?;
            Ok(size)
        },
        Compression::Zstd => {
            let level = if level == 0 {
                DEFAULT_COMPRESSION_LEVEL
            } else {
                level.min(22)
            };
            let mut encoder = zstd::stream::Encoder::new(output, level as i32)
                .map_err(|e| Error::Io { source: e })?;
            let size = io::copy(original, &mut encoder)
                .map_err(|e| Error::Io { source: e })?;
            encoder.finish().map_err(|e| Error::Io { source: e })?;
            Ok(size)
        },
    }
}

/// Parameters for log compression configuration
#[derive(Debug, Clone, Default)]
pub struct LogCompressParams {
    logs: Vec<LogFiles>,
    compression: String,
    level: u8,
    days_ago: u16,
    time_point_hour: u8,
}

impl LogCompressParams {
    pub fn new(logs: Vec<LogFiles>) -> Self {
        Self {
            logs,
            ..Default::default()
        }
    }
    pub fn set_compression(&mut self, compression: String) {
        self.compression = compression;
    }
    pub fn set_level(&mut self, level: u8) {
        self.level = level;
    }
    pub fn set_days_ago(&mut self, days_ago: u16) {
        self.days_ago = days_ago;
    }
    pub fn set_time_point_hour(&mut self, time_point_hour: u8) {
        self.time_point_hour = time_point_hour;
    }
}

/// Compresses the rolled files of `logs` that have not been modified for
/// `days_ago` days, then removes the originals. Runs on the blocking pool:
/// compressing a day of logs at level 9 takes seconds to minutes, and the
/// background runtime this task shares with the certificate, webhook and
/// cache tasks must not sit still for that long.
///
/// Only files a log rolled itself are touched, see `LogFiles::is_rolled`.
/// This used to take every file under the log's directory, subdirectories
/// included: with the log at `/var/log/pingap.log` that was all of
/// `/var/log`, compressed and deleted once old enough.
fn compress_logs(params: &LogCompressParams) {
    let days_ago = if params.days_ago == 0 {
        DEFAULT_DAYS_AGO
    } else {
        params.days_ago
    };
    let Some(modified_before) = SystemTime::now()
        .checked_sub(Duration::from_secs(24 * 3600 * days_ago as u64))
    else {
        return;
    };
    let compression = if params.compression == "gzip" {
        Compression::Gzip
    } else {
        Compression::Zstd
    };
    let unique_logs: HashSet<&LogFiles> = params.logs.iter().collect();
    for log in unique_logs {
        let entries = match fs::read_dir(&log.dir) {
            Ok(entries) => entries,
            Err(e) => {
                error!(
                    target: LOG_TARGET,
                    error = %e,
                    dir = log.dir,
                    "read log dir fail"
                );
                continue;
            },
        };
        // A symlink is not a file here, so nothing is followed out of the
        // directory.
        let files = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_ok_and(|kind| kind.is_file()));
        for entry in files {
            if !entry
                .file_name()
                .to_str()
                .is_some_and(|name| log.is_rolled(name))
            {
                continue;
            }
            let Some(modified) =
                entry.metadata().ok().and_then(|m| m.modified().ok())
            else {
                continue;
            };
            if modified > modified_before {
                continue;
            }
            let path = entry.path();
            let start = Instant::now();
            let file = path.display().to_string();
            match compress_file(&path, compression, params.level) {
                Err(e) => {
                    error!(
                        target: LOG_TARGET,
                        error = %e,
                        file,
                        "compress log fail"
                    );
                },
                Ok((size, original_size)) => {
                    info!(
                        target: LOG_TARGET,
                        file,
                        elapsed = format!("{}ms", start.elapsed().as_millis()),
                        original_size = ByteSize::b(original_size).to_string(),
                        size = ByteSize::b(size).to_string(),
                        "compress log success",
                    );
                    // ignore remove
                    let _ = fs::remove_file(&path);
                },
            }
        }
    }
}

/// Runs the compression once an hour (every 60 ticks of the minute
/// service) during the configured hour.
async fn do_compress(
    count: u32,
    params: &LogCompressParams,
) -> Result<bool, ServiceError> {
    const OFFSET: u32 = 60;
    let now_utc = time::OffsetDateTime::now_utc();
    let local_hour = now_utc
        .to_offset(
            time::UtcOffset::local_offset_at(now_utc)
                .unwrap_or(time::UtcOffset::UTC),
        )
        .hour();
    if !count.is_multiple_of(OFFSET) || params.time_point_hour != local_hour {
        return Ok(false);
    }
    let params = params.clone();
    tokio::task::spawn_blocking(move || compress_logs(&params))
        .await
        .map_err(|e| ServiceError::Invalid {
            message: format!("compress log task fail: {e}"),
        })?;
    Ok(true)
}

struct LogCompressTask {
    params: LogCompressParams,
}

#[async_trait]
impl BackgroundTask for LogCompressTask {
    async fn execute(&self, count: u32) -> Result<bool, ServiceError> {
        do_compress(count, &self.params).await
    }
}

/// Creates a new log compression service task
///
/// # Arguments
/// * `params` - Configuration parameters for the compression service
///
/// # Returns
/// Optional tuple containing service name and task future
pub fn new_log_compress_service(
    params: LogCompressParams,
) -> Box<dyn BackgroundTask> {
    Box::new(LogCompressTask { params })
}

struct DynamicLogCompressTask<F> {
    provider: F,
}

#[async_trait]
impl<F> BackgroundTask for DynamicLogCompressTask<F>
where
    F: Fn() -> Option<LogCompressParams> + Send + Sync + 'static,
{
    async fn execute(&self, count: u32) -> Result<bool, ServiceError> {
        let Some(mut params) = (self.provider)() else {
            return Ok(false);
        };
        let compression = params.compression.trim();
        if compression.is_empty() || params.logs.is_empty() {
            return Ok(false);
        }
        if compression.len() != params.compression.len() {
            params.compression = compression.to_string();
        }
        do_compress(count, &params).await
    }
}

/// Creates a dynamic log compression task that reads parameters from
/// `provider` on each tick so `basic.log_compress_*` and newly added log
/// files take effect across reloads without a process restart.
pub fn new_dynamic_log_compress_service<F>(
    provider: F,
) -> Box<dyn BackgroundTask>
where
    F: Fn() -> Option<LogCompressParams> + Send + Sync + 'static,
{
    Box::new(DynamicLogCompressTask { provider })
}

/// Parameters for logger configuration
#[derive(Default, Debug)]
pub struct LoggerParams {
    pub log: String,
    pub level: String,
    pub capacity: u64,
    pub json: bool,
}

type BufferedWriter = Arc<Mutex<BufWriter<RollingFileAppender>>>;

/// `MakeWriter` over the shared buffered writer: the subscriber and the
/// flush task write through the same lock.
struct SharedWriter(BufferedWriter);

struct SharedWriterGuard<'a>(MutexGuard<'a, BufWriter<RollingFileAppender>>);

impl<'a> MakeWriter<'a> for SharedWriter {
    type Writer = SharedWriterGuard<'a>;
    fn make_writer(&'a self) -> Self::Writer {
        // parking_lot's lock is not poisoned by a panic: the writer inside
        // stays usable after one, and losing the application log over it
        // would be worse.
        SharedWriterGuard(self.0.lock())
    }
}

impl Write for SharedWriterGuard<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.0.write_all(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// The buffered application log writer, when `capacity` asked for one. The
/// subscriber that owns it lives for the whole process, so nothing ever
/// drops it - and a `BufWriter` that is never dropped is never flushed on
/// its own: without `flush_application_log` the last lines before an exit,
/// and on a quiet server the last lines for a long while, would stay in
/// the buffer.
static BUFFERED_WRITER: OnceLock<BufferedWriter> = OnceLock::new();

/// Flushes the buffered application log, if there is one. A no-op for an
/// unbuffered log.
pub fn flush_application_log() {
    let Some(writer) = BUFFERED_WRITER.get() else {
        return;
    };
    let mut writer = writer.lock();
    if let Err(e) = writer.flush() {
        // The subscriber owns this writer, so a failure here has nowhere
        // else to go.
        eprintln!("flush application log fail: {e}");
    }
}

struct LogFlushTask {}

#[async_trait]
impl BackgroundTask for LogFlushTask {
    async fn execute(&self, _count: u32) -> Result<bool, ServiceError> {
        flush_application_log();
        Ok(true)
    }
}

/// A task that flushes the buffered application log on every tick, so a
/// buffered log lags the events by at most one tick. `None` when the log
/// is not buffered.
pub fn new_log_flush_service() -> Option<Box<dyn BackgroundTask>> {
    BUFFERED_WRITER.get()?;
    Some(Box::new(LogFlushTask {}))
}

fn new_file_writer(params: &LoggerParams) -> Result<(BoxMakeWriter, LogFiles)> {
    let rolling_file_writer = new_rolling_file_writer(&params.log)?;
    let files = rolling_file_writer.files;
    let writer = if params.capacity < MIN_BUFFER_CAPACITY {
        BoxMakeWriter::new(rolling_file_writer.writer)
    } else {
        // buffer writer for better performance
        let writer = Arc::new(Mutex::new(BufWriter::with_capacity(
            params.capacity as usize,
            rolling_file_writer.writer,
        )));
        // A second init (tests) keeps the first writer; the subscriber
        // cannot be replaced either.
        let _ = BUFFERED_WRITER.set(writer.clone());
        BoxMakeWriter::new(SharedWriter(writer))
    };
    Ok((writer, files))
}

/// Maps a tracing [`EnvFilter`]'s maximum enabled level to the `log`
/// facade filter, capped at `Debug` while pingora 0.9.1's HTTP/1.1 client
/// formats raw response headers through `str::from_utf8(...).unwrap()` inside
/// `log::trace!`.
pub fn log_max_level_for_filter(
    filter: &EnvFilter,
) -> tracing_log::log::LevelFilter {
    use tracing::level_filters::LevelFilter;
    use tracing_subscriber::layer::Filter;

    match Filter::<Registry>::max_level_hint(filter) {
        Some(LevelFilter::OFF) => tracing_log::log::LevelFilter::Off,
        Some(LevelFilter::ERROR) => tracing_log::log::LevelFilter::Error,
        Some(LevelFilter::WARN) => tracing_log::log::LevelFilter::Warn,
        Some(LevelFilter::INFO) => tracing_log::log::LevelFilter::Info,
        // Capped at `Debug` while pingora 0.9.1's H1 client panics on non-UTF-8
        // response header bytes inside `log::trace!`
        // (`protocols/http/v1/client.rs:818`). `tracing` spans/events in
        // `pingap-*` still run at full `TRACE` via `EnvFilter`.
        Some(LevelFilter::DEBUG | LevelFilter::TRACE) | None => {
            tracing_log::log::LevelFilter::Debug
        },
    }
}

/// Updates `log::max_level()` to match `filter` (capped at `Debug`).
pub fn sync_log_max_level(filter: &EnvFilter) {
    tracing_log::log::set_max_level(log_max_level_for_filter(filter));
}

/// Reloads the runtime tracing filter and synchronizes `log::max_level()` so
/// `log`-based dependencies observe level changes immediately while preserving
/// the `Debug` cap against `pingora-core`'s trace-level header panic.
pub fn reload_log_filter(
    handle: &LoggerReloadHandle,
    level: &str,
) -> std::result::Result<(), tracing_subscriber::reload::Error> {
    let next_filter = new_env_filter(level);
    let max_level = log_max_level_for_filter(&next_filter);
    handle.modify(|filter| *filter = next_filter)?;
    tracing_log::log::set_max_level(max_level);
    Ok(())
}

fn init_log_tracer(
    max_level: tracing_log::log::LevelFilter,
    subscriber_owned: bool,
) {
    if !subscriber_owned {
        let _ = LogTracer::init_with_filter(max_level);
        if tracing_log::log::max_level() > tracing_log::log::LevelFilter::Debug
        {
            tracing_log::log::set_max_level(
                tracing_log::log::LevelFilter::Debug,
            );
        }
        return;
    }
    // Pingora and a few other dependencies emit through the `log` crate, not
    // `tracing`. Without this bridge nothing installs a `log::Log`
    // implementation, so those records - including the bootstrap failure that
    // explains why a hot upgrade did not take over the listening sockets - are
    // silently discarded.
    //
    // `log::max_level` is initialized from `EnvFilter`'s maximum level (capped
    // at `Debug` while pingora 0.9.1's H1 client panics on non-UTF-8 headers at
    // `Trace`) and updated alongside runtime level reloads through
    // `reload_log_filter`. That prevents disabled `log::trace!`/`log::debug!`
    // call sites from eagerly formatting arguments or reaching pingora's
    // `Trace` header `unwrap()` when running at `info`/`warn`/`error`.
    //
    // Note the target of a bridged record is `log` as far as `EnvFilter`
    // directives are concerned - only the rendered output carries the original
    // target, via the `tracing-log` feature of `tracing-subscriber`.
    if let Err(e) = LogTracer::init_with_filter(max_level) {
        // Another logger won the race (or was installed earlier in tests); still
        // apply `max_level` so `Trace` cannot bypass `EnvFilter`.
        tracing_log::log::set_max_level(max_level);
        warn!(
            target: LOG_TARGET,
            error = %e,
            "log tracer init fail, updated log max_level"
        );
    }
}

/// Initializes the logging system with the specified configuration
///
/// # Arguments
/// * `params` - Logger configuration parameters
///
/// # Returns
/// The files of the log if it goes to a file
pub fn logger_try_init(
    params: LoggerParams,
) -> Result<(LoggerReloadHandle, Option<LogFiles>)> {
    let level = if params.level.trim().is_empty() {
        crate::default_log_level()
    } else {
        params.level.clone()
    };

    let local_offset =
        time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC);
    let is_dev = cfg!(debug_assertions);

    let initial_filter = new_env_filter(&level);
    let initial_log_max = log_max_level_for_filter(&initial_filter);
    let (filter_layer, reload_handle) = Layer::new(initial_filter);
    let registry = tracing_subscriber::registry().with(filter_layer);

    let mut log_path = None;
    // Unset is stderr.
    let target = if params.log.is_empty() {
        LogTarget::Stderr
    } else {
        parse_log_target(&params.log)
    };
    let (writer, log_type) = match target {
        LogTarget::Stdout => (BoxMakeWriter::new(std::io::stdout), "stdout"),
        LogTarget::Stderr => (BoxMakeWriter::new(std::io::stderr), "stderr"),
        #[cfg(unix)]
        LogTarget::Syslog(value) => (new_syslog_writer(value)?, "syslog"),
        #[cfg(not(unix))]
        LogTarget::Syslog(_) => {
            return Err(Error::Invalid {
                message: "syslog is only supported on Unix systems".to_string(),
            });
        },
        LogTarget::File(_) => {
            let (writer, files) = new_file_writer(&params)?;
            log_path = Some(files);
            (writer, "file")
        },
    };
    let timer = tracing_subscriber::fmt::time::OffsetTime::new(
        local_offset,
        time::format_description::well_known::Rfc3339,
    );

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_timer(timer)
        .with_target(is_dev)
        .with_writer(writer);
    let fmt_layer = if params.json {
        fmt_layer.with_ansi(false).json().boxed()
    } else {
        // Colors in a dev build, and only on a terminal stream: in a file
        // or a syslog message the escape codes are noise.
        let ansi = is_dev && matches!(log_type, "stdout" | "stderr");
        fmt_layer.with_ansi(ansi).boxed()
    };
    let subscriber: Box<dyn Subscriber + Send + Sync> =
        Box::new(registry.with(fmt_layer));
    if let Err(e) = tracing::subscriber::set_global_default(subscriber) {
        // Host binaries embedding `pingap` as a library or sequential
        // `run_with_args` calls in the same process may already have installed
        // a global dispatcher; keep running with the active subscriber.
        init_log_tracer(initial_log_max, false);
        warn!(
            target: LOG_TARGET,
            error = %e,
            "global tracing subscriber is already set, keeping existing subscriber"
        );
        return Ok((reload_handle, log_path));
    }

    init_log_tracer(initial_log_max, true);

    info!(
        target: LOG_TARGET,
        capacity = params.capacity,
        log_type,
        level = level.to_string(),
        json_format = params.json,
        utc_offset = format!(
            "{:+03}:{:02}",
            local_offset.whole_hours(),
            local_offset.minutes_past_hour().abs()
        ),
        "init tracing subscriber success",
    );
    // Said here, where there is a log to say it in.
    if log_type == "file" {
        for param in
            unknown_file_log_params(&params.log, APPLICATION_LOG_PARAMS)
        {
            warn!(
                target: LOG_TARGET,
                param,
                log = params.log,
                "this parameter of the log is not known and has no effect"
            );
        }
    }

    Ok((reload_handle, log_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    static LOG_LEVEL_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    struct MaxLevelGuard(tracing_log::log::LevelFilter);

    impl Drop for MaxLevelGuard {
        fn drop(&mut self) {
            tracing_log::log::set_max_level(self.0);
        }
    }

    /// Both codecs round-trip and report sizes; the original is left to the
    /// caller.
    #[test]
    fn test_compress_file() {
        let dir = tempfile::tempdir().unwrap();
        let content = "log line\n".repeat(1000);
        for (compression, ext) in
            [(Compression::Gzip, "gz"), (Compression::Zstd, "zst")]
        {
            let file = dir.path().join(format!("app-{ext}.log.2026-10-05"));
            fs::write(&file, &content).unwrap();
            let (size, original_size) =
                compress_file(&file, compression, 0).unwrap();
            assert_eq!(content.len() as u64, original_size);
            assert_eq!(true, size > 0 && size < original_size, "{ext}");
            // The extension is added, the date stays in the name.
            assert_eq!(
                true,
                dir.path()
                    .join(format!("app-{ext}.log.2026-10-05.{ext}"))
                    .exists()
            );
            // the target exists now, so a second run must not clobber it
            assert_eq!(true, compress_file(&file, compression, 0).is_err());
        }
    }

    /// A buffered application log reaches the file through
    /// `flush_application_log`, which the flush task and the exit path
    /// call; nothing else ever flushes it.
    #[test]
    fn test_buffered_application_log_flush() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.log");
        let (writer, files) = new_file_writer(&LoggerParams {
            log: format!("{}?rolling=never", file.display()),
            capacity: 64 * 1024,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(dir.path().display().to_string(), files.dir);
        assert_eq!("app.log", files.prefix);
        assert_eq!(true, new_log_flush_service().is_some());

        writer.make_writer().write_all(b"buffered line\n").unwrap();
        // Still in the buffer: the file is empty.
        assert_eq!("", fs::read_to_string(&file).unwrap());
        flush_application_log();
        assert_eq!("buffered line\n", fs::read_to_string(&file).unwrap());
    }

    /// Only the files a log rolled itself are compressed, once they are
    /// older than `days_ago` by modification time. Everything else in the
    /// directory is none of this task's business.
    #[test]
    fn test_compress_logs() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("nginx");
        fs::create_dir(&sub).unwrap();
        let path = |name: &str| dir.path().join(name);

        let old = [
            // rolled by this log: the ones to compress
            "access.log.2026-09-01",
            "access.log.2026-09-02",
            // compressed already
            "access.log.2026-08-31.zst",
            // not this log's: another program's files in the same directory
            "syslog",
            "auth.log.1",
            "error.log.2026-09-01",
            "nginx/access.log.2026-09-01",
        ];
        let fresh = ["access.log.2026-10-05"];
        let eight_days_ago = SystemTime::now() - Duration::from_secs(8 * 86400);
        for name in old.iter().chain(fresh.iter()) {
            fs::write(path(name), "log line\n".repeat(100)).unwrap();
        }
        for name in old {
            fs::File::open(path(name))
                .unwrap()
                .set_modified(eight_days_ago)
                .unwrap();
        }

        let params = LogCompressParams::new(vec![LogFiles {
            dir: dir.path().display().to_string(),
            prefix: "access.log".to_string(),
        }]);
        compress_logs(&params);

        // Regression: each day keeps its own name. They all used to map to
        // `access.log.zst`, so only the first was ever compressed.
        for name in ["access.log.2026-09-01", "access.log.2026-09-02"] {
            assert_eq!(false, path(name).exists(), "{name}");
            assert_eq!(true, path(&format!("{name}.zst")).exists(), "{name}");
        }
        assert_eq!(false, path("access.log.zst").exists());
        assert_eq!(false, path("access.log.2026-08-31.zst.zst").exists());
        // Regression: the whole directory tree used to be compressed and
        // the originals removed.
        for name in [
            "access.log.2026-08-31.zst",
            "syslog",
            "auth.log.1",
            "error.log.2026-09-01",
            "nginx/access.log.2026-09-01",
            "access.log.2026-10-05",
        ] {
            assert_eq!(true, path(name).exists(), "{name}");
        }
        let mut names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into())
            .collect();
        names.sort();
        assert_eq!(
            vec![
                "access.log.2026-08-31.zst",
                "access.log.2026-09-01.zst",
                "access.log.2026-09-02.zst",
                "access.log.2026-10-05",
                "auth.log.1",
                "error.log.2026-09-01",
                "nginx",
                "syslog",
            ],
            names
        );
    }

    #[tokio::test]
    async fn test_gzip_zstd_clamped_levels_unbuffered_and_do_compress() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("sample.log.2026-10-01");
        let payload = "hello pingap log\n".repeat(32);
        fs::write(&raw_path, &payload).unwrap();

        // Gzip with out-of-range level (clamped cleanly to <= 9) and roundtrip decode
        let (gz_size, orig_size) =
            compress_file(&raw_path, Compression::Gzip, 200).unwrap();
        assert_eq!(payload.len() as u64, orig_size);
        assert_eq!(true, gz_size > 0);
        let gz_bytes =
            fs::read(compressed_path(&raw_path, Compression::Gzip)).unwrap();
        let mut decoder = GzDecoder::new(gz_bytes.as_slice());
        let mut decoded = String::new();
        decoder.read_to_string(&mut decoded).unwrap();
        assert_eq!(payload, decoded);

        // Zstd level 0 (default 9) & clamped level > 22
        let raw_zst = dir.path().join("zsample.log.2026-10-01");
        fs::write(&raw_zst, &payload).unwrap();
        let (zst_size, _) =
            compress_file(&raw_zst, Compression::Zstd, 200).unwrap();
        assert_eq!(true, zst_size > 0);
        let zst_decoded = zstd::decode_all(
            fs::File::open(compressed_path(&raw_zst, Compression::Zstd))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(payload.as_bytes(), zst_decoded.as_slice());

        // Creating an already-compressed path fails and leaves no partial file.
        assert_eq!(
            true,
            compress_file(&raw_path, Compression::Gzip, 0).is_err()
        );

        // do_compress schedule & compress_logs with gzip + missing dir
        let now_utc = time::OffsetDateTime::now_utc();
        let local_hour = now_utc
            .to_offset(
                time::UtcOffset::local_offset_at(now_utc)
                    .unwrap_or(time::UtcOffset::UTC),
            )
            .hour();
        let mut params = LogCompressParams::new(vec![
            LogFiles {
                dir: dir.path().display().to_string(),
                prefix: "sample.log".to_string(),
            },
            LogFiles {
                dir: dir.path().join("missing-dir").display().to_string(),
                prefix: "other.log".to_string(),
            },
        ]);
        params.set_compression("gzip".to_string());
        params.set_level(6);
        params.set_days_ago(1);
        params.set_time_point_hour(local_hour);

        assert_eq!(false, do_compress(1, &params).await.unwrap());
        let mut wrong_hour = params.clone();
        wrong_hour.set_time_point_hour((local_hour + 1) % 24);
        assert_eq!(false, do_compress(60, &wrong_hour).await.unwrap());
        let gz_old = dir.path().join("sample.log.2026-09-01");
        fs::write(&gz_old, "old\n".repeat(10)).unwrap();
        let two_days_ago = SystemTime::now() - Duration::from_secs(2 * 86400);
        fs::File::open(&gz_old)
            .unwrap()
            .set_modified(two_days_ago)
            .unwrap();
        let svc = new_log_compress_service(params);
        assert_eq!(true, svc.execute(60).await.unwrap());
        assert_eq!(false, gz_old.exists());
        assert_eq!(true, dir.path().join("sample.log.2026-09-01.gz").exists());

        // Unbuffered file writer writes immediately without flush_application_log.
        let unbuf_path = dir.path().join("unbuf.log");
        let (unbuf_writer, _) = new_file_writer(&LoggerParams {
            log: format!("{}?rolling=never", unbuf_path.display()),
            capacity: 0,
            ..Default::default()
        })
        .unwrap();
        unbuf_writer.make_writer().write_all(b"instant\n").unwrap();
        assert_eq!("instant\n", fs::read_to_string(&unbuf_path).unwrap());

        // logger_try_init handles stdout/stderr/json/file cleanly.
        {
            let _lock = LOG_LEVEL_TEST_LOCK.lock().await;
            let _guard = MaxLevelGuard(tracing_log::log::max_level());
            let init_file = dir.path().join("init.log");
            let (_h, files) = logger_try_init(LoggerParams {
                log: format!("{}?rolling=never", init_file.display()),
                level: "info".to_string(),
                capacity: 0,
                json: true,
            })
            .unwrap();
            assert_eq!("init.log", files.unwrap().prefix);
            assert_eq!(
                true,
                logger_try_init(LoggerParams {
                    log: "syslog://127.0.0.1?protocol=quic".to_string(),
                    ..Default::default()
                })
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn test_dynamic_log_compress_service() {
        let dir = tempfile::tempdir().unwrap();
        let now_utc = time::OffsetDateTime::now_utc();
        let local_hour = now_utc
            .to_offset(
                time::UtcOffset::local_offset_at(now_utc)
                    .unwrap_or(time::UtcOffset::UTC),
            )
            .hour();
        let log_files = LogFiles {
            dir: dir.path().display().to_string(),
            prefix: "sample.log".to_string(),
        };
        let two_days_ago = SystemTime::now() - Duration::from_secs(2 * 86400);
        let write_old = |name: &str| {
            let path = dir.path().join(name);
            fs::write(&path, "old log line\n".repeat(8)).unwrap();
            fs::File::open(&path)
                .unwrap()
                .set_modified(two_days_ago)
                .unwrap();
            path
        };

        let state: Arc<Mutex<Option<LogCompressParams>>> =
            Arc::new(Mutex::new(None));
        let state_reader = state.clone();
        let svc = new_dynamic_log_compress_service(move || {
            state_reader.lock().clone()
        });

        // Disabled (None): leaves rolled logs untouched.
        let f1 = write_old("sample.log.2026-09-01");
        assert_eq!(false, svc.execute(60).await.unwrap());
        assert_eq!(true, f1.exists());

        // Enabled with gzip: compresses old logs.
        let mut gz_params = LogCompressParams::new(vec![log_files.clone()]);
        gz_params.set_compression("gzip".to_string());
        gz_params.set_level(6);
        gz_params.set_days_ago(1);
        gz_params.set_time_point_hour(local_hour);
        *state.lock() = Some(gz_params);
        assert_eq!(true, svc.execute(60).await.unwrap());
        assert_eq!(false, f1.exists());
        assert_eq!(true, dir.path().join("sample.log.2026-09-01.gz").exists());

        // Switched to zstd: compresses newly rolled logs as .zst.
        let f2 = write_old("sample.log.2026-09-02");
        let mut zst_params = LogCompressParams::new(vec![log_files.clone()]);
        zst_params.set_compression("zstd".to_string());
        zst_params.set_level(3);
        zst_params.set_days_ago(1);
        zst_params.set_time_point_hour(local_hour);
        *state.lock() = Some(zst_params.clone());
        assert_eq!(true, svc.execute(120).await.unwrap());
        assert_eq!(false, f2.exists());
        assert_eq!(true, dir.path().join("sample.log.2026-09-02.zst").exists());

        // Switched to blank compression (disabled): no-op.
        let f3 = write_old("sample.log.2026-09-03");
        let mut blank_params = zst_params;
        blank_params.set_compression("  ".to_string());
        *state.lock() = Some(blank_params);
        assert_eq!(false, svc.execute(180).await.unwrap());
        assert_eq!(true, f3.exists());

        // Empty logs list: no-op.
        let mut empty_logs = LogCompressParams::new(Vec::new());
        empty_logs.set_compression("gzip".to_string());
        empty_logs.set_days_ago(1);
        empty_logs.set_time_point_hour(local_hour);
        *state.lock() = Some(empty_logs);
        assert_eq!(false, svc.execute(240).await.unwrap());
        assert_eq!(true, f3.exists());
    }

    #[tokio::test]
    async fn test_pingora_h1_client_still_panics_on_non_utf8_header_at_log_trace()
     {
        let _lock = LOG_LEVEL_TEST_LOCK.lock().await;
        let _guard = MaxLevelGuard(tracing_log::log::max_level());
        let _ = LogTracer::init();
        tracing_log::log::set_max_level(tracing_log::log::LevelFilter::Trace);

        let (client, mut server) = tokio::io::duplex(256);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = server
                .write_all(
                    b"HTTP/1.1 200 OK\r\nVary: *, \xff\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
        });

        let mut session =
            pingora::protocols::http::v1::client::HttpSession::new(Box::new(
                client,
            ));
        let err = tokio::spawn(async move {
            let _ = session.read_response_task().await;
        })
        .await
        .expect_err(
            "pingora fixed non-UTF-8 H1 response header trace panic; remove the Debug cap in pingap-logger/src/writer.rs",
        );
        assert_eq!(true, err.is_panic());
    }

    #[tokio::test]
    async fn test_log_max_level_sync_reload_and_non_utf8_h1_header_safety() {
        let _lock = LOG_LEVEL_TEST_LOCK.lock().await;
        let _guard = MaxLevelGuard(tracing_log::log::max_level());
        let _ = LogTracer::init();

        let rust_log_unset = std::env::var("RUST_LOG")
            .ok()
            .filter(|level| !level.trim().is_empty())
            .is_none();
        assert_eq!(
            tracing_log::log::LevelFilter::Off,
            log_max_level_for_filter(&EnvFilter::new("off")),
            "off"
        );
        if rust_log_unset {
            for (expr, expected) in [
                ("error", tracing_log::log::LevelFilter::Error),
                ("warn", tracing_log::log::LevelFilter::Warn),
                ("info", tracing_log::log::LevelFilter::Info),
                ("debug", tracing_log::log::LevelFilter::Debug),
                ("trace", tracing_log::log::LevelFilter::Debug),
                ("info,pingap=trace", tracing_log::log::LevelFilter::Debug),
            ] {
                assert_eq!(
                    expected,
                    log_max_level_for_filter(&new_env_filter(expr)),
                    "{expr}"
                );
            }

            let (layer, handle) = Layer::new(new_env_filter("error"));
            for (expr, expected) in [
                ("error", tracing_log::log::LevelFilter::Error),
                ("debug", tracing_log::log::LevelFilter::Debug),
                ("trace", tracing_log::log::LevelFilter::Debug),
                ("info", tracing_log::log::LevelFilter::Info),
            ] {
                reload_log_filter(&handle, expr).unwrap();
                assert_eq!(expected, tracing_log::log::max_level(), "{expr}");
            }
            drop(layer);
        }

        sync_log_max_level(&new_env_filter("trace"));
        let (client, mut server) = tokio::io::duplex(256);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = server
                .write_all(
                    b"HTTP/1.1 200 OK\r\nVary: *, \xff\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
        });
        let mut session =
            pingora::protocols::http::v1::client::HttpSession::new(Box::new(
                client,
            ));
        let res = session.read_response_task().await;
        assert_eq!(true, res.is_ok(), "unexpected error: {res:?}");
    }
}
