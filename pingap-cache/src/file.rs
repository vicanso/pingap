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

use super::http_cache::{
    BinaryMeta, CacheObject, CacheStorageRuntimeInfo, HitBody,
    HttpCacheClearStats, HttpCacheStats, HttpCacheStorage, META_SIZE_LENGTH,
    StreamingMissWriter,
};
use super::tiny::{CacheMode, MemoryCache};
#[cfg(feature = "tracing")]
use super::{CACHE_READING_TIME, CACHE_WRITING_TIME};
use super::{Error, LOG_TARGET, PAGE_SIZE, Result};
use ahash::AHashMap;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use bytesize::ByteSize;
use parking_lot::{Mutex, RwLock};
use path_absolutize::*;
#[cfg(feature = "tracing")]
use prometheus::Histogram;
use scopeguard::defer;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};
use walkdir::WalkDir;

/// Distinguishes the temporary files of concurrent `put`s within this process;
/// the pid in the file name distinguishes processes.
static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
enum ColdReadState {
    Pending,
    Hit(CacheObject),
    Disk {
        meta: BinaryMeta,
        body_offset: u64,
        body_len: usize,
        file: Option<Arc<std::fs::File>>,
    },
    Miss,
    IoError(std::io::ErrorKind, String),
    Cancelled,
}

struct ColdReadSlot {
    tx: watch::Sender<ColdReadState>,
}

enum ColdReadRole<'a> {
    Leader(ColdReadGuard<'a>),
    Follower(watch::Receiver<ColdReadState>),
}

struct ColdReadGuard<'a> {
    cold_reads: &'a Mutex<AHashMap<PathBuf, Arc<ColdReadSlot>>>,
    file: PathBuf,
    slot: Arc<ColdReadSlot>,
    published: bool,
}

impl ColdReadGuard<'_> {
    fn is_current(&self) -> bool {
        self.cold_reads
            .lock()
            .get(&self.file)
            .is_some_and(|cur| Arc::ptr_eq(cur, &self.slot))
    }

    fn publish(mut self, state: ColdReadState) {
        self.published = true;
        {
            let mut map = self.cold_reads.lock();
            if map
                .get(&self.file)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.slot))
            {
                map.remove(&self.file);
            }
        }
        let _ = self.slot.tx.send(state);
    }
}

impl Drop for ColdReadGuard<'_> {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        {
            let mut map = self.cold_reads.lock();
            if map
                .get(&self.file)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.slot))
            {
                map.remove(&self.file);
            }
        }
        self.slot.tx.send_if_modified(|state| {
            if matches!(state, ColdReadState::Pending) {
                *state = ColdReadState::Cancelled;
                true
            } else {
                false
            }
        });
    }
}

#[cfg(test)]
struct ColdReadGate {
    entered_tx: watch::Sender<bool>,
    release_rx: watch::Receiver<bool>,
}

#[cfg(test)]
#[derive(Clone)]
struct SyncTestGate {
    entered: Arc<(Mutex<bool>, parking_lot::Condvar)>,
    release: Arc<(Mutex<bool>, parking_lot::Condvar)>,
}

#[cfg(test)]
impl SyncTestGate {
    fn new() -> Self {
        Self {
            entered: Arc::new((Mutex::new(false), parking_lot::Condvar::new())),
            release: Arc::new((Mutex::new(false), parking_lot::Condvar::new())),
        }
    }

    fn pause(&self) {
        {
            let mut entered = self.entered.0.lock();
            *entered = true;
            self.entered.1.notify_all();
        }
        let mut released = self.release.0.lock();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !*released {
            if self
                .release
                .1
                .wait_until(&mut released, deadline)
                .timed_out()
            {
                break;
            }
        }
    }

    fn wait_entered(&self) {
        let mut entered = self.entered.0.lock();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !*entered {
            if self
                .entered
                .1
                .wait_until(&mut entered, deadline)
                .timed_out()
            {
                break;
            }
        }
    }

    fn release(&self) {
        let mut released = self.release.0.lock();
        *released = true;
        self.release.1.notify_all();
    }
}

const FILE_LOCK_SHARDS: usize = 64;

struct FileLocks {
    hasher: ahash::RandomState,
    shards: [Mutex<()>; FILE_LOCK_SHARDS],
}

impl FileLocks {
    fn new() -> Self {
        Self {
            hasher: ahash::RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::new(())),
        }
    }

    #[inline]
    fn lock(&self, path: &Path) -> parking_lot::MutexGuard<'_, ()> {
        let idx = (self.hasher.hash_one(path) as usize) % FILE_LOCK_SHARDS;
        self.shards[idx].lock()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    len: u64,
    #[cfg(not(unix))]
    modified: Option<SystemTime>,
}

impl FileIdentity {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            }
        }
    }
}

#[derive(Clone)]
struct HotCache {
    cache: Arc<RwLock<MemoryCache>>,
    cache_max: usize,
    file_max_weight: u16,
}

impl HotCache {
    fn get(&self, key: &str) -> Option<CacheObject> {
        self.cache.read().get(key)
    }

    fn remove(&self, key: &str) -> Option<CacheObject> {
        self.cache.read().remove(key)
    }

    fn put(&self, key: &str, obj: &CacheObject) {
        let weight = obj.get_weight();
        if weight >= self.file_max_weight {
            self.remove(key);
            return;
        }
        debug!(target: LOG_TARGET, key, weight, "put cache to tinyufo");
        self.cache.read().put(key, obj.clone(), weight);
    }

    fn apply_meta(
        &self,
        key: &str,
        mut obj: CacheObject,
        meta: BinaryMeta,
    ) -> bool {
        obj.meta = meta;
        let weight = obj.get_weight();
        if weight >= self.file_max_weight || weight as usize > self.cache_max {
            self.remove(key);
            return false;
        }
        self.put(key, &obj);
        true
    }

    fn reset(&self) {
        *self.cache.write() =
            MemoryCache::new(CacheMode::Normal, self.cache_max);
    }

    fn retire(&self) {
        *self.cache.write() = MemoryCache::new(CacheMode::Normal, 1);
    }
}

/// A file-based cache implementation that combines disk storage with in-memory caching
/// using TinyUfo for hot data.
pub struct FileCache {
    /// Base directory path where cache files are stored
    pub directory: String,
    /// Counter for current number of concurrent read operations
    reading: AtomicU32,
    /// Maximum allowed concurrent read operations
    reading_max: u32,
    #[cfg(feature = "tracing")]
    /// Histogram metric for tracking cache read operation times
    read_time: Option<Box<Histogram>>,
    /// Counter for current number of concurrent write operations
    writing: Arc<AtomicU32>,
    /// Maximum allowed concurrent write operations
    writing_max: u32,
    #[cfg(feature = "tracing")]
    /// Histogram metric for tracking cache write operation times
    write_time: Option<Box<Histogram>>,
    /// Hot layer in front of the disk, `None` unless `cache_max` is set.
    /// The hot layer, behind a lock so that a namespace purge can replace
    /// it whole: its entries cannot be listed, and some of them have no
    /// file to find them by.
    cache: Option<HotCache>,
    /// The weight limit the hot layer is built with.
    cache_max: usize,
    /// Largest object (in pages) admitted to the hot layer.
    cache_file_max_weight: u16,
    /// Inactive duration when cache file will be removed regardless of their freshness.
    cache_inactive: Duration,
    /// Cache file path levels
    levels: Vec<u32>,
    /// Max total size of on-disk cache files in bytes; 0 means unlimited.
    max_size: u64,
    /// Approximate current on-disk usage (bytes). Maintained on put/remove/clear
    /// and initialised by a bounded directory walk at construction time. Only
    /// kept while `max_size` is set; without a budget nothing reads it.
    current_size: Arc<AtomicU64>,
    /// True when the startup bounded scan stopped before seeing every entry
    /// and a full post-fork background scan still needs to resync `current_size`.
    size_scan_pending: Arc<AtomicBool>,
    /// Set while a `put` is evicting for the budget. The others skip the
    /// walk and write, so a burst of writes over budget costs one directory
    /// walk, not one per write.
    evicting: Arc<AtomicBool>,
    /// Per-path single-flight slots coalescing concurrent cold disk reads.
    cold_reads: Arc<Mutex<AHashMap<PathBuf, Arc<ColdReadSlot>>>>,
    /// Striped locks serializing per-file disk/hot mutations.
    file_locks: Arc<FileLocks>,
    #[cfg(test)]
    cold_disk_reads: AtomicU64,
    #[cfg(test)]
    cold_read_gate: Mutex<Option<ColdReadGate>>,
    #[cfg(test)]
    update_meta_gate: Mutex<Option<SyncTestGate>>,
    /// When the file of an object was last marked as read, in seconds; by
    /// a hash of its key, see [`FileCache::touch`].
    touched: Box<[AtomicU64]>,
    /// Coalesced file paths waiting for their `atime` to be updated in batch.
    pending_touches: Arc<Mutex<Vec<PathBuf>>>,
    /// Whether an async touch-batch drainer task is currently active.
    touch_flushing: Arc<AtomicBool>,
}

/// Maximum number of entries visited synchronously during startup `FileCache::new`.
const INITIAL_SCAN_ENTRY_LIMIT: usize = 1024;

/// Batch threshold that triggers immediate touch flushing without waiting `TOUCH_FLUSH_DELAY`.
const TOUCH_BATCH_SIZE: usize = 64;
/// Delay before flushing a smaller batch of pending `atime` updates.
const TOUCH_FLUSH_DELAY: Duration = Duration::from_millis(50);
/// Hard cap on queued `atime` path updates when disk flushes stall.
const MAX_PENDING_TOUCHES: usize = 4096;

/// Staging buffer threshold (128 KiB) before dispatching streaming `.tmp` writes.
const STREAMING_STAGE_SIZE: usize = 128 * 1024;

/// The share of `max_size` an eviction frees, as its divisor: a tenth.
const EVICT_ROOM_DIVISOR: u64 = 10;

/// How often, at most, the file of an object is marked as read.
const TOUCH_INTERVAL: u32 = 60;
/// How soon an object may take a slot of the table below from another.
const TOUCH_TAKEOVER: u32 = 1;
/// The size of the table that keeps, for the objects last marked, which
/// one it was and when: half a megabyte, so that objects seldom share a
/// slot. Those that do take turns, see [`FileCache::touch`].
const TOUCH_SLOTS: usize = 65536;

/// `levels=1:2`: up to two levels, each 1 to 3 characters of the key. A
/// value outside that is an error rather than silently no levels, which
/// would put every file in one flat directory.
fn split_levels<'de, D>(deserializer: D) -> Result<Vec<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s: String = String::deserialize(deserializer)?;
    let s = s.trim();
    if s.is_empty() {
        return Ok(vec![]);
    }
    let invalid = || {
        serde::de::Error::custom(format!(
            "levels {s:?} is invalid, expected up to two numbers from 1 to 3 such as 1:2"
        ))
    };
    let levels = s
        .split(':')
        .map(|item| item.parse::<u32>().ok().filter(|v| (1..=3).contains(v)))
        .collect::<Option<Vec<u32>>>()
        .ok_or_else(invalid)?;
    if levels.len() > 2 {
        return Err(invalid());
    }
    Ok(levels)
}

/// File cache parameters
#[derive(Debug, PartialEq, Deserialize, Serialize, Default)]
pub(crate) struct FileCacheParams {
    /// Cache directory, resolved: `d`, `./d` and `d?inactive=1h` are one
    /// directory.
    #[serde(default)]
    pub(crate) directory: String,
    /// Inactive duration when cache file will be removed regardless of their freshness.
    #[serde(default)]
    #[serde(with = "pingap_util::duration_serde")]
    inactive: Option<Duration>,
    /// Max reading count
    reading_max: Option<u32>,
    /// Max writing count
    writing_max: Option<u32>,
    /// Hot layer size in pages; 0 disables it
    #[serde(default)]
    cache_max: usize,
    /// Largest object (in pages) admitted to the hot layer
    cache_file_max_weight: Option<usize>,
    // Cache file path levels
    #[serde(default)]
    #[serde(deserialize_with = "split_levels")]
    levels: Vec<u32>,
    /// Max total on-disk cache size (e.g. `max_size=10gb`). 0 / unset = unlimited.
    max_size: Option<ByteSize>,
}

impl std::str::FromStr for FileCacheParams {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        let (dir, query) = value.split_once('?').unwrap_or((value, ""));
        let mut params = if query.is_empty() {
            FileCacheParams::default()
        } else {
            serde_qs::from_str(query).map_err(|e| Error::Invalid {
                message: format!("file cache params {value} is invalid: {e}"),
            })?
        };
        params.directory = resolve_path(dir);
        Ok(params)
    }
}

impl TryFrom<&str> for FileCacheParams {
    type Error = Error;
    fn try_from(value: &str) -> Result<Self> {
        <Self as std::str::FromStr>::from_str(value)
    }
}

/// The home directory of the user this process runs as, see
/// `pingap_util::home_dir`: a home that is an empty path is none.
fn home_dir() -> Option<PathBuf> {
    std::env::home_dir().filter(|home| !home.as_os_str().is_empty())
}

/// Resolves a path string to its absolute form.
/// If the path starts with '~', it will be expanded to the user's home directory.
/// Returns an empty string if the input path is empty.
fn resolve_path(path_str: &str) -> String {
    if path_str.is_empty() {
        return String::new();
    }
    let path = if let Some(stripped) = path_str.strip_prefix("~/") {
        home_dir()
            .map(|home| home.join(stripped))
            .unwrap_or_else(|| PathBuf::from(path_str))
    } else {
        PathBuf::from(path_str)
    };

    path.absolutize().map_or_else(
        |_| path.to_string_lossy().into_owned(),
        |p| p.to_string_lossy().into_owned(),
    )
}

/// The namespace as a path component. It comes from the cache key's user
/// tag, which is a `&str`, so this only ever fails on a hand-made key.
#[inline]
fn namespace_str(namespace: &[u8]) -> &str {
    std::str::from_utf8(namespace).unwrap_or_default()
}

/// One file of a directory walk: what eviction and the inactive sweep need.
struct CacheFile {
    path: PathBuf,
    len: u64,
    accessed: SystemTime,
}

/// The length of a cache key: the hex form of a 128 bit hash.
const CACHE_KEY_LEN: usize = 32;

/// Whether `name` is the name of a cached object, which is its key as
/// pingora writes it: 32 hex digits in lower case. Nothing looser, so that
/// as little as possible of what else may be in the directory looks like
/// one; `test_cache_file_names` holds this against the keys pingora gives.
fn is_cache_key(name: &str) -> bool {
    name.len() == CACHE_KEY_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `name` is the temporary file of a write, `<key>.<pid>.<seq>.tmp`.
fn is_cache_tmp_file(name: &str) -> bool {
    let is_number =
        |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    name.strip_suffix(".tmp")
        .and_then(|rest| rest.rsplit_once('.'))
        .and_then(|(rest, seq)| Some((rest.rsplit_once('.')?, seq)))
        .is_some_and(|((key, pid), seq)| {
            is_cache_key(key) && is_number(pid) && is_number(seq)
        })
}

/// Lists the files under `dir` that the cache wrote: the objects, and their
/// temporaries unless `skip_tmp`. The directory is the operator's, and
/// anything else in it is not the cache's to count, evict or sweep - a
/// directory shared with other data used to lose every file that had not
/// been read for `inactive`.
///
/// `skip_tmp` leaves in-flight temporaries to the `put` that owns them; the
/// inactive sweep keeps them, since one older than the inactive window was
/// abandoned by a writer that died.
#[inline]
fn is_cache_file(entry: &walkdir::DirEntry, skip_tmp: bool) -> bool {
    if !entry.file_type().is_file() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    is_cache_key(&name) || (!skip_tmp && is_cache_tmp_file(&name))
}

fn walk_cache_files(dir: &Path, skip_tmp: bool) -> Vec<CacheFile> {
    WalkDir::new(dir)
        .into_iter()
        .filter_map(|item| item.ok())
        .filter(|item| is_cache_file(item, skip_tmp))
        .filter_map(|item| {
            let metadata = item.metadata().ok()?;
            let accessed =
                metadata.accessed().unwrap_or(SystemTime::UNIX_EPOCH);
            // Active streaming `.tmp` writes update mtime via `write()` without
            // advancing atime, so judge `.tmp` liveness by `max(atime, mtime)`.
            let activity =
                if item.file_name().to_str().is_some_and(is_cache_tmp_file) {
                    let modified =
                        metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    accessed.max(modified)
                } else {
                    accessed
                };
            Some(CacheFile {
                len: metadata.len(),
                accessed: activity,
                path: item.into_path(),
            })
        })
        .collect()
}

/// Distinguishes the temporary files of concurrent writes with `<key>.<pid>.<seq>.tmp`.
fn temp_path_for(file: &Path) -> PathBuf {
    file.with_file_name(format!(
        "{}.{}.{}.tmp",
        file.file_name()
            .map(|name| name.to_string_lossy())
            .unwrap_or_default(),
        std::process::id(),
        TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed),
    ))
}

/// Opens a new temporary file, creating missing parent directories only when
/// `File::create` reports `ErrorKind::NotFound`.
fn create_temp_file(tmp: &Path) -> std::io::Result<std::fs::File> {
    match std::fs::File::create(tmp) {
        Ok(file) => Ok(file),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) =
                tmp.parent().filter(|p| !p.as_os_str().is_empty())
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::File::create(tmp)
        },
        Err(e) => Err(e),
    }
}

/// Accounts `len` bytes leaving the disk. Saturating: the counter is an
/// estimate (files can be removed behind our back) and must never wrap
/// into a number that makes every write look over budget.
fn track_removed_atomic(current_size: &AtomicU64, len: u64) {
    if len == 0 {
        return;
    }
    current_size.update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
        cur.saturating_sub(len)
    });
}

/// Adjusts `current_size` by the exact signed size delta `new_len - old_len`.
fn track_written_delta_atomic(
    current_size: &AtomicU64,
    old_len: u64,
    new_len: u64,
) {
    if old_len == new_len {
        return;
    }
    if new_len >= old_len {
        current_size.fetch_add(new_len - old_len, Ordering::Relaxed);
    } else {
        let diff = old_len - new_len;
        current_size.update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            cur.saturating_sub(diff)
        });
    }
}

fn apply_touch_batch(files: &[PathBuf]) {
    if files.is_empty() {
        return;
    }
    let times = std::fs::FileTimes::new().set_accessed(SystemTime::now());
    for file in files {
        // Opened for writing, which Windows asks for before it lets
        // the times of a file be set. An object that is in memory
        // only has no file.
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .open(file)
            .and_then(|f| f.set_times(times));
    }
}

fn flush_pending_touches_sync(pending_touches: &Mutex<Vec<PathBuf>>) {
    let batch = {
        let mut guard = pending_touches.lock();
        if guard.is_empty() {
            return;
        }
        std::mem::take(&mut *guard)
    };
    apply_touch_batch(&batch);
}

fn rearm_touch_drainer(
    pending_touches: &Mutex<Vec<PathBuf>>,
    touch_flushing: &AtomicBool,
) -> bool {
    touch_flushing.store(false, Ordering::Release);
    std::sync::atomic::fence(Ordering::SeqCst);
    !pending_touches.lock().is_empty()
        && touch_flushing
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
}

async fn drain_pending_touches(
    pending_touches: Arc<Mutex<Vec<PathBuf>>>,
    touch_flushing: Arc<AtomicBool>,
) {
    loop {
        let len = pending_touches.lock().len();
        if len > 0 && len < TOUCH_BATCH_SIZE {
            tokio::time::sleep(TOUCH_FLUSH_DELAY).await;
        }
        while !pending_touches.lock().is_empty() {
            let pending = pending_touches.clone();
            let _ = tokio::task::spawn_blocking(move || {
                flush_pending_touches_sync(&pending);
            })
            .await;
        }
        if !rearm_touch_drainer(&pending_touches, &touch_flushing) {
            break;
        }
    }
}

/// Makes room for `need` more bytes under `max_size` by deleting the least
/// recently accessed files synchronously inside a blocking task.
/// Returns `(allowed, evicted_any)`.
fn evict_disk_space_sync(
    dir: &Path,
    max_size: u64,
    need: u64,
    current_size: &AtomicU64,
    evicting: &AtomicBool,
    pending_touches: &Mutex<Vec<PathBuf>>,
    file_locks: &FileLocks,
) -> (bool, bool) {
    if max_size == 0 {
        return (true, false);
    }
    if need > max_size {
        return (false, false);
    }
    let over =
        current_size.load(Ordering::Relaxed).saturating_add(need) > max_size;
    if !over {
        return (true, false);
    }
    // Another put is already evicting; let it finish the job.
    if evicting
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return (true, false);
    }
    defer!(evicting.store(false, Ordering::Release));

    flush_pending_touches_sync(pending_touches);
    let mut files = walk_cache_files(dir, true);
    // The counter is an estimate: two writes of one key, a file removed
    // by another process or by hand, and it is off, for good. With the
    // whole directory listed here anyway, it is set to what is there.
    let real_size: u64 = files.iter().map(|file| file.len).sum();
    current_size.store(real_size, Ordering::Relaxed);
    if real_size.saturating_add(need) <= max_size {
        return (true, false);
    }
    // Room for this object, and when that is less, for a tenth of the
    // budget. With no more freed than the one object needed the cache
    // was full again after it, and every write from then on walked the
    // whole directory to evict one file: forty milliseconds a write at
    // twenty thousand files.
    let room = need.max(max_size / EVICT_ROOM_DIVISOR);
    let keep = max_size.saturating_sub(room);
    let bytes_to_free = real_size.saturating_sub(keep);
    order_oldest_for_eviction(
        &mut files,
        bytes_to_free.saturating_add(bytes_to_free / 4),
    );
    let mut evicted = 0u64;
    let mut count = 0u32;
    let mut evicted_any = false;
    for file in files {
        if current_size.load(Ordering::Relaxed) <= keep {
            break;
        }
        let _guard = file_locks.lock(&file.path);
        let cur_len = std::fs::metadata(&file.path)
            .map(|m| m.len())
            .unwrap_or(file.len);
        match std::fs::remove_file(&file.path) {
            Ok(()) => {
                track_removed_atomic(current_size, cur_len);
                evicted += cur_len;
                count += 1;
                evicted_any = true;
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                track_removed_atomic(current_size, file.len);
                evicted_any = true;
            },
            Err(e) => {
                warn!(
                    target: LOG_TARGET,
                    error = %e,
                    file = %file.path.display(),
                    "evict cache file fail"
                );
            },
        }
    }
    debug!(
        target: LOG_TARGET,
        count,
        evicted,
        current_size = current_size.load(Ordering::Relaxed),
        max_size,
        "evict cache files for max_size budget"
    );
    (true, evicted_any)
}

fn remove_tracked_sync(
    path: &Path,
    key: &str,
    current_size: &AtomicU64,
    file_locks: &FileLocks,
    hot_cache: Option<&HotCache>,
) -> std::io::Result<(bool, bool)> {
    let _guard = file_locks.lock(path);
    let had_hot = hot_cache.is_some_and(|hot| hot.remove(key).is_some());
    let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let removed_disk = match std::fs::remove_file(path) {
        Ok(()) => {
            track_removed_atomic(current_size, len);
            true
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    Ok((had_hot, removed_disk))
}

fn validate_meta_lengths(meta: &BinaryMeta) -> Result<(u32, u32)> {
    let meta0_len =
        u32::try_from(meta.0.len()).map_err(|_| Error::Invalid {
            message: "meta0 exceeds u32::MAX".to_string(),
        })?;
    let meta1_len =
        u32::try_from(meta.1.len()).map_err(|_| Error::Invalid {
            message: "meta1 exceeds u32::MAX".to_string(),
        })?;
    Ok((meta0_len, meta1_len))
}

#[inline]
fn encode_cache_header(
    meta0_len: u32,
    meta1_len: u32,
) -> [u8; META_SIZE_LENGTH] {
    let mut header = [0u8; META_SIZE_LENGTH];
    header[..4].copy_from_slice(&meta0_len.to_be_bytes());
    header[4..].copy_from_slice(&meta1_len.to_be_bytes());
    header
}

fn write_cache_header_and_meta(
    writer: &mut impl std::io::Write,
    meta: &BinaryMeta,
    meta0_len: u32,
    meta1_len: u32,
) -> std::io::Result<()> {
    let header = encode_cache_header(meta0_len, meta1_len);
    writer.write_all(&header)?;
    writer.write_all(&meta.0)?;
    writer.write_all(&meta.1)
}

struct PutFileParams<'a> {
    dir: &'a Path,
    file: &'a Path,
    key: &'a str,
    data: &'a CacheObject,
    meta0_len: u32,
    meta1_len: u32,
    new_len: u64,
    max_size: u64,
    current_size: &'a AtomicU64,
    evicting: &'a AtomicBool,
    pending_touches: &'a Mutex<Vec<PathBuf>>,
    file_locks: &'a FileLocks,
    hot_cache: Option<&'a HotCache>,
}

fn put_file_sync(params: PutFileParams<'_>) -> Result<bool> {
    use std::io::{BufWriter, Write};
    let PutFileParams {
        dir,
        file,
        key,
        data,
        meta0_len,
        meta1_len,
        new_len,
        max_size,
        current_size,
        evicting,
        pending_touches,
        file_locks,
        hot_cache,
    } = params;
    let has_budget = max_size > 0;
    if has_budget {
        if new_len > max_size {
            let _ = remove_tracked_sync(
                file,
                key,
                current_size,
                file_locks,
                hot_cache,
            );
            return Ok(false);
        }
        let old_len = std::fs::metadata(file).map(|m| m.len()).unwrap_or(0);
        let need = new_len.saturating_sub(old_len);
        let (allowed, _) = evict_disk_space_sync(
            dir,
            max_size,
            need,
            current_size,
            evicting,
            pending_touches,
            file_locks,
        );
        if !allowed {
            let _ = remove_tracked_sync(
                file,
                key,
                current_size,
                file_locks,
                hot_cache,
            );
            return Ok(false);
        }
    }

    // Write to a temporary file and rename it over the final path. Writing
    // the final path directly is not atomic: a concurrent `get` could read
    // a half written file, and a crash or a full disk would leave one
    // behind permanently. The rename also means a reader only ever sees
    // either the old complete object or the new complete object.
    //
    // The suffix carries the pid because two instances share the cache
    // directory during a zero-downtime upgrade, and a per-process counter
    // keeps concurrent writes of the same key inside one process apart.
    let tmp = temp_path_for(file);
    let write_result = (|| -> std::io::Result<()> {
        let dst = create_temp_file(&tmp)?;
        let mut writer = BufWriter::new(dst);
        write_cache_header_and_meta(
            &mut writer,
            &data.meta,
            meta0_len,
            meta1_len,
        )?;
        writer.write_all(&data.body)?;
        writer.flush()?;
        drop(writer);
        let _guard = file_locks.lock(file);
        let old_len = std::fs::metadata(file).map(|m| m.len()).unwrap_or(0);
        std::fs::rename(&tmp, file)?;
        track_written_delta_atomic(current_size, old_len, new_len);
        if let Some(hot) = hot_cache {
            hot.put(key, data);
        }
        Ok(())
    })();
    if let Err(e) = write_result {
        // Never leave the temporary file behind: nothing else knows about
        // it, so nothing else would ever clean it up.
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::Io { source: e });
    }
    Ok(true)
}

enum DiskUpdateMetaOutcome {
    Updated,
    NotFound,
    Corrupt,
}

struct UpdateMetaParams<'a> {
    file: &'a Path,
    key: &'a str,
    meta: &'a BinaryMeta,
    new_meta0_len: u32,
    new_meta1_len: u32,
    current_size: &'a AtomicU64,
    file_locks: &'a FileLocks,
    hot_cache: Option<&'a HotCache>,
    #[cfg(test)]
    test_gate: Option<&'a SyncTestGate>,
}

fn remove_corrupt_in_update(
    file: &Path,
    key: &str,
    src_identity: FileIdentity,
    old_len: u64,
    current_size: &AtomicU64,
    file_locks: &FileLocks,
    hot_cache: Option<&HotCache>,
) -> DiskUpdateMetaOutcome {
    let _guard = file_locks.lock(file);
    let matches_src = std::fs::metadata(file).is_ok_and(|cur_meta| {
        FileIdentity::from_metadata(&cur_meta) == src_identity
    });
    if matches_src {
        if std::fs::remove_file(file).is_ok() {
            track_removed_atomic(current_size, old_len);
        }
        if let Some(hot) = hot_cache {
            hot.remove(key);
        }
        DiskUpdateMetaOutcome::Corrupt
    } else {
        if let Some(hot) = hot_cache {
            hot.remove(key);
        }
        DiskUpdateMetaOutcome::NotFound
    }
}

fn update_meta_file_sync(
    params: UpdateMetaParams<'_>,
) -> Result<DiskUpdateMetaOutcome> {
    use std::io::{BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
    let UpdateMetaParams {
        file,
        key,
        meta,
        new_meta0_len,
        new_meta1_len,
        current_size,
        file_locks,
        hot_cache,
        #[cfg(test)]
        test_gate,
    } = params;
    let mut src = match std::fs::File::open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let _guard = file_locks.lock(file);
            if let Some(hot) = hot_cache {
                hot.remove(key);
            }
            return Ok(DiskUpdateMetaOutcome::NotFound);
        },
        Err(e) => return Err(Error::Io { source: e }),
    };
    let src_meta = src.metadata().map_err(|e| Error::Io { source: e })?;
    let old_len = src_meta.len();
    let src_identity = FileIdentity::from_metadata(&src_meta);
    let mut header = [0u8; 8];
    match src.read_exact(&mut header) {
        Ok(()) => {},
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
            drop(src);
            return Ok(remove_corrupt_in_update(
                file,
                key,
                src_identity,
                old_len,
                current_size,
                file_locks,
                hot_cache,
            ));
        },
        Err(e) => return Err(Error::Io { source: e }),
    }
    // `CacheObject` stores big-endian `u32` metadata lengths.
    let old_meta0_len =
        u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as u64;
    let old_meta1_len =
        u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as u64;
    let body_offset = 8u64
        .saturating_add(old_meta0_len)
        .saturating_add(old_meta1_len);
    if old_len < body_offset {
        drop(src);
        return Ok(remove_corrupt_in_update(
            file,
            key,
            src_identity,
            old_len,
            current_size,
            file_locks,
            hot_cache,
        ));
    }
    src.seek(SeekFrom::Start(body_offset))
        .map_err(|e| Error::Io { source: e })?;

    let mut new_header = [0u8; 8];
    new_header[..4].copy_from_slice(&new_meta0_len.to_be_bytes());
    new_header[4..].copy_from_slice(&new_meta1_len.to_be_bytes());

    let tmp = temp_path_for(file);
    let write_result = (|| -> std::io::Result<u64> {
        let dst = create_temp_file(&tmp)?;
        let mut writer = BufWriter::new(dst);
        writer.write_all(&new_header)?;
        writer.write_all(&meta.0)?;
        writer.write_all(&meta.1)?;
        let copied = std::io::copy(&mut src, &mut writer)?;
        writer.flush()?;
        drop(writer);
        Ok(copied)
    })();
    let copied = match write_result {
        Ok(copied) => copied,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::Io { source: e });
        },
    };

    #[cfg(test)]
    if let Some(gate) = test_gate {
        gate.pause();
    }

    let _guard = file_locks.lock(file);
    let matches_src = match std::fs::metadata(file) {
        Ok(cur_meta) => FileIdentity::from_metadata(&cur_meta) == src_identity,
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => {
            drop(src);
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::Io { source: e });
        },
    };
    if !matches_src {
        drop(src);
        let _ = std::fs::remove_file(&tmp);
        if let Some(hot) = hot_cache {
            hot.remove(key);
        }
        return Ok(DiskUpdateMetaOutcome::NotFound);
    }
    drop(src);
    if let Err(e) = std::fs::rename(&tmp, file) {
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::Io { source: e });
    }
    let new_len = 8u64
        .saturating_add(new_meta0_len as u64)
        .saturating_add(new_meta1_len as u64)
        .saturating_add(copied);
    track_written_delta_atomic(current_size, old_len, new_len);
    if let Some(hot) = hot_cache
        && let Some(obj) = hot.get(key)
    {
        hot.apply_meta(key, obj, meta.clone());
    }
    Ok(DiskUpdateMetaOutcome::Updated)
}

fn remove_corrupt_cache_file(
    file: &Path,
    key: &str,
    src_identity: FileIdentity,
    current_size: &AtomicU64,
    len: u64,
    file_locks: &FileLocks,
    reason: &str,
) {
    let _guard = file_locks.lock(file);
    let matches_src = std::fs::metadata(file).is_ok_and(|cur_meta| {
        FileIdentity::from_metadata(&cur_meta) == src_identity
    });
    if !matches_src {
        return;
    }
    warn!(
        target: LOG_TARGET,
        key,
        reason,
        "remove corrupt cache file"
    );
    if std::fs::remove_file(file).is_ok() {
        track_removed_atomic(current_size, len);
    }
}

enum ColdHitInspect {
    Miss,
    Memory {
        obj: CacheObject,
        fits_hot: bool,
    },
    Disk {
        meta: BinaryMeta,
        body_offset: u64,
        body_len: usize,
        file: Option<Arc<std::fs::File>>,
    },
}

fn read_exact_checked(
    src: &mut std::fs::File,
    buf: &mut [u8],
    reason: &'static str,
) -> std::io::Result<std::result::Result<(), &'static str>> {
    use std::io::{ErrorKind, Read};
    match src.read_exact(buf) {
        Ok(()) => Ok(Ok(())),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(Err(reason)),
        Err(e) => Err(e),
    }
}

type InspectPayload = ((Bytes, Bytes), Option<Bytes>);

fn read_inspect_payload_sync(
    src: &mut std::fs::File,
    meta0_len: usize,
    meta1_len: usize,
    body_len: Option<usize>,
) -> std::io::Result<std::result::Result<InspectPayload, &'static str>> {
    let mut meta0 = vec![0u8; meta0_len];
    let mut meta1 = vec![0u8; meta1_len];
    if let Err(reason) = read_exact_checked(
        src,
        &mut meta0,
        "cache object truncated while reading metadata",
    )? {
        return Ok(Err(reason));
    }
    if let Err(reason) = read_exact_checked(
        src,
        &mut meta1,
        "cache object truncated while reading metadata",
    )? {
        return Ok(Err(reason));
    }
    let body = if let Some(len) = body_len {
        let mut buf = vec![0u8; len];
        if let Err(reason) = read_exact_checked(
            src,
            &mut buf,
            "cache object truncated while reading body",
        )? {
            return Ok(Err(reason));
        }
        Some(Bytes::from(buf))
    } else {
        None
    };
    Ok(Ok(((Bytes::from(meta0), Bytes::from(meta1)), body)))
}

fn read_cache_header_sync(
    src: &mut std::fs::File,
    file_len: u64,
) -> std::io::Result<std::result::Result<(usize, usize, u64), &'static str>> {
    use std::io::{ErrorKind, Read};
    let mut header = [0u8; 8];
    match src.read_exact(&mut header) {
        Ok(()) => {},
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
            return Ok(Err("cache object is truncated, shorter than header"));
        },
        Err(e) => return Err(e),
    }
    // `CacheObject` stores big-endian `u32` metadata lengths.
    let meta0_len =
        u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let meta1_len =
        u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let body_offset = 8u64
        .saturating_add(meta0_len as u64)
        .saturating_add(meta1_len as u64);
    if file_len < body_offset {
        return Ok(Err("cache object is truncated before metadata end"));
    }
    let (Ok(meta0_len), Ok(meta1_len)) =
        (usize::try_from(meta0_len), usize::try_from(meta1_len))
    else {
        return Ok(Err("cache metadata size exceeds usize"));
    };
    Ok(Ok((meta0_len, meta1_len, body_offset)))
}

fn inspect_cache_file_sync(
    file: &Path,
    key: &str,
    current_size: &AtomicU64,
    file_locks: &FileLocks,
    has_hot: bool,
    hot_max_weight: u16,
    hot_cache_max: usize,
) -> std::io::Result<ColdHitInspect> {
    use std::io::ErrorKind;
    let mut src = match std::fs::File::open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(ColdHitInspect::Miss);
        },
        Err(e) => return Err(e),
    };
    let src_meta = src.metadata()?;
    let file_len = src_meta.len();
    let src_identity = FileIdentity::from_metadata(&src_meta);
    let (meta0_len, meta1_len, body_offset) =
        match read_cache_header_sync(&mut src, file_len)? {
            Ok(parsed) => parsed,
            Err(reason) => {
                drop(src);
                remove_corrupt_cache_file(
                    file,
                    key,
                    src_identity,
                    current_size,
                    file_len,
                    file_locks,
                    reason,
                );
                return Ok(ColdHitInspect::Miss);
            },
        };
    let body_len_u64 = file_len - body_offset;
    let Ok(body_len) = usize::try_from(body_len_u64) else {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "cached body length exceeds usize::MAX",
        ));
    };
    let fits_hot = has_hot
        && usize::try_from(file_len - 8).is_ok_and(|payload_len| {
            let weight = super::http_cache::payload_weight(payload_len);
            weight < hot_max_weight && (weight as usize) <= hot_cache_max
        });

    let read_body =
        fits_hot || body_len_u64 <= super::http_cache::HIT_CHUNK_SIZE as u64;
    let payload = match read_inspect_payload_sync(
        &mut src,
        meta0_len,
        meta1_len,
        read_body.then_some(body_len),
    )? {
        Ok(payload) => payload,
        Err(reason) => {
            drop(src);
            remove_corrupt_cache_file(
                file,
                key,
                src_identity,
                current_size,
                file_len,
                file_locks,
                reason,
            );
            return Ok(ColdHitInspect::Miss);
        },
    };
    match payload {
        (meta, Some(body)) => Ok(ColdHitInspect::Memory {
            obj: CacheObject { meta, body },
            fits_hot,
        }),
        (meta, None) => Ok(ColdHitInspect::Disk {
            meta,
            body_offset,
            body_len,
            #[cfg(unix)]
            file: Some(Arc::new(src)),
            #[cfg(not(unix))]
            file: None,
        }),
    }
}

fn inspect_meta_only_sync(
    file: &Path,
) -> std::io::Result<Option<(BinaryMeta, usize)>> {
    use std::io::ErrorKind;
    let mut src = match std::fs::File::open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let file_len = src.metadata()?.len();
    let Ok((meta0_len, meta1_len, body_offset)) =
        read_cache_header_sync(&mut src, file_len)?
    else {
        return Ok(None);
    };
    let body_len = usize::try_from(file_len.saturating_sub(body_offset))
        .unwrap_or(usize::MAX);
    match read_inspect_payload_sync(&mut src, meta0_len, meta1_len, None)? {
        Ok((meta, _)) => Ok(Some((meta, body_len))),
        Err(_) => Ok(None),
    }
}

fn read_cache_file_sync(
    file: &Path,
    key: &str,
    current_size: &AtomicU64,
    file_locks: &FileLocks,
) -> std::io::Result<Option<CacheObject>> {
    use std::io::{ErrorKind, Read};
    let mut src = match std::fs::File::open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let src_meta = src.metadata()?;
    let src_identity = FileIdentity::from_metadata(&src_meta);
    let mut buf = Vec::with_capacity(src_meta.len() as usize);
    src.read_to_end(&mut buf)?;
    drop(src);
    let len = buf.len() as u64;
    match CacheObject::try_from(Bytes::from(buf)) {
        Ok(obj) => Ok(Some(obj)),
        // A truncated file (crash or full disk mid write) is a miss,
        // not an error: an error would surface as a 5xx on every hit of
        // this key while the file kept lying on disk. Remove it so the
        // next request re-fetches and rewrites it.
        Err(e) => {
            let reason = e.to_string();
            remove_corrupt_cache_file(
                file,
                key,
                src_identity,
                current_size,
                len,
                file_locks,
                &reason,
            );
            Ok(None)
        },
    }
}

struct ClearFilesResult {
    success: i32,
    fail: i32,
    removed_bytes: u64,
    hot_keys: Vec<String>,
}

fn clear_files_sync(
    dir: &Path,
    access_before: SystemTime,
    pending_touches: &Mutex<Vec<PathBuf>>,
    file_locks: &FileLocks,
    hot_cache: Option<&HotCache>,
) -> ClearFilesResult {
    flush_pending_touches_sync(pending_touches);
    let mut success = 0;
    let mut fail = 0;
    let mut removed_bytes = 0u64;
    let mut hot_keys = Vec::new();
    for file in walk_cache_files(dir, false)
        .into_iter()
        .filter(|f| f.accessed <= access_before)
    {
        let _guard = file_locks.lock(&file.path);
        let cur_len = std::fs::metadata(&file.path)
            .map(|m| m.len())
            .unwrap_or(file.len);
        let removed = match std::fs::remove_file(&file.path) {
            Ok(()) => {
                removed_bytes = removed_bytes.saturating_add(cur_len);
                debug!(
                    target: LOG_TARGET,
                    file = %file.path.display(),
                    "remove cache file success"
                );
                success += 1;
                true
            },
            // Removed by a purge or an eviction in the meantime.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                fail += 1;
                error!(
                    target: LOG_TARGET,
                    error = %e,
                    file = %file.path.display(),
                    "remove cache file fail"
                );
                false
            },
        };
        // Evict only the swept entry from the hot layer; unlike
        // `purge_namespace`, `clear` must leave active hot entries intact.
        if removed
            && let Some(name) = file.path.file_name().and_then(|n| n.to_str())
            && is_cache_key(name)
        {
            if let Some(hot) = hot_cache {
                hot.remove(name);
            }
            hot_keys.push(name.to_string());
        }
    }
    ClearFilesResult {
        success,
        fail,
        removed_bytes,
        hot_keys,
    }
}

async fn wait_cold_read_state(
    rx: &mut watch::Receiver<ColdReadState>,
) -> ColdReadState {
    loop {
        let state = rx.borrow_and_update().clone();
        if !matches!(state, ColdReadState::Pending) {
            return state;
        }
        if rx.changed().await.is_err() {
            return ColdReadState::Cancelled;
        }
    }
}

async fn wait_cold_read(
    rx: &mut watch::Receiver<ColdReadState>,
) -> Option<Result<Option<CacheObject>>> {
    match wait_cold_read_state(rx).await {
        ColdReadState::Hit(obj) => Some(Ok(Some(obj))),
        ColdReadState::Miss => Some(Ok(None)),
        ColdReadState::IoError(kind, msg) => Some(Err(Error::Io {
            source: std::io::Error::new(kind, msg),
        })),
        ColdReadState::Disk { .. }
        | ColdReadState::Cancelled
        | ColdReadState::Pending => None,
    }
}

async fn wait_cold_read_hit(
    rx: &mut watch::Receiver<ColdReadState>,
    file_path: &Path,
) -> Option<Result<Option<(BinaryMeta, HitBody)>>> {
    match wait_cold_read_state(rx).await {
        ColdReadState::Hit(obj) => {
            Some(Ok(Some((obj.meta, HitBody::Memory(obj.body)))))
        },
        ColdReadState::Disk {
            meta,
            body_offset,
            body_len,
            file,
        } => Some(Ok(Some((
            meta,
            HitBody::Disk {
                path: file_path.to_path_buf(),
                body_offset,
                body_len,
                file,
            },
        )))),
        ColdReadState::Miss => Some(Ok(None)),
        ColdReadState::IoError(kind, msg) => Some(Err(Error::Io {
            source: std::io::Error::new(kind, msg),
        })),
        ColdReadState::Cancelled | ColdReadState::Pending => None,
    }
}

/// Sum of cache file sizes under `directory` (skips missing paths), stopping
/// once visited `WalkDir` entries exceed `max_entries`. Returns `(sum, complete)`.
fn measure_dir_size_bounded(
    directory: &str,
    max_entries: usize,
) -> (u64, bool) {
    let mut total = 0u64;
    let mut visited = 0usize;
    for item in WalkDir::new(directory) {
        visited += 1;
        if visited > max_entries {
            return (total, false);
        }
        let Ok(entry) = item else {
            continue;
        };
        if !is_cache_file(&entry, false) {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            total = total.saturating_add(meta.len());
        }
    }
    (total, true)
}

/// Sum of file sizes under `directory` (skips missing paths).
fn measure_dir_size(directory: &str) -> u64 {
    measure_dir_size_bounded(directory, usize::MAX).0
}

/// Partitions and sorts only the oldest prefix of `files` needed to free at
/// least `bytes_to_free` bytes, avoiding an O(N log N) full sort of the entire
/// directory when evicting a small fraction (~10%) of a large file cache.
fn order_oldest_for_eviction(files: &mut [CacheFile], bytes_to_free: u64) {
    if files.len() <= 256 || bytes_to_free == 0 {
        files.sort_unstable_by_key(|file| file.accessed);
        return;
    }
    let window = (files.len() / 8).max(256);
    let mut ordered = 0usize;
    let mut covered_bytes = 0u64;
    while ordered < files.len() && covered_bytes < bytes_to_free {
        let remaining = &mut files[ordered..];
        let take = window.min(remaining.len());
        if take < remaining.len() {
            remaining.select_nth_unstable_by_key(take - 1, |f| f.accessed);
        }
        let chunk = &mut remaining[..take];
        chunk.sort_unstable_by_key(|f| f.accessed);
        covered_bytes = covered_bytes
            .saturating_add(chunk.iter().map(|f| f.len).sum::<u64>());
        ordered += take;
    }
}

/// Removes every directory under `dir` that is empty, deepest first, and
/// finally `dir` itself. Best effort: a concurrent write recreates what it
/// needs.
fn remove_empty_dirs(dir: &Path) {
    let mut dirs: Vec<PathBuf> = WalkDir::new(dir)
        .into_iter()
        .filter_map(|item| item.ok())
        .filter(|item| item.file_type().is_dir())
        .map(|item| item.into_path())
        .collect();
    dirs.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for dir in dirs {
        let _ = std::fs::remove_dir(&dir);
    }
}

impl FileCache {
    /// Create a file cache and use tinyufo for hotspot data caching
    pub fn new(dir: &str) -> Result<Self> {
        Self::new_with_scan_limit_inner(dir, INITIAL_SCAN_ENTRY_LIMIT)
    }

    #[cfg(test)]
    pub(crate) fn new_with_scan_limit(
        dir: &str,
        scan_limit: usize,
    ) -> Result<Self> {
        Self::new_with_scan_limit_inner(dir, scan_limit)
    }

    fn new_with_scan_limit_inner(dir: &str, scan_limit: usize) -> Result<Self> {
        let params = FileCacheParams::try_from(dir)?;

        let path = Path::new(&params.directory);
        // directory not exist, create it
        if !path.exists() {
            std::fs::create_dir_all(path)
                .map_err(|e| Error::Io { source: e })?;
        }
        let max_size = params.max_size.map(|s| s.as_u64()).unwrap_or(0);
        // Bounded startup walk keeps daemon boot fast on large cache dirs;
        // if truncated, the full resync runs post-fork in the background.
        let (current_size, scan_complete) =
            measure_dir_size_bounded(&params.directory, scan_limit);
        let size_scan_pending = Arc::new(AtomicBool::new(!scan_complete));
        info!(
            target: LOG_TARGET,
            dir = params.directory,
            levels = params
                .levels
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<String>>()
                .join(":"),
            reading_max = params.reading_max,
            writing_max = params.writing_max,
            cache_max = params.cache_max,
            cache_file_max_weight = params.cache_file_max_weight,
            max_size,
            current_size,
            scan_complete,
            "new file cache"
        );
        let max_pages = crate::max_safe_memory_pages();
        let cache_max = if params.cache_max > max_pages {
            warn!(
                target: LOG_TARGET,
                requested_pages = params.cache_max,
                capped_pages = max_pages,
                "file cache hot-layer cache_max exceeds safe available memory, capping"
            );
            max_pages
        } else {
            params.cache_max
        };
        let cache_file_max_weight = params
            .cache_file_max_weight
            .unwrap_or(1024 * 1024 / PAGE_SIZE)
            .min(u16::MAX as usize) as u16;
        let cache = (cache_max > 0).then(|| HotCache {
            cache: Arc::new(RwLock::new(MemoryCache::new(
                CacheMode::Normal,
                cache_max,
            ))),
            cache_max,
            file_max_weight: cache_file_max_weight,
        });

        Ok(FileCache {
            directory: params.directory,
            cache_file_max_weight,
            reading: AtomicU32::new(0),
            reading_max: params.reading_max.unwrap_or(10_000),
            #[cfg(feature = "tracing")]
            read_time: CACHE_READING_TIME.clone(),
            writing: Arc::new(AtomicU32::new(0)),
            writing_max: params.writing_max.unwrap_or(1_000),
            #[cfg(feature = "tracing")]
            write_time: CACHE_WRITING_TIME.clone(),
            cache,
            cache_max,
            cache_inactive: params
                .inactive
                .unwrap_or(Duration::from_secs(48 * 3600)),
            levels: params.levels,
            max_size,
            current_size: Arc::new(AtomicU64::new(current_size)),
            size_scan_pending,
            evicting: Arc::new(AtomicBool::new(false)),
            cold_reads: Arc::new(Mutex::new(AHashMap::new())),
            file_locks: Arc::new(FileLocks::new()),
            #[cfg(test)]
            cold_disk_reads: AtomicU64::new(0),
            #[cfg(test)]
            cold_read_gate: Mutex::new(None),
            #[cfg(test)]
            update_meta_gate: Mutex::new(None),
            touched: (0..TOUCH_SLOTS).map(|_| AtomicU64::new(0)).collect(),
            pending_touches: Arc::new(Mutex::new(Vec::new())),
            touch_flushing: Arc::new(AtomicBool::new(false)),
        })
    }

    fn maybe_schedule_full_size_scan(&self) {
        if !self.size_scan_pending.load(Ordering::Relaxed) {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if self
            .size_scan_pending
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let dir = self.directory.clone();
        let current_size = self.current_size.clone();
        let evicting = self.evicting.clone();
        tokio::task::spawn_blocking(move || {
            if evicting
                .compare_exchange(
                    false,
                    true,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return;
            }
            defer!(evicting.store(false, Ordering::Release));
            let real_size = measure_dir_size(&dir);
            current_size.store(real_size, Ordering::Relaxed);
            debug!(
                target: LOG_TARGET,
                directory = dir,
                real_size,
                "completed deferred full cache directory size scan"
            );
        });
    }

    /// Accounts `len` bytes leaving the disk.
    fn track_removed(&self, len: u64) {
        track_removed_atomic(&self.current_size, len);
    }

    /// Drops any in-flight cold-read slot for `file` so subsequent cold reads
    /// observe mutations and an in-flight reader skips `put_hot`.
    fn invalidate_cold_read(&self, file: &Path) {
        self.cold_reads.lock().remove(file);
    }

    fn acquire_cold_read_role(&self, file: &Path) -> ColdReadRole<'_> {
        let mut map = self.cold_reads.lock();
        if let Some(slot) = map.get(file) {
            return ColdReadRole::Follower(slot.tx.subscribe());
        }
        let (tx, _rx) = watch::channel(ColdReadState::Pending);
        let slot = Arc::new(ColdReadSlot { tx });
        map.insert(file.to_path_buf(), slot.clone());
        ColdReadRole::Leader(ColdReadGuard {
            cold_reads: &self.cold_reads,
            file: file.to_path_buf(),
            slot,
            published: false,
        })
    }

    #[cfg(test)]
    fn install_cold_read_gate(
        &self,
    ) -> (watch::Receiver<bool>, watch::Sender<bool>) {
        let (entered_tx, entered_rx) = watch::channel(false);
        let (release_tx, release_rx) = watch::channel(false);
        *self.cold_read_gate.lock() = Some(ColdReadGate {
            entered_tx,
            release_rx,
        });
        (entered_rx, release_tx)
    }

    #[cfg(test)]
    fn install_update_meta_gate(&self) -> SyncTestGate {
        let gate = SyncTestGate::new();
        *self.update_meta_gate.lock() = Some(gate.clone());
        gate
    }

    #[cfg(test)]
    fn cold_read_receiver_count(&self, file: &Path) -> usize {
        self.cold_reads
            .lock()
            .get(file)
            .map_or(0, |slot| slot.tx.receiver_count())
    }

    async fn run_cold_read_leader(
        &self,
        key: &str,
        ns: &str,
        file: &Path,
        guard: ColdReadGuard<'_>,
    ) -> Result<Option<CacheObject>> {
        // Re-check hot layer once after winning leadership in case a concurrent
        // `put` or finished reader populated TinyUFO right before we inserted.
        if let Some(obj) = self.get_hot(key) {
            self.touch(key, ns);
            guard.publish(ColdReadState::Hit(obj.clone()));
            return Ok(Some(obj));
        }

        #[cfg(feature = "tracing")]
        let start = SystemTime::now();

        let count = self.reading.fetch_add(1, Ordering::Relaxed);
        defer!(self.reading.fetch_sub(1, Ordering::Relaxed););
        // Over quota: degrade to a miss (origin fetch) rather than 5xx.
        if self.reading_max > 0 && count >= self.reading_max {
            debug!(
                target: LOG_TARGET,
                key,
                max = self.reading_max,
                "file cache read over quota, treat as miss"
            );
            guard.publish(ColdReadState::Miss);
            return Ok(None);
        }

        #[cfg(test)]
        self.cold_disk_reads.fetch_add(1, Ordering::Relaxed);

        #[cfg(test)]
        let gate = self.cold_read_gate.lock().take();
        #[cfg(test)]
        if let Some(mut gate) = gate {
            let _ = gate.entered_tx.send(true);
            while !*gate.release_rx.borrow_and_update() {
                if gate.release_rx.changed().await.is_err() {
                    break;
                }
            }
        }

        let file_path = file.to_path_buf();
        let current_size = self.current_size.clone();
        let file_locks = self.file_locks.clone();
        let key_owned = key.to_string();
        let read_outcome = tokio::task::spawn_blocking(move || {
            read_cache_file_sync(
                &file_path,
                &key_owned,
                &current_size,
                &file_locks,
            )
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("file cache read task failed: {e}"),
        })?;
        #[cfg(feature = "tracing")]
        if let Some(read_time) = &self.read_time {
            read_time.observe(elapsed_second(start));
        }

        let obj = match read_outcome {
            Ok(obj) => obj,
            Err(e) => {
                guard.publish(ColdReadState::IoError(e.kind(), e.to_string()));
                return Err(Error::Io { source: e });
            },
        };

        if let Some(obj) = &obj {
            if guard.is_current() {
                self.put_hot(key, obj);
            }
            self.touch(key, ns);
            guard.publish(ColdReadState::Hit(obj.clone()));
        } else {
            guard.publish(ColdReadState::Miss);
        }

        debug!(
            target: LOG_TARGET,
            key,
            namespace = ns,
            "get cache from file"
        );
        Ok(obj)
    }

    async fn run_cold_read_hit_leader(
        &self,
        key: &str,
        ns: &str,
        file: &Path,
        guard: ColdReadGuard<'_>,
    ) -> Result<Option<(BinaryMeta, HitBody)>> {
        if let Some(obj) = self.get_hot(key) {
            self.touch(key, ns);
            guard.publish(ColdReadState::Hit(obj.clone()));
            return Ok(Some((obj.meta, HitBody::Memory(obj.body))));
        }

        #[cfg(feature = "tracing")]
        let start = SystemTime::now();

        let count = self.reading.fetch_add(1, Ordering::Relaxed);
        defer!(self.reading.fetch_sub(1, Ordering::Relaxed););
        if self.reading_max > 0 && count >= self.reading_max {
            debug!(
                target: LOG_TARGET,
                key,
                max = self.reading_max,
                "file cache read over quota, treat as miss"
            );
            guard.publish(ColdReadState::Miss);
            return Ok(None);
        }

        #[cfg(test)]
        self.cold_disk_reads.fetch_add(1, Ordering::Relaxed);

        #[cfg(test)]
        let gate = self.cold_read_gate.lock().take();
        #[cfg(test)]
        if let Some(mut gate) = gate {
            let _ = gate.entered_tx.send(true);
            while !*gate.release_rx.borrow_and_update() {
                if gate.release_rx.changed().await.is_err() {
                    break;
                }
            }
        }

        let file_path = file.to_path_buf();
        let current_size = self.current_size.clone();
        let file_locks = self.file_locks.clone();
        let key_owned = key.to_string();
        let has_hot = self.cache.is_some();
        let hot_max_weight = self.cache_file_max_weight;
        let hot_cache_max = self.cache_max;
        let inspect = tokio::task::spawn_blocking(move || {
            inspect_cache_file_sync(
                &file_path,
                &key_owned,
                &current_size,
                &file_locks,
                has_hot,
                hot_max_weight,
                hot_cache_max,
            )
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("file cache lookup_hit task failed: {e}"),
        })?;
        #[cfg(feature = "tracing")]
        if let Some(read_time) = &self.read_time {
            read_time.observe(elapsed_second(start));
        }

        let inspect = match inspect {
            Ok(inspect) => inspect,
            Err(e) => {
                guard.publish(ColdReadState::IoError(e.kind(), e.to_string()));
                return Err(Error::Io { source: e });
            },
        };

        match inspect {
            ColdHitInspect::Miss => {
                guard.publish(ColdReadState::Miss);
                Ok(None)
            },
            ColdHitInspect::Memory { obj, fits_hot } => {
                if fits_hot && guard.is_current() {
                    self.put_hot(key, &obj);
                }
                self.touch(key, ns);
                guard.publish(ColdReadState::Hit(obj.clone()));
                Ok(Some((obj.meta, HitBody::Memory(obj.body))))
            },
            ColdHitInspect::Disk {
                meta,
                body_offset,
                body_len,
                file: file_handle,
            } => {
                self.touch(key, ns);
                guard.publish(ColdReadState::Disk {
                    meta: meta.clone(),
                    body_offset,
                    body_len,
                    file: file_handle.clone(),
                });
                debug!(
                    target: LOG_TARGET,
                    key,
                    namespace = ns,
                    body_offset,
                    body_len,
                    "lookup disk cache hit"
                );
                Ok(Some((
                    meta,
                    HitBody::Disk {
                        path: file.to_path_buf(),
                        body_offset,
                        body_len,
                        file: file_handle,
                    },
                )))
            },
        }
    }

    /// Marks the file of `key` as read now, when that has not been done
    /// within the last minute.
    ///
    /// The sweep of inactive files and the eviction for `max_size` go by
    /// the time a file was last read, and used to leave the keeping of it
    /// to the file system. That knows nothing of an object served from the
    /// hot layer: the more an object was asked for, the older its file
    /// looked, and it was the first to be evicted and gone after
    /// `inactive` however often it was served. On a file system mounted
    /// `noatime` no read was ever recorded, and `inactive` counted from
    /// the write.
    fn touch(&self, key: &str, namespace: &str) {
        let hash = key.bytes().fold(0u64, |hash, byte| {
            hash.wrapping_mul(31).wrapping_add(byte as u64)
        });
        let slot = &self.touched[hash as usize % self.touched.len()];
        // A slot says who was marked last and when, in one word: the time
        // in the high half, the rest of the hash in the low one.
        let owner = (hash >> 16) as u32;
        let now = pingap_core::now_sec() as u32;
        let last = slot.load(Ordering::Relaxed);
        let (marked_at, marked) = ((last >> 32) as u32, last as u32);
        // Once a minute for the object that holds the slot. Another one
        // takes it over after a second: a slot shared by an object that
        // is asked for all the time and one that is asked for now and
        // then goes to the second whenever it comes, where one mark a
        // minute for the slot went to the first every time.
        let wait = if marked == owner {
            TOUCH_INTERVAL
        } else {
            TOUCH_TAKEOVER
        };
        let next = (now as u64) << 32 | owner as u64;
        if now.saturating_sub(marked_at) < wait
            || slot
                .compare_exchange(
                    last,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_err()
        {
            return;
        }
        let file = self.get_file_path(key, namespace);
        self.schedule_touch_flush(file);
    }

    fn schedule_touch_flush(&self, file: PathBuf) {
        {
            let mut pending = self.pending_touches.lock();
            if pending.len() >= MAX_PENDING_TOUCHES {
                return;
            }
            pending.push(file);
        }
        if self
            .touch_flushing
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(drain_pending_touches(
                self.pending_touches.clone(),
                self.touch_flushing.clone(),
            ));
        } else {
            loop {
                flush_pending_touches_sync(&self.pending_touches);
                if !rearm_touch_drainer(
                    &self.pending_touches,
                    &self.touch_flushing,
                ) {
                    break;
                }
            }
        }
    }

    #[inline]
    fn get_file_path(&self, key: &str, namespace: &str) -> PathBuf {
        cache_file_path(
            Path::new(&self.directory),
            &self.levels,
            key,
            namespace,
        )
    }

    fn get_hot(&self, key: &str) -> Option<CacheObject> {
        self.cache.as_ref()?.get(key)
    }

    fn remove_hot(&self, key: &str) {
        if let Some(cache) = &self.cache {
            cache.remove(key);
        }
    }

    /// Empties the hot layer by putting a new one in its place.
    fn reset_hot(&self) {
        if let Some(cache) = &self.cache {
            cache.reset();
        }
    }

    /// Puts an object read from or written to disk into the hot layer,
    /// unless it is too large for it.
    fn put_hot(&self, key: &str, obj: &CacheObject) {
        if let Some(cache) = &self.cache {
            cache.put(key, obj);
        }
    }
}

/// Returns the elapsed time in seconds (as f64) since the given SystemTime
#[cfg(feature = "tracing")]
#[inline]
fn elapsed_second(time: SystemTime) -> f64 {
    time.elapsed().unwrap_or_default().as_millis() as f64 / 1000.0
}

struct WritingCounterGuard<'a> {
    writing: &'a AtomicU32,
    active: bool,
}

impl<'a> WritingCounterGuard<'a> {
    fn acquire(writing: &'a AtomicU32, max: u32) -> Option<Self> {
        let prev = writing.fetch_add(1, Ordering::Relaxed);
        if max > 0 && prev >= max {
            writing.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(Self {
            writing,
            active: true,
        })
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for WritingCounterGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.writing.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

struct StreamingInitParams {
    dir: PathBuf,
    file: PathBuf,
    key: String,
    meta: BinaryMeta,
    meta0_len: u32,
    meta1_len: u32,
    header_len: u64,
    content_length: Option<u64>,
    max_size: u64,
    current_size: Arc<AtomicU64>,
    evicting: Arc<AtomicBool>,
    pending_touches: Arc<Mutex<Vec<PathBuf>>>,
    file_locks: Arc<FileLocks>,
    hot_cache: Option<HotCache>,
    cancelled: Arc<AtomicBool>,
}

fn init_streaming_file_sync(
    params: StreamingInitParams,
) -> Result<Option<(PathBuf, std::fs::File)>> {
    if params.max_size > 0 {
        let expected_len =
            params.content_length.map_or(params.header_len, |cl| {
                params.header_len.saturating_add(cl)
            });
        if expected_len > params.max_size {
            let _ = remove_tracked_sync(
                &params.file,
                &params.key,
                &params.current_size,
                &params.file_locks,
                params.hot_cache.as_ref(),
            );
            return Ok(None);
        }
        if params.content_length.is_some() {
            let old_len = std::fs::metadata(&params.file)
                .map(|m| m.len())
                .unwrap_or(0);
            let need = expected_len.saturating_sub(old_len);
            let (allowed, _) = evict_disk_space_sync(
                &params.dir,
                params.max_size,
                need,
                &params.current_size,
                &params.evicting,
                &params.pending_touches,
                &params.file_locks,
            );
            if !allowed {
                let _ = remove_tracked_sync(
                    &params.file,
                    &params.key,
                    &params.current_size,
                    &params.file_locks,
                    params.hot_cache.as_ref(),
                );
                return Ok(None);
            }
        }
    }
    let tmp = temp_path_for(&params.file);
    let write_result = (|| -> std::io::Result<std::fs::File> {
        let mut dst = create_temp_file(&tmp)?;
        write_cache_header_and_meta(
            &mut dst,
            &params.meta,
            params.meta0_len,
            params.meta1_len,
        )?;
        Ok(dst)
    })();
    match write_result {
        Ok(dst) => {
            if params.cancelled.load(Ordering::Acquire) {
                drop(dst);
                let _ = std::fs::remove_file(&tmp);
                return Ok(None);
            }
            Ok(Some((tmp, dst)))
        },
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(Error::Io { source: e })
        },
    }
}

fn write_chunks_sync(
    mut file: std::fs::File,
    first: Option<Bytes>,
    second: Option<Bytes>,
) -> std::io::Result<std::fs::File> {
    use std::io::Write;
    if let Some(chunk) = first {
        file.write_all(&chunk)?;
    }
    if let Some(chunk) = second {
        file.write_all(&chunk)?;
    }
    Ok(file)
}

struct StreamingFinishParams {
    dir: PathBuf,
    file: PathBuf,
    key: String,
    tmp_path: PathBuf,
    tmp_file: std::fs::File,
    tail: Bytes,
    new_len: u64,
    max_size: u64,
    current_size: Arc<AtomicU64>,
    evicting: Arc<AtomicBool>,
    pending_touches: Arc<Mutex<Vec<PathBuf>>>,
    file_locks: Arc<FileLocks>,
    hot_cache: Option<HotCache>,
}

fn finish_streaming_file_sync(params: StreamingFinishParams) -> Result<bool> {
    use std::io::Write;
    let StreamingFinishParams {
        dir,
        file,
        key,
        tmp_path,
        mut tmp_file,
        tail,
        new_len,
        max_size,
        current_size,
        evicting,
        pending_touches,
        file_locks,
        hot_cache,
    } = params;
    let finish_result = (|| -> std::io::Result<bool> {
        if !tail.is_empty() {
            tmp_file.write_all(&tail)?;
        }
        tmp_file.flush()?;
        let _ = tmp_file.set_times(
            std::fs::FileTimes::new().set_accessed(SystemTime::now()),
        );
        drop(tmp_file);

        let has_budget = max_size > 0;
        if has_budget && new_len > max_size {
            let _ = std::fs::remove_file(&tmp_path);
            let _ = remove_tracked_sync(
                &file,
                &key,
                &current_size,
                &file_locks,
                hot_cache.as_ref(),
            );
            return Ok(false);
        }
        if has_budget {
            let old_len =
                std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
            let need = new_len.saturating_sub(old_len);
            let (allowed, _) = evict_disk_space_sync(
                &dir,
                max_size,
                need,
                &current_size,
                &evicting,
                &pending_touches,
                &file_locks,
            );
            if !allowed {
                let _ = std::fs::remove_file(&tmp_path);
                let _ = remove_tracked_sync(
                    &file,
                    &key,
                    &current_size,
                    &file_locks,
                    hot_cache.as_ref(),
                );
                return Ok(false);
            }
        }
        let _guard = file_locks.lock(&file);
        let old_len = std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
        std::fs::rename(&tmp_path, &file)?;
        track_written_delta_atomic(&current_size, old_len, new_len);
        if let Some(hot) = &hot_cache {
            hot.remove(&key);
        }
        Ok(true)
    })();
    match finish_result {
        Ok(written) => Ok(written),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(Error::Io { source: e })
        },
    }
}

struct FileStreamingMissWriter {
    dir: PathBuf,
    file: PathBuf,
    key: String,
    tmp_path: Option<PathBuf>,
    tmp_file: Option<std::fs::File>,
    stage: BytesMut,
    header_len: u64,
    bytes_received: u64,
    max_size: u64,
    current_size: Arc<AtomicU64>,
    evicting: Arc<AtomicBool>,
    pending_touches: Arc<Mutex<Vec<PathBuf>>>,
    cold_reads: Arc<Mutex<AHashMap<PathBuf, Arc<ColdReadSlot>>>>,
    file_locks: Arc<FileLocks>,
    hot_cache: Option<HotCache>,
    writing: Arc<AtomicU32>,
    holding_writing: bool,
    aborted: bool,
    finished: bool,
    #[cfg(feature = "tracing")]
    write_time: Option<Box<Histogram>>,
    #[cfg(feature = "tracing")]
    start: SystemTime,
}

impl FileStreamingMissWriter {
    fn skipped(cache: &FileCache) -> Self {
        Self {
            dir: PathBuf::new(),
            file: PathBuf::new(),
            key: String::new(),
            tmp_path: None,
            tmp_file: None,
            stage: BytesMut::new(),
            header_len: 0,
            bytes_received: 0,
            max_size: 0,
            current_size: cache.current_size.clone(),
            evicting: cache.evicting.clone(),
            pending_touches: cache.pending_touches.clone(),
            cold_reads: cache.cold_reads.clone(),
            file_locks: cache.file_locks.clone(),
            hot_cache: None,
            writing: cache.writing.clone(),
            holding_writing: false,
            aborted: true,
            finished: true,
            #[cfg(feature = "tracing")]
            write_time: cache.write_time.clone(),
            #[cfg(feature = "tracing")]
            start: SystemTime::now(),
        }
    }

    fn release_writing(&mut self) {
        if self.holding_writing {
            self.holding_writing = false;
            self.writing.fetch_sub(1, Ordering::Relaxed);
        }
    }

    async fn abort_and_cleanup(&mut self, purge_existing: bool) {
        self.aborted = true;
        self.finished = true;
        self.stage.clear();
        self.release_writing();
        if purge_existing {
            self.cold_reads.lock().remove(&self.file);
        }
        let file = self.tmp_file.take();
        let tmp_path = self.tmp_path.take();
        let disk_file = purge_existing.then(|| self.file.clone());
        let key = purge_existing.then(|| self.key.clone());
        let current_size = self.current_size.clone();
        let file_locks = self.file_locks.clone();
        let hot_cache =
            purge_existing.then(|| self.hot_cache.clone()).flatten();
        if file.is_some() || tmp_path.is_some() || disk_file.is_some() {
            let _ = tokio::task::spawn_blocking(move || {
                drop(file);
                if let Some(path) = tmp_path {
                    let _ = std::fs::remove_file(&path);
                }
                if let (Some(disk_file), Some(key)) = (disk_file, key) {
                    let _ = remove_tracked_sync(
                        &disk_file,
                        &key,
                        &current_size,
                        &file_locks,
                        hot_cache.as_ref(),
                    );
                }
            })
            .await;
        }
        if purge_existing {
            self.cold_reads.lock().remove(&self.file);
        }
    }

    async fn flush_chunks(
        &mut self,
        first: Option<Bytes>,
        second: Option<Bytes>,
    ) -> Result<()> {
        let Some(file) = self.tmp_file.take() else {
            return Ok(());
        };
        let res = tokio::task::spawn_blocking(move || {
            write_chunks_sync(file, first, second)
        })
        .await;
        match res {
            Ok(Ok(file)) => {
                self.tmp_file = Some(file);
                Ok(())
            },
            Ok(Err(e)) => {
                self.abort_and_cleanup(false).await;
                Err(Error::Io { source: e })
            },
            Err(e) => {
                self.abort_and_cleanup(false).await;
                Err(Error::Invalid {
                    message: format!("file cache streaming write failed: {e}"),
                })
            },
        }
    }
}

impl Drop for FileStreamingMissWriter {
    fn drop(&mut self) {
        self.release_writing();
        if !self.finished
            && let Some(tmp_path) = self.tmp_path.take()
        {
            drop(self.tmp_file.take());
            let _ = std::fs::remove_file(&tmp_path);
        }
    }
}

#[async_trait]
impl StreamingMissWriter for FileStreamingMissWriter {
    async fn write_chunk(&mut self, data: Bytes) -> Result<()> {
        if self.aborted || data.is_empty() {
            return Ok(());
        }
        self.bytes_received =
            self.bytes_received.saturating_add(data.len() as u64);
        let new_total = self.header_len.saturating_add(self.bytes_received);
        if self.max_size > 0 && new_total > self.max_size {
            debug!(
                target: LOG_TARGET,
                key = self.key,
                size = new_total,
                max_size = self.max_size,
                "streaming cache object exceeds max_size, aborting disk write"
            );
            self.abort_and_cleanup(true).await;
            return Ok(());
        }
        if self.stage.len().saturating_add(data.len()) < STREAMING_STAGE_SIZE {
            self.stage.extend_from_slice(&data);
            return Ok(());
        }
        let staged =
            (!self.stage.is_empty()).then(|| self.stage.split().freeze());
        self.flush_chunks(staged, Some(data)).await
    }

    async fn finish(mut self: Box<Self>) -> Result<()> {
        if self.aborted {
            self.finished = true;
            self.release_writing();
            return Ok(());
        }
        let tail = self.stage.split().freeze();
        let (Some(tmp_path), Some(tmp_file)) =
            (self.tmp_path.clone(), self.tmp_file.take())
        else {
            self.finished = true;
            self.release_writing();
            return Ok(());
        };
        self.cold_reads.lock().remove(&self.file);
        let new_len = self.header_len.saturating_add(self.bytes_received);
        let params = StreamingFinishParams {
            dir: self.dir.clone(),
            file: self.file.clone(),
            key: self.key.clone(),
            tmp_path,
            tmp_file,
            tail,
            new_len,
            max_size: self.max_size,
            current_size: self.current_size.clone(),
            evicting: self.evicting.clone(),
            pending_touches: self.pending_touches.clone(),
            file_locks: self.file_locks.clone(),
            hot_cache: self.hot_cache.clone(),
        };
        let result = tokio::task::spawn_blocking(move || {
            finish_streaming_file_sync(params)
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("file cache streaming finish failed: {e}"),
        });
        self.tmp_path = None;
        self.finished = true;
        self.release_writing();
        let written = result??;
        #[cfg(feature = "tracing")]
        if let Some(write_time) = &self.write_time {
            write_time.observe(elapsed_second(self.start));
        }
        self.cold_reads.lock().remove(&self.file);
        if !written && let Some(hot) = &self.hot_cache {
            hot.remove(&self.key);
        }
        Ok(())
    }
}

fn cache_file_path(
    root: &Path,
    levels: &[u32],
    key: &str,
    namespace: &str,
) -> PathBuf {
    let mut path = root.to_path_buf();
    if !namespace.is_empty() {
        path.push(namespace);
    }
    if levels.is_empty() {
        path.push(key);
        return path;
    }
    let mut current_len = key.len().saturating_sub(1);
    for level in levels {
        let level = *level as usize;
        if current_len > level {
            path.push(&key[current_len - level..current_len]);
            current_len -= level;
        }
    }
    path.push(key);
    path
}

fn read_cache_meta_header_sync(
    file: &Path,
) -> Option<pingora::cache::CacheMeta> {
    use std::io::Read;
    let mut src = std::fs::File::open(file).ok()?;
    let file_len = src.metadata().ok()?.len();
    let (meta0_len, meta1_len, _) =
        match read_cache_header_sync(&mut src, file_len) {
            Ok(Ok(parsed)) => parsed,
            _ => return None,
        };
    let mut meta0 = vec![0u8; meta0_len];
    let mut meta1 = vec![0u8; meta1_len];
    src.read_exact(&mut meta0).ok()?;
    src.read_exact(&mut meta1).ok()?;
    pingora::cache::CacheMeta::deserialize(&meta0, &meta1).ok()
}

fn meta_matches_any_tag(
    meta: &pingora::cache::CacheMeta,
    wanted: &[String],
) -> bool {
    meta.headers()
        .get_all("cache-tag")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(|c: char| c == ',' || c.is_ascii_whitespace()))
        .filter(|t| !t.is_empty())
        .any(|tag| wanted.iter().any(|w| w == tag))
}

fn infer_file_namespace(
    root: &Path,
    levels: &[u32],
    file: &Path,
    key: &str,
    scope: Option<&str>,
) -> Option<String> {
    if let Some(ns) = scope {
        return (cache_file_path(root, levels, key, ns) == file)
            .then(|| ns.to_string());
    }
    let rel = file.strip_prefix(root).ok()?;
    let mut parts = Vec::with_capacity(levels.len() + 2);
    for comp in rel.components() {
        let std::path::Component::Normal(name) = comp else {
            return None;
        };
        parts.push(name.to_str()?);
    }
    if parts.len() == levels.len() + 1 {
        return (cache_file_path(root, levels, key, "") == file)
            .then(String::new);
    }
    if parts.len() == levels.len() + 2 {
        let ns = parts[0];
        return (cache_file_path(root, levels, key, ns) == file)
            .then(|| ns.to_string());
    }
    None
}

fn find_keys_by_tags_sync(
    root: &Path,
    levels: &[u32],
    namespace: Option<&str>,
    tags: &[String],
) -> Vec<(String, String)> {
    let walk_root = match namespace {
        Some(ns) if !ns.is_empty() => root.join(ns),
        _ => root.to_path_buf(),
    };
    if !walk_root.exists() {
        return Vec::new();
    }
    let walker = match namespace {
        Some("") => {
            let depth = levels.len() + 1;
            WalkDir::new(&walk_root).min_depth(depth).max_depth(depth)
        },
        _ => WalkDir::new(&walk_root),
    };
    let mut matches = Vec::new();
    for entry in walker.into_iter().filter_map(|item| item.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(key) = entry.file_name().to_str() else {
            continue;
        };
        if !is_cache_key(key) {
            continue;
        }
        let Some(ns) =
            infer_file_namespace(root, levels, entry.path(), key, namespace)
        else {
            continue;
        };
        if let Some(meta) = read_cache_meta_header_sync(entry.path())
            && meta_matches_any_tag(&meta, tags)
        {
            matches.push((key.to_string(), ns));
        }
    }
    matches
}

#[async_trait]
impl HttpCacheStorage for FileCache {
    /// Retrieves a cache object by key and namespace.
    ///
    /// First checks the in-memory TinyUfo cache, then falls back to file system if not found,
    /// coalescing concurrent cold disk reads for the same path.
    /// Enforces a maximum concurrent reading limit.
    ///
    /// # Returns
    /// * `Ok(Some(CacheObject))` - If cache entry is found and valid
    /// * `Ok(None)` - If entry doesn't exist, is invalid, or concurrent
    ///   reads are over quota (treated as a miss so the request falls back
    ///   to origin instead of 5xx)
    /// * `Err(Error::Io)` - On file system errors
    async fn get(
        &self,
        key: &str,
        namespace: &[u8],
    ) -> Result<Option<CacheObject>> {
        self.maybe_schedule_full_size_scan();
        let ns = namespace_str(namespace);
        // Early return if found in cache
        if let Some(obj) = self.get_hot(key) {
            debug!(
                target: LOG_TARGET,
                key, namespace, "get cache from tinyufo"
            );
            self.touch(key, ns);
            return Ok(Some(obj));
        }

        let file = self.get_file_path(key, ns);
        loop {
            match self.acquire_cold_read_role(&file) {
                ColdReadRole::Follower(mut rx) => {
                    match wait_cold_read(&mut rx).await {
                        Some(Ok(Some(obj))) => {
                            self.touch(key, ns);
                            debug!(
                                target: LOG_TARGET,
                                key,
                                namespace = ns,
                                "get cache from coalesced cold read"
                            );
                            return Ok(Some(obj));
                        },
                        Some(Ok(None)) => return Ok(None),
                        Some(Err(e)) => return Err(e),
                        None => continue,
                    }
                },
                ColdReadRole::Leader(guard) => {
                    return self
                        .run_cold_read_leader(key, ns, &file, guard)
                        .await;
                },
            }
        }
    }

    async fn lookup_hit(
        &self,
        key: &str,
        namespace: &[u8],
    ) -> Result<Option<(BinaryMeta, HitBody)>> {
        self.maybe_schedule_full_size_scan();
        let ns = namespace_str(namespace);
        if let Some(obj) = self.get_hot(key) {
            debug!(
                target: LOG_TARGET,
                key, namespace, "get cache from tinyufo"
            );
            self.touch(key, ns);
            return Ok(Some((obj.meta, HitBody::Memory(obj.body))));
        }

        let file = self.get_file_path(key, ns);
        loop {
            match self.acquire_cold_read_role(&file) {
                ColdReadRole::Follower(mut rx) => {
                    match wait_cold_read_hit(&mut rx, &file).await {
                        Some(Ok(Some(hit))) => {
                            self.touch(key, ns);
                            debug!(
                                target: LOG_TARGET,
                                key,
                                namespace = ns,
                                "lookup cache from coalesced cold read"
                            );
                            return Ok(Some(hit));
                        },
                        Some(Ok(None)) => return Ok(None),
                        Some(Err(e)) => return Err(e),
                        None => continue,
                    }
                },
                ColdReadRole::Leader(guard) => {
                    return self
                        .run_cold_read_hit_leader(key, ns, &file, guard)
                        .await;
                },
            }
        }
    }
    /// Stores a cache object both in TinyUfo cache and on disk.
    ///
    /// # Returns
    /// * `Ok(())` - On successful storage, or when concurrent writes are
    ///   over quota (disk write is skipped; memory layer may still hold it)
    /// * `Err(Error::Io)` - On file system errors
    async fn put(
        &self,
        key: &str,
        namespace: &[u8],
        data: CacheObject,
    ) -> Result<()> {
        self.maybe_schedule_full_size_scan();
        let ns = namespace_str(namespace);
        #[cfg(feature = "tracing")]
        let start = SystemTime::now();
        let (meta0_len, meta1_len) = validate_meta_lengths(&data.meta)?;
        let new_len = (META_SIZE_LENGTH as u64)
            .saturating_add(meta0_len as u64)
            .saturating_add(meta1_len as u64)
            .saturating_add(data.body.len() as u64);
        let file = self.get_file_path(key, ns);
        self.invalidate_cold_read(&file);
        // add writing count
        let count = self.writing.fetch_add(1, Ordering::Relaxed);
        defer!(self.writing.fetch_sub(1, Ordering::Relaxed););
        // Over quota: skip the disk write instead of failing the response.
        // Memory layer may still hold the entry.
        if self.writing_max > 0 && count >= self.writing_max {
            self.put_hot(key, &data);
            debug!(
                target: LOG_TARGET,
                key,
                max = self.writing_max,
                "file cache write over quota, skip disk put"
            );
            return Ok(());
        }
        let dir = PathBuf::from(&self.directory);
        let max_size = self.max_size;
        let current_size = self.current_size.clone();
        let evicting = self.evicting.clone();
        let pending_touches = self.pending_touches.clone();
        let file_locks = self.file_locks.clone();
        let hot_cache = self.cache.clone();
        let file_for_write = file.clone();
        let key_owned = key.to_string();
        let written = tokio::task::spawn_blocking(move || {
            put_file_sync(PutFileParams {
                dir: &dir,
                file: &file_for_write,
                key: &key_owned,
                data: &data,
                meta0_len,
                meta1_len,
                new_len,
                max_size,
                current_size: &current_size,
                evicting: &evicting,
                pending_touches: &pending_touches,
                file_locks: &file_locks,
                hot_cache: hot_cache.as_ref(),
            })
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("file cache put task failed: {e}"),
        })??;
        #[cfg(feature = "tracing")]
        if let Some(write_time) = &self.write_time {
            write_time.observe(elapsed_second(start));
        }
        self.invalidate_cold_read(&file);
        if !written {
            self.remove_hot(key);
            debug!(
                target: LOG_TARGET,
                key,
                size = new_len,
                max_size = self.max_size,
                "cache object is larger than max_size, skip disk put"
            );
            return Ok(());
        }
        debug!(
            target: LOG_TARGET,
            key,
            namespace = ns,
            "put cache to file"
        );
        Ok(())
    }

    fn max_hot_body_bytes(&self) -> Option<usize> {
        Some(if self.cache.is_some() {
            (self.cache_file_max_weight.saturating_sub(1) as usize)
                .min(self.cache_max)
                .saturating_mul(PAGE_SIZE)
                .min(super::http_cache::MAX_OBJECT_CACHE_SIZE.saturating_sub(1))
        } else {
            0
        })
    }

    async fn begin_streaming_put(
        &self,
        key: &str,
        namespace: &[u8],
        meta: BinaryMeta,
        content_length: Option<u64>,
    ) -> Result<Option<Box<dyn StreamingMissWriter>>> {
        self.maybe_schedule_full_size_scan();
        let (meta0_len, meta1_len) = validate_meta_lengths(&meta)?;
        let header_len = (META_SIZE_LENGTH as u64)
            .saturating_add(meta0_len as u64)
            .saturating_add(meta1_len as u64);

        let Some(mut writing_guard) =
            WritingCounterGuard::acquire(&self.writing, self.writing_max)
        else {
            debug!(
                target: LOG_TARGET,
                key,
                max = self.writing_max,
                "file cache streaming write over quota, skip disk put"
            );
            return Ok(Some(Box::new(FileStreamingMissWriter::skipped(self))));
        };

        let ns = namespace_str(namespace);
        let file = self.get_file_path(key, ns);
        self.invalidate_cold_read(&file);

        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_guard = scopeguard::guard(cancelled.clone(), |c| {
            c.store(true, Ordering::Release);
        });
        let init_params = StreamingInitParams {
            dir: PathBuf::from(&self.directory),
            file: file.clone(),
            key: key.to_string(),
            meta,
            meta0_len,
            meta1_len,
            header_len,
            content_length,
            max_size: self.max_size,
            current_size: self.current_size.clone(),
            evicting: self.evicting.clone(),
            pending_touches: self.pending_touches.clone(),
            file_locks: self.file_locks.clone(),
            hot_cache: self.cache.clone(),
            cancelled,
        };
        let init_outcome = tokio::task::spawn_blocking(move || {
            init_streaming_file_sync(init_params)
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("file cache streaming init failed: {e}"),
        })??;
        let _ = scopeguard::ScopeGuard::into_inner(cancel_guard);

        let Some((tmp_path, tmp_file)) = init_outcome else {
            self.invalidate_cold_read(&file);
            self.remove_hot(key);
            return Ok(Some(Box::new(FileStreamingMissWriter::skipped(self))));
        };
        writing_guard.disarm();
        Ok(Some(Box::new(FileStreamingMissWriter {
            dir: PathBuf::from(&self.directory),
            file,
            key: key.to_string(),
            tmp_path: Some(tmp_path),
            tmp_file: Some(tmp_file),
            stage: BytesMut::with_capacity(STREAMING_STAGE_SIZE),
            header_len,
            bytes_received: 0,
            max_size: self.max_size,
            current_size: self.current_size.clone(),
            evicting: self.evicting.clone(),
            pending_touches: self.pending_touches.clone(),
            cold_reads: self.cold_reads.clone(),
            file_locks: self.file_locks.clone(),
            hot_cache: self.cache.clone(),
            writing: self.writing.clone(),
            holding_writing: true,
            aborted: false,
            finished: false,
            #[cfg(feature = "tracing")]
            write_time: self.write_time.clone(),
            #[cfg(feature = "tracing")]
            start: SystemTime::now(),
        })))
    }

    /// Updates metadata of an existing entry in the hot layer and on disk
    /// without loading or allocating the body buffer.
    async fn update_meta(
        &self,
        key: &str,
        namespace: &[u8],
        meta: BinaryMeta,
    ) -> Result<bool> {
        let new_meta0_len =
            u32::try_from(meta.0.len()).map_err(|_| Error::Invalid {
                message: "meta0 exceeds u32::MAX".to_string(),
            })?;
        let new_meta1_len =
            u32::try_from(meta.1.len()).map_err(|_| Error::Invalid {
                message: "meta1 exceeds u32::MAX".to_string(),
            })?;

        #[cfg(feature = "tracing")]
        let start = SystemTime::now();
        let file = self.get_file_path(key, namespace_str(namespace));
        self.invalidate_cold_read(&file);
        let current_size = self.current_size.clone();
        let file_for_update = file.clone();
        let file_locks = self.file_locks.clone();
        let hot_cache = self.cache.clone();
        let key_owned = key.to_string();
        #[cfg(test)]
        let test_gate = self.update_meta_gate.lock().take();
        let _writing = self.writing.fetch_add(1, Ordering::Relaxed);
        defer!(self.writing.fetch_sub(1, Ordering::Relaxed););

        let outcome = tokio::task::spawn_blocking(move || {
            update_meta_file_sync(UpdateMetaParams {
                file: &file_for_update,
                key: &key_owned,
                meta: &meta,
                new_meta0_len,
                new_meta1_len,
                current_size: &current_size,
                file_locks: &file_locks,
                hot_cache: hot_cache.as_ref(),
                #[cfg(test)]
                test_gate: test_gate.as_ref(),
            })
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("file cache update_meta task failed: {e}"),
        })??;
        #[cfg(feature = "tracing")]
        if let Some(write_time) = &self.write_time {
            write_time.observe(elapsed_second(start));
        }
        self.invalidate_cold_read(&file);

        match outcome {
            DiskUpdateMetaOutcome::Updated => Ok(true),
            DiskUpdateMetaOutcome::NotFound => {
                self.remove_hot(key);
                Ok(false)
            },
            DiskUpdateMetaOutcome::Corrupt => {
                self.remove_hot(key);
                warn!(
                    target: LOG_TARGET,
                    key, "remove corrupt cache file during update_meta"
                );
                Ok(false)
            },
        }
    }

    /// Removes a cache entry from both TinyUfo and disk storage.
    ///
    /// # Returns
    /// * `Ok(None)` - Always returns None as the removed object is not returned
    /// * `Err(Error::Io)` - On file system errors
    async fn remove(
        &self,
        key: &str,
        namespace: &[u8],
    ) -> Result<Option<CacheObject>> {
        let file = self.get_file_path(key, namespace_str(namespace));
        self.invalidate_cold_read(&file);
        let current_size = self.current_size.clone();
        let file_for_rm = file.clone();
        let file_locks = self.file_locks.clone();
        let hot_cache = self.cache.clone();
        let key_owned = key.to_string();
        // Already gone (e.g. external cleanup) is the same as a cache miss
        // on get, not an operational error.
        let (had_hot, removed_disk) = tokio::task::spawn_blocking(move || {
            remove_tracked_sync(
                &file_for_rm,
                &key_owned,
                &current_size,
                &file_locks,
                hot_cache.as_ref(),
            )
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("file cache remove task failed: {e}"),
        })?
        .map_err(|e| Error::Io { source: e })?;
        self.invalidate_cold_read(&file);
        if had_hot {
            debug!(
                target: LOG_TARGET,
                key, namespace, "remove cache from tinyufo"
            );
        }
        if removed_disk {
            debug!(
                target: LOG_TARGET,
                key, namespace, "remove cache from file"
            );
        }
        Ok(None)
    }
    /// Returns current cache statistics.
    #[inline]
    fn stats(&self) -> Option<HttpCacheStats> {
        Some(HttpCacheStats {
            reading: self.reading.load(Ordering::Relaxed),
            writing: self.writing.load(Ordering::Relaxed),
        })
    }
    /// Clears cache entries that were last accessed before the given timestamp.
    async fn clear(
        &self,
        access_before: SystemTime,
    ) -> Result<HttpCacheClearStats> {
        self.maybe_schedule_full_size_scan();
        let dt_utc = time::OffsetDateTime::from(access_before);
        let offset = time::UtcOffset::local_offset_at(dt_utc)
            .unwrap_or(time::UtcOffset::UTC);
        let dt = dt_utc.to_offset(offset);
        let datetime_local = dt
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| dt.to_string());

        let description = format!(
            "clear cache file, directory: {}, access before: {datetime_local}",
            self.directory
        );
        let dir = PathBuf::from(&self.directory);
        let pending_touches = self.pending_touches.clone();
        let file_locks = self.file_locks.clone();
        let hot_cache = self.cache.clone();
        let cleared = tokio::task::spawn_blocking(move || {
            clear_files_sync(
                &dir,
                access_before,
                &pending_touches,
                &file_locks,
                hot_cache.as_ref(),
            )
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("file cache clear task failed: {e}"),
        })?;
        self.track_removed(cleared.removed_bytes);
        if !cleared.hot_keys.is_empty() {
            self.cold_reads.lock().clear();
        }
        Ok(HttpCacheClearStats {
            success: cleared.success,
            fail: cleared.fail,
            description,
        })
    }
    fn inactive(&self) -> Option<Duration> {
        Some(self.cache_inactive)
    }

    /// Gives up the hot layer. The instance lives on, as whoever still
    /// holds it may be serving a request.
    fn retire(&self) {
        if let Some(cache) = &self.cache {
            cache.retire();
        }
        self.pending_touches.lock().clear();
        self.size_scan_pending.store(false, Ordering::Relaxed);
    }

    /// Removes every cached object under `<directory>/<namespace>`.
    ///
    /// Only works with a non-empty namespace: it is the one part of the cache
    /// key that survives hashing (as a directory), so it is the one granularity
    /// beyond an exact key that can be purged without an index. An empty
    /// namespace would mean walking the backend root, where other namespaces'
    /// directories are indistinguishable from level directories.
    async fn purge_namespace(
        &self,
        namespace: &str,
    ) -> Result<Option<HttpCacheClearStats>> {
        if namespace.is_empty()
            || namespace.contains('/')
            || namespace.contains('\\')
            || namespace.contains("..")
        {
            return Err(Error::Invalid {
                message: format!(
                    "purge namespace requires a plain non-empty namespace, got {namespace:?}"
                ),
            });
        }
        let dir = Path::new(&self.directory).join(namespace);
        let description = format!(
            "purge cache namespace, directory: {}",
            dir.to_string_lossy()
        );
        // In-flight temporaries still belong to their writer; the rename
        // that follows will land the object post-purge, which is the same
        // as a write that started after the purge.
        let dir_for_delete = dir.clone();
        let file_locks = self.file_locks.clone();
        let (success, fail, removed_bytes) =
            tokio::task::spawn_blocking(move || {
                let mut success = 0;
                let mut fail = 0;
                let mut removed_bytes = 0u64;
                for file in walk_cache_files(&dir_for_delete, true) {
                    let _guard = file_locks.lock(&file.path);
                    let cur_len = std::fs::metadata(&file.path)
                        .map(|m| m.len())
                        .unwrap_or(file.len);
                    match std::fs::remove_file(&file.path) {
                        Ok(()) => {
                            removed_bytes =
                                removed_bytes.saturating_add(cur_len);
                            success += 1;
                        },
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        },
                        Err(e) => {
                            fail += 1;
                            error!(
                                target: LOG_TARGET,
                                error = %e,
                                file = %file.path.display(),
                                "purge cache file fail"
                            );
                        },
                    }
                }
                (success, fail, removed_bytes)
            })
            .await
            .map_err(|e| Error::Invalid {
                message: format!("file cache purge task failed: {e}"),
            })?;
        self.track_removed(removed_bytes);
        self.cold_reads.lock().clear();
        // The memory copies go as well, all of them. Dropping the copy of
        // each file that was removed, as this used to, missed the objects
        // that are in memory only - a write that was skipped over quota or
        // for want of disk space still puts its object there - and those
        // went on being served after the purge. The hot layer cannot be
        // searched by namespace, so it is replaced: the other namespaces
        // read their objects back from disk.
        self.reset_hot();
        // Best effort: drop now-empty level directories and the namespace
        // directory itself; a concurrent write recreates what it needs.
        let _ =
            tokio::task::spawn_blocking(move || remove_empty_dirs(&dir)).await;
        info!(
            target: LOG_TARGET,
            namespace, success, fail, "purge cache namespace"
        );
        Ok(Some(HttpCacheClearStats {
            success,
            fail,
            description,
        }))
    }

    async fn find_keys_by_tags(
        &self,
        namespace: Option<&str>,
        tags: &[String],
    ) -> Result<Vec<(String, String)>> {
        if tags.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(ns) = namespace
            && (ns.contains('/') || ns.contains('\\') || ns.contains(".."))
        {
            return Err(Error::Invalid {
                message: format!(
                    "find keys by tags requires a plain namespace, got {ns:?}"
                ),
            });
        }
        let root = PathBuf::from(&self.directory);
        let levels = self.levels.clone();
        let ns_owned = namespace.map(str::to_string);
        let tags_owned = tags.to_vec();
        tokio::task::spawn_blocking(move || {
            find_keys_by_tags_sync(
                &root,
                &levels,
                ns_owned.as_deref(),
                &tags_owned,
            )
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("file cache tag scan task failed: {e}"),
        })
    }

    fn runtime_info(&self) -> CacheStorageRuntimeInfo {
        self.maybe_schedule_full_size_scan();
        CacheStorageRuntimeInfo {
            kind: "file",
            mode: None,
            current_size_bytes: Some(self.current_size.load(Ordering::Relaxed)),
            max_size_bytes: self.max_size,
            max_object_bytes: self.max_cacheable_bytes(),
            hot_cache_max_bytes: (self.cache_max > 0)
                .then(|| (self.cache_max.saturating_mul(PAGE_SIZE)) as u64),
            inactive_secs: Some(self.cache_inactive.as_secs()),
            reading: Some(self.reading.load(Ordering::Relaxed)),
            reading_max: Some(self.reading_max),
            writing: Some(self.writing.load(Ordering::Relaxed)),
            writing_max: Some(self.writing_max),
            evictions: None,
            size_scan_pending: self.size_scan_pending.load(Ordering::Relaxed),
            evicting: self.evicting.load(Ordering::Relaxed),
        }
    }

    async fn inspect_entry(
        &self,
        key: &str,
        namespace: &[u8],
    ) -> Result<Option<(BinaryMeta, usize, &'static str)>> {
        if let Some(obj) = self.get_hot(key) {
            return Ok(Some((obj.meta, obj.body.len(), "memory")));
        }
        let file = self.get_file_path(key, namespace_str(namespace));
        tokio::task::spawn_blocking(move || inspect_meta_only_sync(&file))
            .await
            .map_err(|e| Error::Invalid {
                message: format!("file cache inspect task failed: {e}"),
            })?
            .map(|opt| opt.map(|(meta, body_len)| (meta, body_len, "disk")))
            .map_err(|e| Error::Io { source: e })
    }

    async fn remove_existing(
        &self,
        key: &str,
        namespace: &[u8],
    ) -> Result<bool> {
        let file = self.get_file_path(key, namespace_str(namespace));
        self.invalidate_cold_read(&file);
        let current_size = self.current_size.clone();
        let file_locks = self.file_locks.clone();
        let hot_cache = self.cache.clone();
        let key_owned = key.to_string();
        let file_for_rm = file.clone();
        let (had_hot, removed_disk) = tokio::task::spawn_blocking(move || {
            remove_tracked_sync(
                &file_for_rm,
                &key_owned,
                &current_size,
                &file_locks,
                hot_cache.as_ref(),
            )
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("file cache remove task failed: {e}"),
        })?
        .map_err(|e| Error::Io { source: e })?;
        self.invalidate_cold_read(&file);
        Ok(had_hot || removed_disk)
    }

    async fn clear_all(&self) -> Result<HttpCacheClearStats> {
        self.pending_touches.lock().clear();
        let root = PathBuf::from(&self.directory);
        let file_locks = self.file_locks.clone();
        let description =
            format!("clear all cache files, directory: {}", self.directory);
        let (success, fail, removed_bytes) =
            tokio::task::spawn_blocking(move || {
                let mut success = 0;
                let mut fail = 0;
                let mut removed_bytes = 0u64;
                for file in walk_cache_files(&root, true) {
                    let _guard = file_locks.lock(&file.path);
                    let cur_len = std::fs::metadata(&file.path)
                        .map(|m| m.len())
                        .unwrap_or(file.len);
                    match std::fs::remove_file(&file.path) {
                        Ok(()) => {
                            removed_bytes =
                                removed_bytes.saturating_add(cur_len);
                            success += 1;
                        },
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        },
                        Err(e) => {
                            fail += 1;
                            error!(
                                target: LOG_TARGET,
                                error = %e,
                                file = %file.path.display(),
                                "clear all cache file fail"
                            );
                        },
                    }
                }
                let mut dirs: Vec<PathBuf> = WalkDir::new(&root)
                    .into_iter()
                    .filter_map(|item| item.ok())
                    .filter(|item| {
                        item.file_type().is_dir() && item.path() != root
                    })
                    .map(|item| item.into_path())
                    .collect();
                dirs.sort_by_key(|path| {
                    std::cmp::Reverse(path.components().count())
                });
                for sub in dirs {
                    let _ = std::fs::remove_dir(&sub);
                }
                (success, fail, removed_bytes)
            })
            .await
            .map_err(|e| Error::Invalid {
                message: format!("file cache clear all task failed: {e}"),
            })?;
        if fail == 0 {
            self.current_size.store(0, Ordering::Relaxed);
        } else {
            self.track_removed(removed_bytes);
        }
        self.size_scan_pending.store(false, Ordering::Relaxed);
        self.cold_reads.lock().clear();
        self.reset_hot();
        info!(
            target: LOG_TARGET,
            directory = self.directory,
            success,
            fail,
            "clear all cache entries"
        );
        Ok(HttpCacheClearStats {
            success,
            fail,
            description,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use pretty_assertions::assert_eq;
    use std::fs::File;
    use std::time::{Duration, SystemTime};
    use tempfile::{TempDir, tempdir};

    /// A key of the shape `CacheKey::combined` gives, which is the only
    /// kind of file the directory walks take for the cache's own.
    fn key(label: &str) -> String {
        let hex: String = label.bytes().map(|b| format!("{b:02x}")).collect();
        format!("{hex:0<32}")
    }

    fn set_atime(path: impl AsRef<Path>, atime: SystemTime) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_accessed(atime))
            .unwrap();
    }

    /// Tests the `parse_params` function with various query string configurations.
    #[test]
    fn test_parse_params() {
        let params = FileCacheParams::try_from(
              "~/pingap?reading_max=1000&writing_max=500&cache_max=100&inactive=10m&levels=1:2&max_size=10mb",
          ).unwrap();
        assert_eq!(params.reading_max, Some(1000));
        assert_eq!(params.writing_max, Some(500));
        assert_eq!(params.cache_max, 100);
        assert_eq!(params.inactive, Some(Duration::from_secs(600)));
        assert_eq!(params.levels, vec![1, 2]);
        assert_eq!(params.max_size, Some(ByteSize::mb(10)));
        assert!(
            params
                .directory
                .starts_with(home_dir().unwrap().to_str().unwrap())
        );
    }

    #[tokio::test]
    async fn test_read_write_over_quota_degrades() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        // Only one concurrent read/write allowed.
        let cache =
            FileCache::new(&format!("{path}?reading_max=1&writing_max=1"))
                .unwrap();
        // Force the counters into the over-quota region without a real concurrent peer.
        cache.reading.store(1, Ordering::Relaxed);
        cache.writing.store(1, Ordering::Relaxed);

        let obj = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from_static(b"body"),
        };
        // Write over quota: Ok, no error, no 5xx path.
        cache.put("k", b"", obj.clone()).await.unwrap();
        // File should not have been written.
        assert_eq!(true, cache.get("k", b"").await.unwrap().is_none());

        // Seed a file under the limit for the read path.
        cache.writing.store(0, Ordering::Relaxed);
        cache.put("k", b"", obj).await.unwrap();
        cache.reading.store(1, Ordering::Relaxed);
        // Read over quota: miss, not error.
        assert_eq!(true, cache.get("k", b"").await.unwrap().is_none());
    }

    /// A comprehensive test for the FileCache functionality.
    #[tokio::test]
    async fn test_file_cache_integration() {
        let dir = tempdir().unwrap();
        let dir_path_str = dir.path().to_str().unwrap();
        let namespace = b"my-namespace";

        let cache_config =
            format!("{}?cache_max=100&cache_file_max_size=1024", dir_path_str);
        let cache = FileCache::new(&cache_config).unwrap();

        let key = "my-test-key";
        let obj = CacheObject {
            meta: (
                Bytes::from_static(b"Meta-Key"),
                Bytes::from_static(b"Meta-Value"),
            ),
            body: Bytes::from_static(b"Hello World!"),
        };

        // 1. Initial GET should be a cache miss.
        assert!(
            cache.get(key, namespace).await.unwrap().is_none(),
            "Initial get should be a miss"
        );

        // 2. PUT an object into the cache.
        cache.put(key, namespace, obj.clone()).await.unwrap();

        // 3. GET should now be a cache hit from the in-memory cache.
        let cached_obj = cache.get(key, namespace).await.unwrap().unwrap();
        assert_eq!(obj, cached_obj);

        // Verify it exists in the TinyUfo cache.
        assert!(cache.get_hot(key).is_some());

        // --- Test fallback from file ---
        // Create a new cache instance to simulate a fresh start with no in-memory cache.
        let fresh_cache = FileCache::new(&cache_config).unwrap();

        // 4. GET from the new instance should be a hit from the file.
        let file_obj = fresh_cache.get(key, namespace).await.unwrap().unwrap();
        assert_eq!(obj, file_obj);

        // 5. After reading from the file, it should now be populated in the new instance's in-memory cache.
        assert!(fresh_cache.get_hot(key).is_some());

        // 6. Test REMOVE.
        fresh_cache.remove(key, namespace).await.unwrap();

        // Verify it's gone from both in-memory and file caches.
        assert!(fresh_cache.get_hot(key).is_none());
        assert!(
            fresh_cache.get(key, namespace).await.unwrap().is_none(),
            "Get after remove should be a miss"
        );
    }

    /// Tests the `clear` functionality for removing old files.
    #[tokio::test]
    async fn test_cache_clear() {
        let dir = tempdir().unwrap();
        let cache = FileCache::new(dir.path().to_str().unwrap()).unwrap();

        // Create a file and set its access time to be in the past.
        let old_file_path = cache.get_file_path(&key("old"), "ns");
        std::fs::create_dir_all(old_file_path.parent().unwrap()).unwrap();
        File::create(&old_file_path).unwrap();
        let old_time = SystemTime::now() - Duration::from_secs(3600);
        set_atime(&old_file_path, old_time);

        // Create a new file with a recent access time.
        let new_file_path = cache.get_file_path(&key("new"), "ns");
        File::create(&new_file_path).unwrap();

        // Clear files accessed more than 10 minutes ago.
        let access_before = SystemTime::now() - Duration::from_secs(600);
        let stats = cache.clear(access_before).await.unwrap();

        assert_eq!(stats.success, 1);
        assert_eq!(stats.fail, 0);

        // Verify that the old file was deleted and the new one remains.
        assert!(!old_file_path.exists());
        assert!(new_file_path.exists());
    }

    /// Regression: `clear` must evict swept entries from the TinyUFO hot
    /// layer without dropping active hot entries.
    #[tokio::test]
    async fn test_cache_clear_evicts_hot_layer() {
        let dir = tempdir().unwrap();
        let cache = FileCache::new(&format!(
            "{}?cache_max=100",
            dir.path().to_str().unwrap()
        ))
        .unwrap();

        let old_key = key("old");
        let fresh_key = key("fresh");
        let old_obj = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"old")),
            body: Bytes::from_static(b"old body"),
        };
        let fresh_obj = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"fresh")),
            body: Bytes::from_static(b"fresh body"),
        };

        cache.put(&old_key, b"ns", old_obj).await.unwrap();
        cache
            .put(&fresh_key, b"ns", fresh_obj.clone())
            .await
            .unwrap();
        assert_eq!(true, cache.get_hot(&old_key).is_some());
        assert_eq!(true, cache.get_hot(&fresh_key).is_some());

        let old_file_path = cache.get_file_path(&old_key, "ns");
        let fresh_file_path = cache.get_file_path(&fresh_key, "ns");
        set_atime(
            &old_file_path,
            SystemTime::now() - Duration::from_secs(3600),
        );

        let access_before = SystemTime::now() - Duration::from_secs(600);
        let stats = cache.clear(access_before).await.unwrap();
        assert_eq!(1, stats.success);
        assert_eq!(0, stats.fail);

        // Aged entry is gone from both disk and the TinyUFO hot layer.
        assert_eq!(false, old_file_path.exists());
        assert_eq!(true, cache.get_hot(&old_key).is_none());
        assert_eq!(true, cache.get(&old_key, b"ns").await.unwrap().is_none());

        // Fresh entry remains in both disk and the TinyUFO hot layer.
        assert_eq!(true, fresh_file_path.exists());
        assert_eq!(true, cache.get_hot(&fresh_key).is_some());
        assert_eq!(
            Some(fresh_obj),
            cache.get(&fresh_key, b"ns").await.unwrap()
        );
    }

    /// Tests the `get_file_path` with and without path levels.
    #[test]
    fn test_get_file_path() {
        let dir = tempdir().unwrap();

        // Case 1: No levels.
        let cache_no_levels =
            FileCache::new(dir.path().to_str().unwrap()).unwrap();
        let path1 = cache_no_levels.get_file_path("mykey", "namespace");
        assert!(path1.to_string_lossy().ends_with("/namespace/mykey"));

        // Case 2: With levels. Key must be long enough.
        let cache_with_levels_config =
            format!("{}?levels=1:2", dir.path().to_str().unwrap());
        let cache_with_levels =
            FileCache::new(&cache_with_levels_config).unwrap();
        let key = "abcdef123456";
        let path2 = cache_with_levels.get_file_path(key, "ns");
        assert!(path2.to_string_lossy().ends_with("/ns/5/34/abcdef123456"));
    }

    #[tokio::test]
    async fn test_file_cache() {
        let dir = TempDir::new().unwrap();
        let namespace = b"pingap";
        std::fs::create_dir(
            dir.path()
                .join(std::string::String::from_utf8_lossy(namespace).as_ref()),
        )
        .unwrap();
        let dir = format!("{}?cache_max=100", dir.path().to_string_lossy());
        let cache = FileCache::new(&dir).unwrap();

        let key = "key";
        let obj = CacheObject {
            meta: (Bytes::from_static(b"Hello"), Bytes::from_static(b"World")),
            body: Bytes::from_static(b"Hello World!"),
        };
        let result = cache.get(key, namespace).await.unwrap();
        assert_eq!(true, result.is_none());
        cache.put(key, namespace, obj.clone()).await.unwrap();
        // tinyufo cache will be exist after put
        assert_eq!(true, cache.get_hot(key).is_some());

        let result = cache.get(key, namespace).await.unwrap().unwrap();
        assert_eq!(obj, result);

        // empty tinyufo, get from file
        let cache = FileCache::new(&dir).unwrap();
        let result = cache.get(key, namespace).await.unwrap().unwrap();
        assert_eq!(obj, result);

        // check tinyufo cache
        // it will be exist after get from file
        assert_eq!(true, cache.get_hot(key).is_some());

        cache.remove(key, namespace).await.unwrap();
        // tinyufo cache will be removed after remove
        assert_eq!(false, cache.get_hot(key).is_some());
        let result = cache.get(key, namespace).await.unwrap();
        assert_eq!(true, result.is_none());

        cache.put(key, namespace, obj.clone()).await.unwrap();
        cache
            .clear(
                SystemTime::now()
                    .checked_add(Duration::from_secs(365 * 24 * 3600))
                    .unwrap(),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_purge_namespace() {
        let dir = TempDir::new().unwrap();
        // tinyufo enabled: a purge has to clear the hot layer too, or the
        // purged object would keep being served from memory.
        let cache = FileCache::new(&format!(
            "{}?cache_max=100",
            dir.path().to_string_lossy()
        ))
        .unwrap();
        let obj = CacheObject {
            meta: (Bytes::from_static(b"Hello"), Bytes::from_static(b"World")),
            body: Bytes::from_static(b"Hello World!"),
        };
        cache
            .put(&key("key-a1"), b"ns-a", obj.clone())
            .await
            .unwrap();
        cache
            .put(&key("key-a2"), b"ns-a", obj.clone())
            .await
            .unwrap();
        cache
            .put(&key("key-b"), b"ns-b", obj.clone())
            .await
            .unwrap();

        let stats = cache.purge_namespace("ns-a").await.unwrap().unwrap();
        assert_eq!(2, stats.success);
        assert_eq!(0, stats.fail);

        // Gone from disk AND memory (a get would prefer tinyufo).
        assert_eq!(
            true,
            cache.get(&key("key-a1"), b"ns-a").await.unwrap().is_none()
        );
        assert_eq!(
            true,
            cache.get(&key("key-a2"), b"ns-a").await.unwrap().is_none()
        );
        // The other namespace is untouched.
        assert_eq!(
            obj,
            cache.get(&key("key-b"), b"ns-b").await.unwrap().unwrap()
        );
        // The namespace directory itself is removed.
        assert_eq!(false, dir.path().join("ns-a").exists());

        // Idempotent.
        let stats = cache.purge_namespace("ns-a").await.unwrap().unwrap();
        assert_eq!(0, stats.success);

        // Guard rails: an empty or traversal namespace is rejected.
        for bad in ["", "../ns-a", "a/b", "a\\b"] {
            assert_eq!(
                true,
                cache.purge_namespace(bad).await.is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn test_corrupt_cache_file_is_a_miss_and_removed() {
        let dir = TempDir::new().unwrap();
        // no tinyufo, so every get goes to the file
        let cache =
            FileCache::new(dir.path().to_string_lossy().as_ref()).unwrap();

        let key = "corrupt";
        let obj = CacheObject {
            meta: (Bytes::from_static(b"Hello"), Bytes::from_static(b"World")),
            body: Bytes::from_static(b"Hello World!"),
        };
        cache.put(key, b"", obj.clone()).await.unwrap();
        let file = cache.get_file_path(key, "");

        // Truncate the file to what a crash mid write leaves behind: an intact
        // header whose declared meta sizes exceed the bytes present.
        let full = std::fs::read(&file).unwrap();
        std::fs::write(&file, &full[0..10]).unwrap();

        // A miss, not an error - and certainly not a panic.
        let result = cache.get(key, b"").await.unwrap();
        assert_eq!(true, result.is_none());
        // The poisoned file is gone, so the next put/get cycle heals it.
        assert_eq!(false, file.exists());

        cache.put(key, b"", obj.clone()).await.unwrap();
        assert_eq!(obj, cache.get(key, b"").await.unwrap().unwrap());
        // The atomic write leaves no temporary files behind.
        let leftover = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry.file_name().to_string_lossy().ends_with(".tmp")
            })
            .count();
        assert_eq!(0, leftover);
    }

    /// `levels` outside 1..=3 or with more than two entries is an error
    /// rather than silently no levels.
    #[test]
    fn test_split_levels_rejects_invalid() {
        for bad in ["a", "1:2:3", "4", "0", "1:"] {
            let err = FileCacheParams::try_from(
                format!("/tmp/pingap?levels={bad}").as_str(),
            )
            .expect_err(bad)
            .to_string();
            assert!(err.contains("levels"), "{bad}: {err}");
        }
        for (value, expected) in
            [("", vec![]), ("1", vec![1]), ("3:2", vec![3, 2])]
        {
            assert_eq!(
                expected,
                FileCacheParams::try_from(
                    format!("/tmp/pingap?levels={value}").as_str()
                )
                .unwrap()
                .levels,
                "{value}"
            );
        }
    }

    /// The disk budget evicts the least recently accessed files first, and
    /// an object larger than the whole budget is skipped instead of
    /// emptying the cache for it.
    #[tokio::test]
    async fn test_max_size_evicts_least_recently_accessed() {
        let dir = tempdir().unwrap();
        // Each object is 8 (header) + 2 (meta) + 1024 bytes; two fit.
        let cache = FileCache::new(&format!(
            "{}?max_size=2200",
            dir.path().to_str().unwrap()
        ))
        .unwrap();
        let obj = |fill: u8| CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from(vec![fill; 1024]),
        };
        cache.put(&key("a"), b"", obj(1)).await.unwrap();
        cache.put(&key("b"), b"", obj(2)).await.unwrap();
        assert_eq!(2068, cache.current_size.load(Ordering::Relaxed));
        // `a` is the one nobody touched for an hour.
        set_atime(
            cache.get_file_path(&key("a"), ""),
            SystemTime::now() - Duration::from_secs(3600),
        );

        cache.put(&key("c"), b"", obj(3)).await.unwrap();
        assert_eq!(true, cache.get(&key("a"), b"").await.unwrap().is_none());
        assert_eq!(obj(2), cache.get(&key("b"), b"").await.unwrap().unwrap());
        assert_eq!(obj(3), cache.get(&key("c"), b"").await.unwrap().unwrap());
        assert_eq!(2068, cache.current_size.load(Ordering::Relaxed));

        // Larger than the budget: not written, nothing evicted for it.
        let big = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from(vec![0; 4096]),
        };
        cache.put(&key("d"), b"", big).await.unwrap();
        assert_eq!(true, cache.get(&key("d"), b"").await.unwrap().is_none());
        assert_eq!(true, cache.get(&key("b"), b"").await.unwrap().is_some());
        assert_eq!(true, cache.get(&key("c"), b"").await.unwrap().is_some());
        assert_eq!(2068, cache.current_size.load(Ordering::Relaxed));
    }

    /// An object too large for the hot layer stays out of it on the read
    /// path too, not only on the write path.
    #[tokio::test]
    async fn test_hot_layer_admission_on_read() {
        let dir = tempdir().unwrap();
        let cache = FileCache::new(&format!(
            "{}?cache_max=100&cache_file_max_weight=2",
            dir.path().to_str().unwrap()
        ))
        .unwrap();
        let big = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from(vec![0; PAGE_SIZE * 3]),
        };
        cache.put("big", b"", big.clone()).await.unwrap();
        assert_eq!(true, cache.get_hot("big").is_none());
        assert_eq!(big, cache.get("big", b"").await.unwrap().unwrap());
        assert_eq!(true, cache.get_hot("big").is_none());

        let small = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from_static(b"small"),
        };
        cache.put("small", b"", small.clone()).await.unwrap();
        assert_eq!(true, cache.get_hot("small").is_some());
    }

    /// Regression: an object that is in memory only - its disk write was
    /// skipped - has no file for a namespace purge to find, and went on
    /// being served after the purge.
    #[tokio::test]
    async fn test_purge_namespace_reaches_memory_only_objects() {
        let dir = tempdir().unwrap();
        let cache = FileCache::new(&format!(
            "{}?cache_max=100&writing_max=1",
            dir.path().to_str().unwrap()
        ))
        .unwrap();
        let obj = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from_static(b"body"),
        };
        cache
            .put(&key("on-disk"), b"ns", obj.clone())
            .await
            .unwrap();
        // Over the write quota: the object goes to memory and not to disk.
        cache.writing.store(1, Ordering::Relaxed);
        cache
            .put(&key("memory-only"), b"ns", obj.clone())
            .await
            .unwrap();
        cache.writing.store(0, Ordering::Relaxed);
        assert_eq!(
            false,
            cache.get_file_path(&key("memory-only"), "ns").exists()
        );
        assert_eq!(
            true,
            cache
                .get(&key("memory-only"), b"ns")
                .await
                .unwrap()
                .is_some()
        );

        let stats = cache.purge_namespace("ns").await.unwrap().unwrap();
        assert_eq!(1, stats.success);
        assert_eq!(
            true,
            cache.get(&key("on-disk"), b"ns").await.unwrap().is_none()
        );
        assert_eq!(
            true,
            cache
                .get(&key("memory-only"), b"ns")
                .await
                .unwrap()
                .is_none()
        );
        // The cache keeps working after the purge.
        cache.put(&key("again"), b"ns", obj.clone()).await.unwrap();
        assert_eq!(Some(obj), cache.get(&key("again"), b"ns").await.unwrap());
    }

    /// The disk usage counter is an estimate that nothing used to correct.
    /// When a write has to make room the directory is listed anyway, and
    /// the counter is set to what is there.
    #[tokio::test]
    async fn test_disk_usage_is_resynced_when_evicting() {
        let dir = tempdir().unwrap();
        let cache = FileCache::new(&format!(
            "{}?cache_max=0&max_size=64kb",
            dir.path().to_str().unwrap()
        ))
        .unwrap();
        let obj = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from(vec![0; 1024]),
        };
        cache.put(&key("a"), b"", obj.clone()).await.unwrap();
        let real = cache.current_size.load(Ordering::Relaxed);
        assert_eq!(true, real > 1024);

        // Drifted up to where the next write does not seem to fit, as
        // after files were removed behind its back.
        cache.current_size.store(63_500, Ordering::Relaxed);
        cache.put(&key("b"), b"", obj.clone()).await.unwrap();
        // Nothing had to be evicted, and the counter is the two files.
        assert_eq!(true, cache.get(&key("a"), b"").await.unwrap().is_some());
        assert_eq!(2 * real, cache.current_size.load(Ordering::Relaxed));
    }

    /// Regression: the sweeps took every regular file under the directory
    /// for a cached object, so a directory shared with other data lost
    /// whatever had not been read for `inactive`, and with `max_size` the
    /// least recently read file whatever its name.
    #[tokio::test]
    async fn test_sweeps_leave_foreign_files_alone() {
        let dir = tempdir().unwrap();
        let three_days_ago =
            SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
        let age = |path: &Path| {
            set_atime(path, three_days_ago);
        };
        let notes = dir.path().join("notes.txt");
        std::fs::write(&notes, vec![0; 4096]).unwrap();
        age(&notes);
        // Not a key either: too short, and not the temporary of a key.
        let short = dir.path().join("abcdef");
        std::fs::write(&short, b"x").unwrap();
        age(&short);
        let other_tmp = dir.path().join("upload.tmp");
        std::fs::write(&other_tmp, b"x").unwrap();
        age(&other_tmp);
        std::fs::create_dir(dir.path().join("ns")).unwrap();
        let nested = dir.path().join("ns").join("data.db");
        std::fs::write(&nested, b"x").unwrap();
        age(&nested);

        // The budget starts from the cache's own files, which is none.
        let cache = FileCache::new(&format!(
            "{}?max_size=2200",
            dir.path().to_str().unwrap()
        ))
        .unwrap();
        assert_eq!(0, cache.current_size.load(Ordering::Relaxed));

        let obj = |fill: u8| CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from(vec![fill; 1024]),
        };
        cache.put(&key("a"), b"", obj(1)).await.unwrap();
        cache.put(&key("b"), b"ns", obj(2)).await.unwrap();
        // A third object needs room: the oldest of the cache's files goes,
        // not the older file that is not the cache's.
        cache.put(&key("c"), b"", obj(3)).await.unwrap();
        assert_eq!(2068, cache.current_size.load(Ordering::Relaxed));

        // An abandoned temporary of the cache (both atime and mtime aged)
        // is the sweep's to remove.
        let abandoned = dir.path().join(format!("{}.4242.7.tmp", key("gone")));
        std::fs::write(&abandoned, b"half").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&abandoned)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_accessed(three_days_ago)
                    .set_modified(three_days_ago),
            )
            .unwrap();
        age(&cache.get_file_path(&key("c"), ""));

        let stats = cache
            .clear(SystemTime::now() - Duration::from_secs(48 * 3600))
            .await
            .unwrap();
        assert_eq!(2, stats.success);
        assert_eq!(0, stats.fail);
        assert_eq!(false, abandoned.exists());
        assert_eq!(false, cache.get_file_path(&key("c"), "").exists());

        cache.purge_namespace("ns").await.unwrap();

        for file in [&notes, &short, &other_tmp, &nested] {
            assert_eq!(true, file.exists(), "{} is gone", file.display());
        }
    }

    /// Regression: an object served from the hot layer was never read
    /// from its file, whose access time stayed where the write had left
    /// it. The objects asked for most were the first the eviction took
    /// and were swept after `inactive` like ones nobody wanted.
    #[tokio::test]
    async fn test_a_hit_in_the_hot_layer_keeps_the_file() {
        let dir = tempdir().unwrap();
        let cache = FileCache::new(&format!(
            "{}?cache_max=100",
            dir.path().to_str().unwrap()
        ))
        .unwrap();
        let obj = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from_static(b"body"),
        };
        let name = key("hot");
        cache.put(&name, b"", obj.clone()).await.unwrap();
        let file = cache.get_file_path(&name, "");
        let three_days_ago =
            SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
        let age = || {
            set_atime(&file, three_days_ago);
        };
        let accessed = || std::fs::metadata(&file).unwrap().accessed().unwrap();
        age();

        // From memory, and the file is marked all the same.
        assert_eq!(true, cache.get_hot(&name).is_some());
        assert_eq!(Some(obj.clone()), cache.get(&name, b"").await.unwrap());
        for _ in 0..200 {
            if accessed() > three_days_ago + Duration::from_secs(3600) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            true,
            accessed() > three_days_ago + Duration::from_secs(3600),
            "the file was not marked as read"
        );
        let stats = cache
            .clear(SystemTime::now() - Duration::from_secs(48 * 3600))
            .await
            .unwrap();
        assert_eq!(0, stats.success);
        assert_eq!(true, file.exists());

        // Not on every hit: once a minute.
        age();
        cache.get(&name, b"").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            true,
            accessed() < three_days_ago + Duration::from_secs(3600)
        );

        // An object that shares the slot with one that is asked for all
        // the time is not kept out of it for good.
        let slot_of = |key: &str| {
            key.bytes().fold(0u64, |hash, byte| {
                hash.wrapping_mul(31).wrapping_add(byte as u64)
            }) as usize
                % TOUCH_SLOTS
        };
        let neighbour = (0..)
            .map(|index| format!("{index:032x}"))
            .find(|key| key != &name && slot_of(key) == slot_of(&name))
            .unwrap();
        cache.put(&neighbour, b"", obj.clone()).await.unwrap();
        let neighbour_file = cache.get_file_path(&neighbour, "");
        set_atime(&neighbour_file, three_days_ago);
        // The slot is the first object's, marked a moment ago.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        cache.get(&neighbour, b"").await.unwrap();
        let marked = || {
            std::fs::metadata(&neighbour_file)
                .unwrap()
                .accessed()
                .unwrap()
                > three_days_ago + Duration::from_secs(3600)
        };
        for _ in 0..200 {
            if marked() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(true, marked(), "the neighbour was not marked as read");
    }

    /// Regression: an eviction freed what the one object needed and no
    /// more, so the cache was full again after it and every write that
    /// followed walked the whole directory to evict one file.
    #[tokio::test]
    async fn test_eviction_frees_room_for_the_writes_to_come() {
        let dir = tempdir().unwrap();
        let each = 1024 + 2 + 8;
        let cache = FileCache::new(&format!(
            "{}?max_size={}",
            dir.path().to_str().unwrap(),
            100 * each
        ))
        .unwrap();
        let obj = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from(vec![7u8; 1024]),
        };
        let name = |index: u32| format!("{index:032x}");
        let count = || {
            std::fs::read_dir(dir.path())
                .unwrap()
                .filter_map(|entry| entry.ok())
                .count()
        };
        // Full to the byte, the lower the index the longer ago it was read.
        for index in 0..100 {
            cache.put(&name(index), b"", obj.clone()).await.unwrap();
            set_atime(
                cache.get_file_path(&name(index), ""),
                SystemTime::now() - Duration::from_secs(3600 - index as u64),
            );
        }
        assert_eq!(100, count());

        // One more: a tenth of the budget goes, the ten read longest ago.
        cache.put(&name(100), b"", obj.clone()).await.unwrap();
        assert_eq!(91, count());
        assert_eq!(false, cache.get_file_path(&name(9), "").exists());
        assert_eq!(true, cache.get_file_path(&name(10), "").exists());

        // Which is room for the next nine without another eviction.
        for index in 101..110 {
            cache.put(&name(index), b"", obj.clone()).await.unwrap();
        }
        assert_eq!(100, count());
        assert_eq!(true, cache.get_file_path(&name(10), "").exists());
        assert_eq!(100 * each, cache.current_size.load(Ordering::Relaxed));
    }

    #[test]
    fn test_cache_file_names() {
        // What pingora gives as the key of an object.
        use pingora::cache::key::CacheHashKey;
        let combined = pingora::cache::CacheKey::new("ns", "/path").combined();
        assert_eq!(true, is_cache_key(&combined), "{combined}");
        assert_eq!(true, is_cache_key(&key("a")));
        for name in ["", "notes.txt", "abcdef", &format!("{}.bak", key("a"))] {
            assert_eq!(false, is_cache_key(name), "{name}");
        }
        // 32 characters, but not hex; hex, but not the way it is written
        // or as long as a key is.
        assert_eq!(false, is_cache_key("0123456789abcdef0123456789abcdeg"));
        assert_eq!(false, is_cache_key("0123456789ABCDEF0123456789ABCDEF"));
        assert_eq!(false, is_cache_key(&"0123456789abcdef".repeat(4)));

        assert_eq!(true, is_cache_tmp_file(&format!("{combined}.812.3.tmp")));
        for name in [
            "upload.tmp".to_string(),
            format!("{combined}.tmp"),
            format!("{combined}.812.tmp"),
            format!("{combined}.a.3.tmp"),
            format!("{combined}.812.3.tmp.bak"),
            "abcdef.812.3.tmp".to_string(),
        ] {
            assert_eq!(false, is_cache_tmp_file(&name), "{name}");
        }
    }

    #[test]
    fn test_stats() {
        let dir = TempDir::new().unwrap();
        let dir = dir.keep().to_string_lossy().to_string();
        let cache = FileCache::new(&dir).unwrap();
        assert_eq!(0, cache.stats().unwrap().reading);
        assert_eq!(0, cache.stats().unwrap().writing);
    }

    #[test]
    fn test_resolve_path() {
        assert_eq!(
            home_dir().unwrap().to_string_lossy().to_string(),
            resolve_path("~/")
        );

        assert_eq!("", resolve_path(""));

        let path = resolve_path("../pingap");
        assert_eq!(true, path.ends_with("/pingap"));
        assert_eq!(false, path.starts_with(".."));
    }

    #[test]
    fn test_order_oldest_for_eviction() {
        let base = SystemTime::UNIX_EPOCH;
        let mut files: Vec<CacheFile> = (0..1000u64)
            .rev()
            .map(|i| CacheFile {
                len: 100,
                accessed: base + Duration::from_secs(i),
                path: PathBuf::from(format!("f-{i}")),
            })
            .collect();

        // Freeing 10% (10,000 of 100,000 bytes) needs the oldest 100 files in
        // exact ascending access-time order without sorting all 1000 entries.
        order_oldest_for_eviction(&mut files, 10_000);
        for (idx, item) in files.iter().take(100).enumerate() {
            assert_eq!(base + Duration::from_secs(idx as u64), item.accessed);
        }
    }

    #[tokio::test]
    async fn test_update_meta_cold_disk_only() {
        let dir = tempdir().unwrap();
        let cache = FileCache::new(&format!(
            "{}?cache_max=0&max_size=1mb",
            dir.path().to_str().unwrap()
        ))
        .unwrap();

        let body: Vec<u8> =
            (0..(64 * 1024 + 123)).map(|i| (i % 251) as u8).collect();
        let obj = CacheObject {
            meta: (
                Bytes::from_static(b"meta0-initial"),
                Bytes::from_static(b"meta1-initial"),
            ),
            body: Bytes::from(body.clone()),
        };
        let k = key("cold-meta");
        assert_eq!(
            false,
            cache
                .update_meta(
                    &k,
                    b"ns",
                    (Bytes::from_static(b"a"), Bytes::from_static(b"b"))
                )
                .await
                .unwrap()
        );

        cache.put(&k, b"ns", obj).await.unwrap();
        let initial_file_len = (8 + 13 + 13 + body.len()) as u64;
        assert_eq!(
            initial_file_len,
            cache.current_size.load(Ordering::Relaxed)
        );

        // Grow metadata.
        let bigger_meta =
            (Bytes::from(vec![b'x'; 256]), Bytes::from(vec![b'y'; 128]));
        assert_eq!(
            true,
            cache
                .update_meta(&k, b"ns", bigger_meta.clone())
                .await
                .unwrap()
        );
        let grown_file_len = (8 + 256 + 128 + body.len()) as u64;
        assert_eq!(grown_file_len, cache.current_size.load(Ordering::Relaxed));

        // Verify big-endian header bytes directly on disk.
        let raw = std::fs::read(cache.get_file_path(&k, "ns")).unwrap();
        assert_eq!(256u32, u32::from_be_bytes(raw[0..4].try_into().unwrap()));
        assert_eq!(128u32, u32::from_be_bytes(raw[4..8].try_into().unwrap()));

        let loaded = cache.get(&k, b"ns").await.unwrap().unwrap();
        assert_eq!(bigger_meta, loaded.meta);
        assert_eq!(body.as_slice(), loaded.body.as_ref());

        // Shrink metadata (negative signed delta).
        let smaller_meta =
            (Bytes::from_static(b"m0"), Bytes::from_static(b"m1"));
        assert_eq!(
            true,
            cache
                .update_meta(&k, b"ns", smaller_meta.clone())
                .await
                .unwrap()
        );
        let shrunk_file_len = (8 + 2 + 2 + body.len()) as u64;
        assert_eq!(shrunk_file_len, cache.current_size.load(Ordering::Relaxed));
        let loaded = cache.get(&k, b"ns").await.unwrap().unwrap();
        assert_eq!(smaller_meta, loaded.meta);
        assert_eq!(body.as_slice(), loaded.body.as_ref());

        // Empty-body entry also preserves 0-byte body cleanly.
        let empty_key = key("cold-empty");
        cache
            .put(
                &empty_key,
                b"ns",
                CacheObject {
                    meta: (Bytes::from_static(b"a"), Bytes::from_static(b"b")),
                    body: Bytes::new(),
                },
            )
            .await
            .unwrap();
        let new_empty_meta =
            (Bytes::from_static(b"abcd"), Bytes::from_static(b"ef"));
        assert_eq!(
            true,
            cache
                .update_meta(&empty_key, b"ns", new_empty_meta.clone())
                .await
                .unwrap()
        );
        let loaded_empty = cache.get(&empty_key, b"ns").await.unwrap().unwrap();
        assert_eq!(new_empty_meta, loaded_empty.meta);
        assert_eq!(true, loaded_empty.body.is_empty());
    }

    #[tokio::test]
    async fn test_update_meta_hot_layer_and_disk() {
        let dir = tempdir().unwrap();
        let cfg = format!(
            "{}?cache_max=100&max_size=1mb",
            dir.path().to_str().unwrap()
        );
        let cache = FileCache::new(&cfg).unwrap();
        let k = key("hot-and-disk");
        let obj = CacheObject {
            meta: (Bytes::from_static(b"old0"), Bytes::from_static(b"old1")),
            body: Bytes::from_static(b"hot-and-disk-body"),
        };
        cache.put(&k, b"ns", obj).await.unwrap();
        assert!(cache.get_hot(&k).is_some());

        let new_meta = (
            Bytes::from_static(b"new-meta-0"),
            Bytes::from_static(b"new-meta-1-longer"),
        );
        assert_eq!(
            true,
            cache
                .update_meta(&k, b"ns", new_meta.clone())
                .await
                .unwrap()
        );

        let hot = cache.get_hot(&k).unwrap();
        assert_eq!(new_meta, hot.meta);
        assert_eq!(b"hot-and-disk-body", hot.body.as_ref());

        let expected_len =
            (8 + new_meta.0.len() + new_meta.1.len() + 17) as u64;
        assert_eq!(expected_len, cache.current_size.load(Ordering::Relaxed));

        // Fresh FileCache with empty hot layer observes updated metadata from disk.
        let cold = FileCache::new(&cfg).unwrap();
        let disk = cold.get(&k, b"ns").await.unwrap().unwrap();
        assert_eq!(new_meta, disk.meta);
        assert_eq!(b"hot-and-disk-body", disk.body.as_ref());
    }

    #[tokio::test]
    async fn test_update_meta_memory_only_clears_residual_hot_entry() {
        let dir = tempdir().unwrap();
        let cache = FileCache::new(&format!(
            "{}?cache_max=100&writing_max=1",
            dir.path().to_str().unwrap()
        ))
        .unwrap();
        let k = key("mem-only");
        let obj = CacheObject {
            meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
            body: Bytes::from_static(b"memory-only-body"),
        };
        cache.writing.store(1, Ordering::Relaxed);
        cache.put(&k, b"ns", obj).await.unwrap();
        cache.writing.store(0, Ordering::Relaxed);

        assert_eq!(false, cache.get_file_path(&k, "ns").exists());
        assert_eq!(true, cache.get_hot(&k).is_some());
        let new_meta =
            (Bytes::from_static(b"fresh0"), Bytes::from_static(b"fresh1"));
        assert_eq!(
            false,
            cache.update_meta(&k, b"ns", new_meta).await.unwrap()
        );
        assert_eq!(false, cache.get_file_path(&k, "ns").exists());
        assert_eq!(true, cache.get_hot(&k).is_none());
        assert_eq!(true, cache.get(&k, b"ns").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_update_meta_corrupt_file_removed() {
        let dir = tempdir().unwrap();
        let cfg = format!(
            "{}?cache_max=0&max_size=1mb",
            dir.path().to_str().unwrap()
        );
        let cache = FileCache::new(&cfg).unwrap();

        let k_short = key("corrupt-short");
        let k_trunc = key("corrupt-trunc");
        let obj = CacheObject {
            meta: (
                Bytes::from_static(b"header0"),
                Bytes::from_static(b"header1"),
            ),
            body: Bytes::from_static(b"body-bytes"),
        };
        cache.put(&k_short, b"ns", obj.clone()).await.unwrap();
        cache.put(&k_trunc, b"ns", obj).await.unwrap();

        let p_short = cache.get_file_path(&k_short, "ns");
        let p_trunc = cache.get_file_path(&k_trunc, "ns");
        // Overwrite with < 8 bytes and with header claiming more bytes than present.
        let full = std::fs::read(&p_trunc).unwrap();
        std::fs::write(&p_short, &full[..4]).unwrap();
        std::fs::write(&p_trunc, &full[..10]).unwrap();

        // Reload so `current_size` matches the corrupt files on disk (14 bytes).
        let cache = FileCache::new(&cfg).unwrap();
        assert_eq!(14, cache.current_size.load(Ordering::Relaxed));

        let new_meta = (Bytes::from_static(b"n0"), Bytes::from_static(b"n1"));
        assert_eq!(
            false,
            cache
                .update_meta(&k_short, b"ns", new_meta.clone())
                .await
                .unwrap()
        );
        assert_eq!(false, p_short.exists());
        assert_eq!(10, cache.current_size.load(Ordering::Relaxed));

        assert_eq!(
            false,
            cache.update_meta(&k_trunc, b"ns", new_meta).await.unwrap()
        );
        assert_eq!(false, p_trunc.exists());
        assert_eq!(0, cache.current_size.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_put_creates_nested_dirs_lazily_on_not_found() {
        let dir = tempdir().unwrap();
        let cache = FileCache::new(&format!(
            "{}?levels=1:2&max_size=1mb",
            dir.path().to_str().unwrap()
        ))
        .unwrap();
        let k = key("nested");
        let obj1 = CacheObject {
            meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
            body: Bytes::from_static(b"first-body"),
        };
        let obj2 = CacheObject {
            meta: (Bytes::from_static(b"m00"), Bytes::from_static(b"m11")),
            body: Bytes::from_static(b"second-body-longer"),
        };
        assert_eq!(false, dir.path().join("ns").exists());
        cache.put(&k, b"ns", obj1.clone()).await.unwrap();
        assert_eq!(true, cache.get_file_path(&k, "ns").exists());
        assert_eq!(Some(obj1), cache.get(&k, b"ns").await.unwrap());
        assert_eq!(22, cache.current_size.load(Ordering::Relaxed));

        cache.put(&k, b"ns", obj2.clone()).await.unwrap();
        assert_eq!(Some(obj2), cache.get(&k, b"ns").await.unwrap());
        assert_eq!(32, cache.current_size.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_cold_read_single_flight() {
        let dir = tempdir().unwrap();
        let cfg_no_hot =
            format!("{}?cache_max=0", dir.path().to_str().unwrap());
        let writer = FileCache::new(&cfg_no_hot).unwrap();
        let k = key("single-flight");
        let obj = CacheObject {
            meta: (Bytes::from_static(b"sf0"), Bytes::from_static(b"sf1")),
            body: Bytes::from(vec![42u8; 32 * 1024]),
        };
        writer.put(&k, b"ns", obj.clone()).await.unwrap();

        let file_path = writer.get_file_path(&k, "ns");
        let three_days_ago =
            SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
        set_atime(&file_path, three_days_ago);

        async fn release_once_followers_subscribed(
            cache: &FileCache,
            file_path: &Path,
            expected_followers: usize,
            mut entered_rx: watch::Receiver<bool>,
            release_tx: watch::Sender<bool>,
        ) {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !*entered_rx.borrow_and_update() {
                    entered_rx.changed().await.unwrap();
                }
                while cache.cold_read_receiver_count(file_path)
                    < expected_followers
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("followers should subscribe to in-flight cold read");
            let _ = release_tx.send(true);
        }

        // Concurrent cold reads with `cache_max=0` (no hot-layer shortcut)
        // coalesce onto a single disk read while updating `touch`.
        // `ColdReadGate` deterministically holds the leader's in-flight slot
        // open until all 7 followers subscribe, avoiding reliance on
        // `spawn_blocking` scheduling before followers reach `.await`.
        let reader = FileCache::new(&cfg_no_hot).unwrap();
        let (entered_rx, release_tx) = reader.install_cold_read_gate();
        let (r1, r2, r3, r4, r5, r6, r7, r8, ()) = tokio::join!(
            reader.get(&k, b"ns"),
            reader.get(&k, b"ns"),
            reader.get(&k, b"ns"),
            reader.get(&k, b"ns"),
            reader.get(&k, b"ns"),
            reader.get(&k, b"ns"),
            reader.get(&k, b"ns"),
            reader.get(&k, b"ns"),
            release_once_followers_subscribed(
                &reader, &file_path, 7, entered_rx, release_tx,
            ),
        );
        for res in [r1, r2, r3, r4, r5, r6, r7, r8] {
            assert_eq!(obj, res.unwrap().unwrap());
        }
        assert_eq!(1, reader.cold_disk_reads.load(Ordering::Relaxed));
        for _ in 0..200 {
            if std::fs::metadata(&file_path).unwrap().accessed().unwrap()
                > three_days_ago + Duration::from_secs(3600)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            true,
            std::fs::metadata(&file_path).unwrap().accessed().unwrap()
                > three_days_ago + Duration::from_secs(3600),
            "file access time was not updated after coalesced cold read"
        );

        // Multi-task concurrent reads with hot layer enabled also coalesce and
        // populate the hot layer for subsequent hits.
        let cfg_hot = format!("{}?cache_max=100", dir.path().to_str().unwrap());
        let hot_reader = Arc::new(FileCache::new(&cfg_hot).unwrap());
        let (entered_rx, release_tx) = hot_reader.install_cold_read_gate();
        let barrier = Arc::new(tokio::sync::Barrier::new(16));
        let mut handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let hot_reader = hot_reader.clone();
            let barrier = barrier.clone();
            let k = k.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                hot_reader.get(&k, b"ns").await
            }));
        }
        release_once_followers_subscribed(
            &hot_reader,
            &file_path,
            15,
            entered_rx,
            release_tx,
        )
        .await;
        for handle in handles {
            assert_eq!(obj, handle.await.unwrap().unwrap().unwrap());
        }
        assert_eq!(1, hot_reader.cold_disk_reads.load(Ordering::Relaxed));
        assert_eq!(Some(obj.clone()), hot_reader.get(&k, b"ns").await.unwrap());
        assert_eq!(1, hot_reader.cold_disk_reads.load(Ordering::Relaxed));

        // Leader cancellation wakes followers cleanly and lets them re-elect a leader.
        let ColdReadRole::Leader(leader_guard) =
            reader.acquire_cold_read_role(&file_path)
        else {
            panic!("expected Leader");
        };
        let ColdReadRole::Follower(mut rx) =
            reader.acquire_cold_read_role(&file_path)
        else {
            panic!("expected Follower");
        };
        drop(leader_guard);
        assert_eq!(true, wait_cold_read(&mut rx).await.is_none());
        assert_eq!(Some(obj), reader.get(&k, b"ns").await.unwrap());
    }

    #[tokio::test]
    async fn test_lookup_hit_cold_large_disk_object() {
        use super::super::http_cache::{
            CompleteHit, DiskHit, HttpCache, is_hit_read_to_the_end,
        };
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheKey, CacheMeta, Storage};

        let dir = tempdir().unwrap();
        // `cache_file_max_weight = 4` (16 KiB) with 150 KiB body ensures cold disk path.
        let cfg = format!(
            "{}?cache_max=100&cache_file_max_weight=4",
            dir.path().to_str().unwrap()
        );
        let writer = FileCache::new(&cfg).unwrap();

        let now = SystemTime::now();
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("etag", "\"cold-disk\"").unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
        let (meta0, meta1) = meta.serialize().unwrap();
        let large_body: Vec<u8> =
            (0..150_000u32).map(|i| (i % 251) as u8).collect();
        let mut cache_key = CacheKey::new("ns", "/large-object");
        cache_key.user_tag = "ns".to_string();
        let combined = cache_key.combined();
        let large_obj = CacheObject {
            meta: (Bytes::from(meta0.clone()), Bytes::from(meta1.clone())),
            body: Bytes::from(large_body.clone()),
        };
        writer.put(&combined, b"ns", large_obj).await.unwrap();
        assert_eq!(true, writer.get_hot(&combined).is_none());

        let file_path = writer.get_file_path(&combined, "ns");
        let three_days_ago =
            SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
        set_atime(&file_path, three_days_ago);

        // Fresh FileCache with empty hot layer serves lazy `HitBody::Disk` and updates atime.
        let reader = Arc::new(FileCache::new(&cfg).unwrap());
        let (looked_meta, hit_body) =
            reader.lookup_hit(&combined, b"ns").await.unwrap().unwrap();
        assert_eq!(
            (Bytes::from(meta0.clone()), Bytes::from(meta1.clone())),
            looked_meta
        );
        let expected_offset = (8 + meta0.len() + meta1.len()) as u64;
        let HitBody::Disk {
            path,
            body_offset,
            body_len,
            file: disk_file,
        } = hit_body
        else {
            panic!("expected HitBody::Disk");
        };
        assert_eq!(file_path, path);
        assert_eq!(expected_offset, body_offset);
        assert_eq!(large_body.len(), body_len);
        assert_eq!(cfg!(unix), disk_file.is_some());
        drop(disk_file);
        assert_eq!(true, reader.get_hot(&combined).is_none());

        for _ in 0..200 {
            if std::fs::metadata(&file_path).unwrap().accessed().unwrap()
                > three_days_ago + Duration::from_secs(3600)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            true,
            std::fs::metadata(&file_path).unwrap().accessed().unwrap()
                > three_days_ago + Duration::from_secs(3600)
        );

        let http_cache: &'static HttpCache = Box::leak(Box::new(
            HttpCache::new(Some(reader.directory.clone()), reader.clone(), 0),
        ));
        let span = pingora::cache::trace::Span::inactive().handle();

        // 1. HEAD lookup does not read body bytes.
        let (head_meta, head_hit) =
            http_cache.lookup(&cache_key, &span).await.unwrap().unwrap();
        assert_eq!(
            Some(b"\"cold-disk\"".as_slice()),
            head_meta.headers().get("etag").map(|v| v.as_bytes())
        );
        assert_eq!(true, head_hit.as_any().downcast_ref::<DiskHit>().is_some());
        assert_eq!(false, is_hit_read_to_the_end(head_hit.as_any()));
        head_hit
            .finish(http_cache, &cache_key, &span)
            .await
            .unwrap();

        // 2. Range seek reads only the requested slice.
        let (_, mut range_hit) =
            http_cache.lookup(&cache_key, &span).await.unwrap().unwrap();
        assert_eq!(true, range_hit.can_seek());
        range_hit.seek(1000, Some(140_000)).unwrap();
        let mut range_buf = vec![];
        let mut range_ends = vec![];
        while let Some(piece) = range_hit.read_body().await.unwrap() {
            range_ends.push(is_hit_read_to_the_end(range_hit.as_any()));
            range_buf.extend_from_slice(&piece);
        }
        assert_eq!(vec![false, false, true], range_ends);
        assert_eq!(&large_body[1000..140_000], range_buf.as_slice());

        // 3. Full multi-chunk streaming read + `is_hit_read_to_the_end`.
        let (_, mut full_hit) =
            http_cache.lookup(&cache_key, &span).await.unwrap().unwrap();
        let mut full_buf = vec![];
        let mut full_ends = vec![];
        while let Some(piece) = full_hit.read_body().await.unwrap() {
            full_ends.push(is_hit_read_to_the_end(full_hit.as_any()));
            full_buf.extend_from_slice(&piece);
        }
        assert_eq!(vec![false, false, true], full_ends);
        assert_eq!(large_body, full_buf);

        // 4. Objects fitting the hot layer or <= 64 KiB load in one pass as `CompleteHit`.
        let hot_cfg = format!("{}?cache_max=100", dir.path().to_str().unwrap());
        let hot_reader = Arc::new(FileCache::new(&hot_cfg).unwrap());
        let mut medium_key = CacheKey::new("ns", "/medium-fits-hot");
        medium_key.user_tag = "ns".to_string();
        let medium_body: Vec<u8> =
            (0..80_000u32).map(|i| (i % 251) as u8).collect();
        let medium_obj = CacheObject {
            meta: (Bytes::from(meta0), Bytes::from(meta1)),
            body: Bytes::from(medium_body.clone()),
        };
        hot_reader
            .put(&medium_key.combined(), b"ns", medium_obj)
            .await
            .unwrap();
        hot_reader.remove_hot(&medium_key.combined());
        assert_eq!(true, hot_reader.get_hot(&medium_key.combined()).is_none());

        let hot_http: &'static HttpCache = Box::leak(Box::new(HttpCache::new(
            Some(hot_reader.directory.clone()),
            hot_reader.clone(),
            0,
        )));
        let (_, mut mem_hit) =
            hot_http.lookup(&medium_key, &span).await.unwrap().unwrap();
        assert_eq!(
            true,
            mem_hit.as_any().downcast_ref::<CompleteHit>().is_some()
        );
        assert_eq!(1, hot_reader.cold_disk_reads.load(Ordering::Relaxed));
        assert_eq!(true, hot_reader.get_hot(&medium_key.combined()).is_some());
        let mut mem_buf = vec![];
        while let Some(piece) = mem_hit.read_body().await.unwrap() {
            mem_buf.extend_from_slice(&piece);
        }
        assert_eq!(medium_body, mem_buf);
    }

    #[tokio::test]
    async fn test_lookup_hit_single_pass_small_and_fits_hot_coalescing() {
        let dir = tempdir().unwrap();

        // 1. Without TinyUFO (`cache_max=0`), `<= HIT_CHUNK_SIZE` cold hit reads
        //    meta + body in one pass (1 `cold_disk_reads`) and coalesces concurrent callers.
        let cfg_no_hot =
            format!("{}?cache_max=0", dir.path().to_str().unwrap());
        let writer = FileCache::new(&cfg_no_hot).unwrap();
        let small_key = key("single-pass-small");
        let small_obj = CacheObject {
            meta: (Bytes::from_static(b"s0"), Bytes::from_static(b"s1")),
            body: Bytes::from(vec![11u8; 16 * 1024]),
        };
        writer
            .put(&small_key, b"ns", small_obj.clone())
            .await
            .unwrap();
        let small_path = writer.get_file_path(&small_key, "ns");

        let reader_no_hot = Arc::new(FileCache::new(&cfg_no_hot).unwrap());
        let (entered_rx, release_tx) = reader_no_hot.install_cold_read_gate();
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let r = reader_no_hot.clone();
            let b = barrier.clone();
            let k = small_key.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                r.lookup_hit(&k, b"ns").await
            }));
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut rx = entered_rx;
            while !*rx.borrow_and_update() {
                rx.changed().await.unwrap();
            }
            while reader_no_hot.cold_read_receiver_count(&small_path) < 7 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("followers subscribed");
        let _ = release_tx.send(true);
        for handle in handles {
            let (meta, body) = handle.await.unwrap().unwrap().unwrap();
            assert_eq!(small_obj.meta, meta);
            assert_eq!(HitBody::Memory(small_obj.body.clone()), body);
        }
        assert_eq!(1, reader_no_hot.cold_disk_reads.load(Ordering::Relaxed));

        // 2. With TinyUFO (`cache_max=100`), a `fits_hot` > 64 KiB object
        //    coalesces concurrent `lookup_hit` calls into one disk read,
        //    populates TinyUFO once, and serves subsequent hits from memory.
        let cfg_hot = format!("{}?cache_max=100", dir.path().to_str().unwrap());
        let hot_writer = FileCache::new(&cfg_hot).unwrap();
        let hot_key = key("single-pass-hot");
        let hot_obj = CacheObject {
            meta: (Bytes::from_static(b"h0"), Bytes::from_static(b"h1")),
            body: Bytes::from(vec![29u8; 80 * 1024]),
        };
        hot_writer
            .put(&hot_key, b"ns", hot_obj.clone())
            .await
            .unwrap();
        let hot_path = hot_writer.get_file_path(&hot_key, "ns");

        let hot_reader = Arc::new(FileCache::new(&cfg_hot).unwrap());
        let (entered_rx, release_tx) = hot_reader.install_cold_read_gate();
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut hot_handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let r = hot_reader.clone();
            let b = barrier.clone();
            let k = hot_key.clone();
            hot_handles.push(tokio::spawn(async move {
                b.wait().await;
                r.lookup_hit(&k, b"ns").await
            }));
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut rx = entered_rx;
            while !*rx.borrow_and_update() {
                rx.changed().await.unwrap();
            }
            while hot_reader.cold_read_receiver_count(&hot_path) < 7 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("followers subscribed");
        let _ = release_tx.send(true);
        for handle in hot_handles {
            let (meta, body) = handle.await.unwrap().unwrap().unwrap();
            assert_eq!(hot_obj.meta, meta);
            assert_eq!(HitBody::Memory(hot_obj.body.clone()), body);
        }
        assert_eq!(1, hot_reader.cold_disk_reads.load(Ordering::Relaxed));
        assert_eq!(true, hot_reader.get_hot(&hot_key).is_some());

        // Subsequent hit serves from TinyUFO without touching disk.
        let (meta, body) = hot_reader
            .lookup_hit(&hot_key, b"ns")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hot_obj.meta, meta);
        assert_eq!(HitBody::Memory(hot_obj.body), body);
        assert_eq!(1, hot_reader.cold_disk_reads.load(Ordering::Relaxed));

        // 3. Large disk-streamed object (> HIT_CHUNK_SIZE and !fits_hot) coalesces
        //    8 concurrent `lookup_hit` callers into one metadata disk read and shares
        //    the opened `Arc<File>` across `HitBody::Disk` followers.
        let cfg_disk = format!(
            "{}?cache_max=100&cache_file_max_weight=4",
            dir.path().to_str().unwrap()
        );
        let disk_writer = FileCache::new(&cfg_disk).unwrap();
        let disk_key = key("single-pass-disk");
        let disk_body: Vec<u8> =
            (0..150_000u32).map(|i| (i % 241) as u8).collect();
        let disk_obj = CacheObject {
            meta: (Bytes::from_static(b"d0"), Bytes::from_static(b"d1")),
            body: Bytes::from(disk_body.clone()),
        };
        disk_writer
            .put(&disk_key, b"ns", disk_obj.clone())
            .await
            .unwrap();
        let disk_path = disk_writer.get_file_path(&disk_key, "ns");

        let disk_reader = Arc::new(FileCache::new(&cfg_disk).unwrap());
        let (entered_rx, release_tx) = disk_reader.install_cold_read_gate();
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut disk_handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let r = disk_reader.clone();
            let b = barrier.clone();
            let k = disk_key.clone();
            disk_handles.push(tokio::spawn(async move {
                b.wait().await;
                r.lookup_hit(&k, b"ns").await
            }));
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut rx = entered_rx;
            while !*rx.borrow_and_update() {
                rx.changed().await.unwrap();
            }
            while disk_reader.cold_read_receiver_count(&disk_path) < 7 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("disk followers subscribed");
        let _ = release_tx.send(true);
        for handle in disk_handles {
            let (meta, body) = handle.await.unwrap().unwrap().unwrap();
            assert_eq!(disk_obj.meta, meta);
            let HitBody::Disk {
                body_offset,
                body_len,
                file,
                ..
            } = body
            else {
                panic!("expected HitBody::Disk");
            };
            assert_eq!(12, body_offset);
            assert_eq!(disk_body.len(), body_len);
            assert_eq!(cfg!(unix), file.is_some());
        }
        assert_eq!(1, disk_reader.cold_disk_reads.load(Ordering::Relaxed));
        assert_eq!(true, disk_reader.get_hot(&disk_key).is_none());
    }

    #[test]
    fn test_pending_touches_capped_at_max() {
        let dir = tempdir().unwrap();
        let cfg = format!("{}?cache_max=10", dir.path().to_str().unwrap());
        let cache = FileCache::new(&cfg).unwrap();

        // Simulate an already-active flush task so `schedule_touch_flush`
        // queues hints without spawning/flushing while we saturate the cap.
        cache.touch_flushing.store(true, Ordering::SeqCst);
        for idx in 0..(MAX_PENDING_TOUCHES + 256) {
            cache.schedule_touch_flush(PathBuf::from(format!("touch-{idx}")));
        }
        assert_eq!(MAX_PENDING_TOUCHES, cache.pending_touches.lock().len());

        cache.touch_flushing.store(false, Ordering::SeqCst);
        flush_pending_touches_sync(&cache.pending_touches);
        assert_eq!(0, cache.pending_touches.lock().len());
    }

    #[tokio::test]
    async fn test_lookup_hit_truncated_file_is_miss_and_removed() {
        let dir = tempdir().unwrap();
        let cfg = format!(
            "{}?cache_max=0&max_size=1mb",
            dir.path().to_str().unwrap()
        );
        let cache = FileCache::new(&cfg).unwrap();

        let k_short = key("lookup-short");
        let k_trunc = key("lookup-trunc");
        let obj = CacheObject {
            meta: (
                Bytes::from_static(b"header0"),
                Bytes::from_static(b"header1"),
            ),
            body: Bytes::from(vec![7u8; 100_000]),
        };
        cache.put(&k_short, b"ns", obj.clone()).await.unwrap();
        cache.put(&k_trunc, b"ns", obj).await.unwrap();

        let p_short = cache.get_file_path(&k_short, "ns");
        let p_trunc = cache.get_file_path(&k_trunc, "ns");
        let full = std::fs::read(&p_trunc).unwrap();
        std::fs::write(&p_short, &full[..4]).unwrap();
        std::fs::write(&p_trunc, &full[..12]).unwrap();

        let cache = FileCache::new(&cfg).unwrap();
        assert_eq!(16, cache.current_size.load(Ordering::Relaxed));

        assert_eq!(
            true,
            cache.lookup_hit(&k_short, b"ns").await.unwrap().is_none()
        );
        assert_eq!(false, p_short.exists());
        assert_eq!(12, cache.current_size.load(Ordering::Relaxed));

        assert_eq!(
            true,
            cache.lookup_hit(&k_trunc, b"ns").await.unwrap().is_none()
        );
        assert_eq!(false, p_trunc.exists());
        assert_eq!(0, cache.current_size.load(Ordering::Relaxed));
    }

    fn count_tmp_files(dir: &Path) -> usize {
        WalkDir::new(dir)
            .into_iter()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry.file_type().is_file()
                    && entry.file_name().to_string_lossy().ends_with(".tmp")
            })
            .count()
    }

    #[tokio::test]
    async fn test_bounded_startup_scan_resyncs_in_background() {
        let dir = tempdir().unwrap();
        let cfg = format!(
            "{}?cache_max=0&max_size=10mb",
            dir.path().to_str().unwrap()
        );
        let writer = FileCache::new(&cfg).unwrap();
        let obj = CacheObject {
            meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
            body: Bytes::from(vec![9u8; 1024]),
        };
        let file_len = (8 + 2 + 2 + 1024) as u64;
        for idx in 0..10 {
            writer
                .put(&key(&format!("b{idx}")), b"", obj.clone())
                .await
                .unwrap();
        }
        assert_eq!(10 * file_len, writer.current_size.load(Ordering::Relaxed));

        let reader = FileCache::new_with_scan_limit(&cfg, 3).unwrap();
        assert_eq!(true, reader.size_scan_pending.load(Ordering::Relaxed));
        assert_eq!(
            true,
            reader.current_size.load(Ordering::Relaxed) < 10 * file_len
        );

        assert_eq!(
            true,
            reader.get(&key("missing"), b"").await.unwrap().is_none()
        );
        for _ in 0..200 {
            if reader.current_size.load(Ordering::Relaxed) == 10 * file_len
                && !reader.size_scan_pending.load(Ordering::Relaxed)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(false, reader.size_scan_pending.load(Ordering::Relaxed));
        assert_eq!(10 * file_len, reader.current_size.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_touch_batch_flushed_before_clear() {
        let dir = tempdir().unwrap();
        let cfg = format!("{}?cache_max=100", dir.path().to_str().unwrap());
        let cache = FileCache::new(&cfg).unwrap();
        let obj = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from_static(b"hot-body"),
        };
        let name = key("flush-before-clear");
        cache.put(&name, b"", obj.clone()).await.unwrap();
        let file = cache.get_file_path(&name, "");
        let three_days_ago =
            SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
        set_atime(&file, three_days_ago);

        // Hot hit queues `touch` into `pending_touches` (50ms delay).
        assert_eq!(Some(obj), cache.get(&name, b"").await.unwrap());
        // Calling `clear` immediately flushes `pending_touches` before reading atime.
        let stats = cache
            .clear(SystemTime::now() - Duration::from_secs(48 * 3600))
            .await
            .unwrap();
        assert_eq!(0, stats.success);
        assert_eq!(true, file.exists());
    }

    #[tokio::test]
    async fn test_streaming_large_miss_round_trip_known_and_unknown_len() {
        use super::super::http_cache::{DiskHit, HttpCache};
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::storage::MissFinishType;
        use pingora::cache::{CacheKey, CacheMeta, Storage};

        let dir = tempdir().unwrap();
        let cfg = format!(
            "{}?cache_max=100&cache_file_max_weight=4&max_size=2mb",
            dir.path().to_str().unwrap()
        );
        let file_cache = Arc::new(FileCache::new(&cfg).unwrap());
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(
                Some(file_cache.directory.clone()),
                file_cache.clone(),
                0,
            )));
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        // 1. Known Content-Length > cache_file_max_weight (16 KiB) & >= 64 KiB,
        //    also overwriting a stale small entry in the hot layer.
        let known_key = CacheKey::new("/stream-known", "ns");
        file_cache
            .put(
                &known_key.combined(),
                b"ns",
                CacheObject {
                    meta: (
                        Bytes::from_static(b"old0"),
                        Bytes::from_static(b"old1"),
                    ),
                    body: Bytes::from_static(b"stale-small"),
                },
            )
            .await
            .unwrap();
        assert_eq!(true, file_cache.get_hot(&known_key.combined()).is_some());

        let known_body: Vec<u8> =
            (0..280_000u32).map(|i| (i % 251) as u8).collect();
        let mut known_resp =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        known_resp
            .insert_header("content-length", known_body.len().to_string())
            .unwrap();
        known_resp
            .insert_header("etag", "\"stream-known\"")
            .unwrap();
        let known_meta = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            known_resp,
        );
        let (km0, km1) = known_meta.serialize().unwrap();

        let mut known_miss = http_cache
            .get_miss_handler(&known_key, &known_meta, &span)
            .await
            .unwrap();
        for chunk in [
            &known_body[..1000],
            &known_body[1000..66_536],
            &known_body[66_536..216_536],
            &known_body[216_536..],
        ] {
            known_miss
                .write_body(Bytes::copy_from_slice(chunk), false)
                .await
                .unwrap();
        }
        let finish = known_miss.finish().await.unwrap();
        match finish {
            MissFinishType::Created(size) => {
                assert_eq!(known_body.len() + km0.len() + km1.len(), size);
            },
            _ => panic!("expected MissFinishType::Created"),
        }
        assert_eq!(0, file_cache.stats().unwrap().writing);
        assert_eq!(0, count_tmp_files(dir.path()));
        assert_eq!(true, file_cache.get_hot(&known_key.combined()).is_none());

        let known_file_len = std::fs::metadata(
            file_cache.get_file_path(&known_key.combined(), "ns"),
        )
        .unwrap()
        .len();
        assert_eq!(
            known_file_len,
            file_cache.current_size.load(Ordering::Relaxed)
        );

        let (looked_meta, mut known_hit) =
            http_cache.lookup(&known_key, &span).await.unwrap().unwrap();
        assert_eq!(
            Some(b"\"stream-known\"".as_slice()),
            looked_meta.headers().get("etag").map(|v| v.as_bytes())
        );
        assert_eq!(
            true,
            known_hit.as_any().downcast_ref::<DiskHit>().is_some()
        );
        let mut read_known = Vec::new();
        while let Some(piece) = known_hit.read_body().await.unwrap() {
            read_known.extend_from_slice(&piece);
        }
        assert_eq!(known_body, read_known);

        // 2. Unknown Content-Length spilling past 64 KiB across small chunks.
        let unknown_key = CacheKey::new("/stream-unknown", "ns");
        let unknown_body: Vec<u8> =
            (0..200_000u32).map(|i| ((i * 7) % 253) as u8).collect();
        let mut unknown_resp =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        unknown_resp
            .insert_header("etag", "\"stream-unknown\"")
            .unwrap();
        let unknown_meta = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            unknown_resp,
        );
        let (um0, um1) = unknown_meta.serialize().unwrap();

        let mut unknown_miss = http_cache
            .get_miss_handler(&unknown_key, &unknown_meta, &span)
            .await
            .unwrap();
        for chunk in unknown_body.chunks(30_000) {
            unknown_miss
                .write_body(Bytes::copy_from_slice(chunk), false)
                .await
                .unwrap();
        }
        let finish = unknown_miss.finish().await.unwrap();
        match finish {
            MissFinishType::Created(size) => {
                assert_eq!(unknown_body.len() + um0.len() + um1.len(), size);
            },
            _ => panic!("expected MissFinishType::Created"),
        }
        assert_eq!(0, file_cache.stats().unwrap().writing);
        assert_eq!(0, count_tmp_files(dir.path()));

        let unknown_file_len = std::fs::metadata(
            file_cache.get_file_path(&unknown_key.combined(), "ns"),
        )
        .unwrap()
        .len();
        assert_eq!(
            known_file_len + unknown_file_len,
            file_cache.current_size.load(Ordering::Relaxed)
        );

        let (looked_meta, mut unknown_hit) = http_cache
            .lookup(&unknown_key, &span)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            Some(b"\"stream-unknown\"".as_slice()),
            looked_meta.headers().get("etag").map(|v| v.as_bytes())
        );
        assert_eq!(
            true,
            unknown_hit.as_any().downcast_ref::<DiskHit>().is_some()
        );
        let mut read_unknown = Vec::new();
        while let Some(piece) = unknown_hit.read_body().await.unwrap() {
            read_unknown.extend_from_slice(&piece);
        }
        assert_eq!(unknown_body, read_unknown);
    }

    #[tokio::test]
    async fn test_streaming_miss_drop_cleans_up_tmp_and_writing() {
        use super::super::http_cache::HttpCache;
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheKey, CacheMeta, Storage};

        let dir = tempdir().unwrap();
        let cfg = format!(
            "{}?cache_max=100&cache_file_max_weight=4&max_size=2mb",
            dir.path().to_str().unwrap()
        );
        let file_cache = Arc::new(FileCache::new(&cfg).unwrap());
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(
                Some(file_cache.directory.clone()),
                file_cache.clone(),
                0,
            )));
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        let cache_key = CacheKey::new("/abort-mid-stream", "ns");
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("content-length", "300000").unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);

        let mut miss = http_cache
            .get_miss_handler(&cache_key, &meta, &span)
            .await
            .unwrap();
        assert_eq!(1, file_cache.stats().unwrap().writing);
        assert_eq!(1, count_tmp_files(dir.path()));

        miss.write_body(Bytes::from(vec![3u8; 140_000]), false)
            .await
            .unwrap();
        assert_eq!(1, file_cache.stats().unwrap().writing);
        assert_eq!(1, count_tmp_files(dir.path()));

        drop(miss);
        assert_eq!(0, file_cache.stats().unwrap().writing);
        assert_eq!(0, count_tmp_files(dir.path()));
        assert_eq!(
            false,
            file_cache
                .get_file_path(&cache_key.combined(), "ns")
                .exists()
        );
        assert_eq!(0, file_cache.current_size.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_streaming_miss_exceeds_max_size_cleans_up() {
        use super::super::http_cache::HttpCache;
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheKey, CacheMeta, Storage};

        let dir = tempdir().unwrap();
        let cfg = format!(
            "{}?cache_max=0&max_size=150000",
            dir.path().to_str().unwrap()
        );
        let file_cache = Arc::new(FileCache::new(&cfg).unwrap());
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(
                Some(file_cache.directory.clone()),
                file_cache.clone(),
                0,
            )));
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        let keep_key = key("keep-existing");
        let keep_obj = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from(vec![1u8; 10_000]),
        };
        file_cache.put(&keep_key, b"ns", keep_obj).await.unwrap();
        let kept_size = file_cache.current_size.load(Ordering::Relaxed);

        // 1. Known Content-Length exceeding max_size skips without creating `.tmp` or evicting.
        let known_big = CacheKey::new("/too-big-known", "ns");
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("content-length", "200000").unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
        let mut miss = http_cache
            .get_miss_handler(&known_big, &meta, &span)
            .await
            .unwrap();
        miss.write_body(Bytes::from(vec![2u8; 200_000]), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();
        assert_eq!(0, file_cache.stats().unwrap().writing);
        assert_eq!(0, count_tmp_files(dir.path()));
        assert_eq!(
            false,
            file_cache
                .get_file_path(&known_big.combined(), "ns")
                .exists()
        );
        assert_eq!(true, file_cache.get_file_path(&keep_key, "ns").exists());
        assert_eq!(kept_size, file_cache.current_size.load(Ordering::Relaxed));

        // 2. Unknown Content-Length crossing max_size mid-stream aborts and removes `.tmp`.
        let unknown_big = CacheKey::new("/too-big-unknown", "ns");
        let resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
        let mut miss = http_cache
            .get_miss_handler(&unknown_big, &meta, &span)
            .await
            .unwrap();
        for _ in 0..5 {
            miss.write_body(Bytes::from(vec![4u8; 40_000]), false)
                .await
                .unwrap();
        }
        miss.finish().await.unwrap();
        assert_eq!(0, file_cache.stats().unwrap().writing);
        assert_eq!(0, count_tmp_files(dir.path()));
        assert_eq!(
            false,
            file_cache
                .get_file_path(&unknown_big.combined(), "ns")
                .exists()
        );
        assert_eq!(true, file_cache.get_file_path(&keep_key, "ns").exists());
        assert_eq!(kept_size, file_cache.current_size.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_file_cache_find_keys_by_tags_cold_header_only() {
        use super::super::http_cache::HttpCache;
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheKey, CacheMeta};

        let dir = tempdir().unwrap();
        let cfg =
            format!("{}?cache_max=0&levels=1:2", dir.path().to_str().unwrap());
        let file_cache = Arc::new(FileCache::new(&cfg).unwrap());
        let now = SystemTime::now();

        let seed_disk = async |primary: &str, ns: &str, tags: &str| {
            let key = CacheKey::new(primary, ns);
            let mut resp =
                pingora::http::ResponseHeader::build(200, None).unwrap();
            if !tags.is_empty() {
                resp.insert_header("cache-tag", tags).unwrap();
            }
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let (m0, m1) = meta.serialize().unwrap();
            let obj = CacheObject {
                meta: (Bytes::from(m0), Bytes::from(m1)),
                body: Bytes::from(vec![7u8; 100_000]),
            };
            file_cache
                .put(&key.combined(), ns.as_bytes(), obj)
                .await
                .unwrap();
            key
        };

        let k_a1 = seed_disk("ns-aGET:a.com/1", "ns-a", "news, featured").await;
        let _k_a2 = seed_disk("ns-aGET:a.com/2", "ns-a", "sports").await;
        let k_b1 = seed_disk("ns-bGET:b.com/1", "ns-b", "news").await;
        let k_empty = seed_disk("GET:c.com/1", "", "news").await;

        // Place a truncated file in ns-a to verify corrupt files are skipped safely.
        let corrupt_path = file_cache.get_file_path(&key("corrupt"), "ns-a");
        std::fs::create_dir_all(corrupt_path.parent().unwrap()).unwrap();
        std::fs::write(&corrupt_path, b"short").unwrap();

        // Simulate cold restart with fresh FileCache + fresh HttpCache (empty meta_index).
        let cold = Arc::new(FileCache::new(&cfg).unwrap());
        let found_a = cold
            .find_keys_by_tags(Some("ns-a"), &["news".to_string()])
            .await
            .unwrap();
        assert_eq!(vec![(k_a1.combined(), "ns-a".to_string())], found_a);

        let found_empty = cold
            .find_keys_by_tags(Some(""), &["news".to_string()])
            .await
            .unwrap();
        assert_eq!(vec![(k_empty.combined(), "".to_string())], found_empty);

        let found_all = cold
            .find_keys_by_tags(None, &["news".to_string()])
            .await
            .unwrap();
        assert_eq!(3, found_all.len());

        // `HttpCache::purge_by_tags` on a fresh instance still finds and removes cold entries on disk.
        let http_cache =
            HttpCache::new(Some(cold.directory.clone()), cold.clone(), 0);
        let purged = http_cache
            .purge_by_tags(Some("ns-a"), &["news".to_string()])
            .await
            .unwrap();
        assert_eq!(1, purged.len());
        assert_eq!(k_a1.combined(), purged[0].key);
        assert!(cold.get(&k_a1.combined(), b"ns-a").await.unwrap().is_none());
        assert!(cold.get(&k_b1.combined(), b"ns-b").await.unwrap().is_some());
        assert!(cold.get(&k_empty.combined(), b"").await.unwrap().is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_disk_hit_survives_update_meta_offset_shift() {
        use super::super::http_cache::{DiskHit, HttpCache};
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::storage::HandleHit;
        use pingora::cache::{CacheKey, CacheMeta, Storage};

        let dir = tempdir().unwrap();
        let cfg = format!("{}?cache_max=0", dir.path().to_str().unwrap());
        let cache = Arc::new(FileCache::new(&cfg).unwrap());
        let now = SystemTime::now();
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("etag", "\"v1\"").unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
        let (m0, m1) = meta.serialize().unwrap();

        let body: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
        let mut cache_key = CacheKey::new("ns", "/race-update-meta");
        cache_key.user_tag = "ns".to_string();
        let combined = cache_key.combined();
        cache
            .put(
                &combined,
                b"ns",
                CacheObject {
                    meta: (Bytes::from(m0.clone()), Bytes::from(m1.clone())),
                    body: Bytes::from(body.clone()),
                },
            )
            .await
            .unwrap();
        let file_path = cache.get_file_path(&combined, "ns");
        let original_len = std::fs::metadata(&file_path).unwrap().len();

        // 1. Direct `lookup_hit` -> `DiskHit::from_file`, then `update_meta`
        //    grows metadata by > 128 bytes (atomic rename shifts `body_offset`).
        let (_, hit_body) =
            cache.lookup_hit(&combined, b"ns").await.unwrap().unwrap();
        let HitBody::Disk {
            path,
            body_offset,
            body_len,
            file,
        } = hit_body
        else {
            panic!("expected HitBody::Disk");
        };
        assert_eq!(true, file.is_some());
        let mut hit = DiskHit::from_file(path, file, body_offset, body_len);

        let bigger_meta = (
            Bytes::from(vec![b'M'; m0.len() + 160]),
            Bytes::from(vec![b'N'; m1.len() + 160]),
        );
        assert_eq!(
            true,
            cache
                .update_meta(&combined, b"ns", bigger_meta)
                .await
                .unwrap()
        );
        assert_eq!(
            true,
            std::fs::metadata(&file_path).unwrap().len() >= original_len + 128
        );

        let mut full_read = Vec::with_capacity(body.len());
        while let Some(piece) = hit.read_body().await.unwrap() {
            full_read.extend_from_slice(&piece);
        }
        assert_eq!(body, full_read);

        // 2. Range seek after `HttpCache::update_meta` with larger serialized
        //    headers (>128B growth after header compression) must still seek
        //    relative to the retained fd's original offset.
        let http_cache: &'static HttpCache = Box::leak(Box::new(
            HttpCache::new(Some(cache.directory.clone()), cache.clone(), 0),
        ));
        let span = pingora::cache::trace::Span::inactive().handle();
        // Restore valid `CacheMeta` before `HttpCache::lookup` deserializes it.
        http_cache
            .update_meta(&cache_key, &meta, &span)
            .await
            .unwrap();
        let (_, mut range_hit) =
            http_cache.lookup(&cache_key, &span).await.unwrap().unwrap();
        let len_before_range_update =
            std::fs::metadata(&file_path).unwrap().len();

        let mut even_larger_resp =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let noisy_header: String = (0..512)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                char::from(b'a' + ((state >> 32) % 26) as u8)
            })
            .collect();
        even_larger_resp
            .insert_header("x-large-meta", noisy_header)
            .unwrap();
        let even_larger_meta = CacheMeta::new(
            now + Duration::from_secs(180),
            now,
            0,
            0,
            even_larger_resp,
        );
        http_cache
            .update_meta(&cache_key, &even_larger_meta, &span)
            .await
            .unwrap();
        assert_eq!(
            true,
            std::fs::metadata(&file_path).unwrap().len()
                >= len_before_range_update + 128
        );
        range_hit.seek(1_024, Some(100_000)).unwrap();
        let mut range_read = Vec::new();
        while let Some(piece) = range_hit.read_body().await.unwrap() {
            range_read.extend_from_slice(&piece);
        }
        assert_eq!(&body[1_024..100_000], range_read.as_slice());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_disk_hit_survives_unlink_after_lookup() {
        use super::super::http_cache::DiskHit;
        use pingora::cache::storage::HandleHit;

        let dir = tempdir().unwrap();
        let cfg = format!("{}?cache_max=0", dir.path().to_str().unwrap());
        let cache = FileCache::new(&cfg).unwrap();
        let body: Vec<u8> = (0..150_000u32).map(|i| (i % 241) as u8).collect();

        let k_remove = key("unlink-remove");
        cache
            .put(
                &k_remove,
                b"ns",
                CacheObject {
                    meta: (
                        Bytes::from_static(b"meta0"),
                        Bytes::from_static(b"meta1"),
                    ),
                    body: Bytes::from(body.clone()),
                },
            )
            .await
            .unwrap();
        let remove_path = cache.get_file_path(&k_remove, "ns");
        let (_, hit_body) =
            cache.lookup_hit(&k_remove, b"ns").await.unwrap().unwrap();
        let HitBody::Disk {
            path,
            body_offset,
            body_len,
            file,
        } = hit_body
        else {
            panic!("expected HitBody::Disk");
        };
        let mut hit = DiskHit::from_file(path, file, body_offset, body_len);

        // Unlink via `remove` before reading any body bytes.
        cache.remove(&k_remove, b"ns").await.unwrap();
        assert_eq!(false, remove_path.exists());

        let mut read_after_remove = Vec::with_capacity(body.len());
        while let Some(piece) = hit.read_body().await.unwrap() {
            read_after_remove.extend_from_slice(&piece);
        }
        assert_eq!(body, read_after_remove);

        // Also verify eviction via `clear` after `lookup_hit` keeps the body readable.
        let k_clear = key("unlink-clear");
        cache
            .put(
                &k_clear,
                b"ns",
                CacheObject {
                    meta: (
                        Bytes::from_static(b"meta0"),
                        Bytes::from_static(b"meta1"),
                    ),
                    body: Bytes::from(body.clone()),
                },
            )
            .await
            .unwrap();
        let clear_path = cache.get_file_path(&k_clear, "ns");
        let (_, hit_body_clear) =
            cache.lookup_hit(&k_clear, b"ns").await.unwrap().unwrap();
        let HitBody::Disk {
            path,
            body_offset,
            body_len,
            file,
        } = hit_body_clear
        else {
            panic!("expected HitBody::Disk");
        };
        let mut hit_clear =
            DiskHit::from_file(path, file, body_offset, body_len);

        let stats = cache
            .clear(SystemTime::now() + Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(1, stats.success);
        assert_eq!(false, clear_path.exists());

        let mut read_after_clear = Vec::with_capacity(body.len());
        while let Some(piece) = hit_clear.read_body().await.unwrap() {
            read_after_clear.extend_from_slice(&piece);
        }
        assert_eq!(body, read_after_clear);
    }

    #[tokio::test]
    async fn test_background_full_size_scan_triggers_eviction_over_max_size() {
        let dir = tempdir().unwrap();
        let setup_cfg = format!(
            "{}?cache_max=0&max_size=10mb",
            dir.path().to_str().unwrap()
        );
        let writer = FileCache::new(&setup_cfg).unwrap();
        let obj = CacheObject {
            meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
            body: Bytes::from(vec![5u8; 20_000]),
        };
        let file_len = (8 + 2 + 2 + 20_000) as u64;
        let now = SystemTime::now();
        for idx in 0..10 {
            let k = key(&format!("evict-{idx}"));
            writer.put(&k, b"", obj.clone()).await.unwrap();
            let age = if idx < 6 { 120 } else { 5 };
            set_atime(
                writer.get_file_path(&k, ""),
                now - Duration::from_secs(age),
            );
        }
        let initial_disk_bytes = 10 * file_len;
        assert_eq!(
            initial_disk_bytes,
            writer.current_size.load(Ordering::Relaxed)
        );

        // Re-open with tight max_size (100_000) and scan_limit = 3 so the
        // initial bounded walk undercounts (~60_000 < 100_000).
        let tight_max = 100_000u64;
        let bounded_cfg = format!(
            "{}?cache_max=0&max_size={tight_max}",
            dir.path().to_str().unwrap()
        );
        let reader = FileCache::new_with_scan_limit(&bounded_cfg, 3).unwrap();
        assert_eq!(true, reader.size_scan_pending.load(Ordering::Acquire));
        assert_eq!(
            true,
            reader.current_size.load(Ordering::Relaxed) < tight_max
        );

        // Trigger background `maybe_schedule_full_size_scan` via `get`.
        assert_eq!(
            true,
            reader.get(&key("missing"), b"").await.unwrap().is_none()
        );
        for _ in 0..200 {
            if !reader.size_scan_pending.load(Ordering::Acquire)
                && !reader.evicting.load(Ordering::Acquire)
                && reader.current_size.load(Ordering::Relaxed)
                    == initial_disk_bytes
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(false, reader.size_scan_pending.load(Ordering::Acquire));
        assert_eq!(
            initial_disk_bytes,
            reader.current_size.load(Ordering::Relaxed)
        );

        // Now even a small `put` observes the resynced `current_size > max_size`
        // and evicts oldest files back within `max_size`.
        let small = CacheObject {
            meta: (Bytes::from_static(b"s0"), Bytes::from_static(b"s1")),
            body: Bytes::from(vec![7u8; 1024]),
        };
        let trigger_key = key("trigger");
        reader.put(&trigger_key, b"", small).await.unwrap();

        let after_size = reader.current_size.load(Ordering::Relaxed);
        assert_eq!(
            true,
            after_size <= tight_max,
            "expected eviction below {tight_max}, got {after_size}"
        );
        assert_eq!(after_size, measure_dir_size(dir.path().to_str().unwrap()));
        assert_eq!(true, reader.get_file_path(&trigger_key, "").exists());
        // Oldest entries (idx 0..6) should have been evicted before newer ones.
        let remaining_old = (0..6)
            .filter(|idx| {
                reader
                    .get_file_path(&key(&format!("evict-{idx}")), "")
                    .exists()
            })
            .count();
        assert_eq!(
            true,
            remaining_old < 6,
            "expected oldest entries to be evicted"
        );
    }

    #[tokio::test]
    async fn test_file_cache_tracks_size_without_max_size_inspect_cold_and_clear_all()
     {
        let dir = tempdir().unwrap();
        let dir_str = dir.path().to_str().unwrap();
        let cfg = format!("{dir_str}?cache_max=100&max_size=0");
        let writer = FileCache::new(&cfg).unwrap();

        // Non-cache file should survive `clear_all`.
        let marker_file = dir.path().join("notes.txt");
        std::fs::write(&marker_file, b"keep-me").unwrap();

        let obj_cold = CacheObject {
            meta: (Bytes::from_static(b"c0"), Bytes::from_static(b"c1")),
            body: Bytes::from_static(b"cold-disk-payload"),
        };
        let k_cold = key("cold-only");
        writer.put(&k_cold, b"", obj_cold.clone()).await.unwrap();
        let expected_cold_disk_bytes =
            (8 + obj_cold.meta.0.len()
                + obj_cold.meta.1.len()
                + obj_cold.body.len()) as u64;
        assert_eq!(
            expected_cold_disk_bytes,
            writer.current_size.load(Ordering::Relaxed)
        );

        // Fresh instance starts with empty hot memory so `k_cold` is disk-only,
        // yet `current_size` is still populated from disk even when `max_size == 0`.
        let reader = FileCache::new(&cfg).unwrap();
        let info = reader.runtime_info();
        assert_eq!("file", info.kind);
        assert_eq!(0, info.max_size_bytes);
        assert_eq!(Some(expected_cold_disk_bytes), info.current_size_bytes);
        assert_eq!(true, reader.get_hot(&k_cold).is_none());

        // Inspecting a cold disk entry must read metadata + body_len without
        // promoting the object into hot memory.
        let (meta, body_len, tier) =
            reader.inspect_entry(&k_cold, b"").await.unwrap().unwrap();
        assert_eq!(obj_cold.meta, meta);
        assert_eq!(obj_cold.body.len(), body_len);
        assert_eq!("disk", tier);
        assert_eq!(true, reader.get_hot(&k_cold).is_none());

        // Putting a hot entry reports `"memory"` tier and updates `current_size`.
        let obj_hot = CacheObject {
            meta: (Bytes::from_static(b"h0"), Bytes::from_static(b"h1")),
            body: Bytes::from_static(b"hot-memory-payload"),
        };
        let k_hot = key("hot-entry");
        reader.put(&k_hot, b"", obj_hot.clone()).await.unwrap();
        let (hot_meta, hot_len, hot_tier) =
            reader.inspect_entry(&k_hot, b"").await.unwrap().unwrap();
        assert_eq!(obj_hot.meta, hot_meta);
        assert_eq!(obj_hot.body.len(), hot_len);
        assert_eq!("memory", hot_tier);

        // `remove_existing` returns true only for entries that actually existed.
        assert_eq!(
            false,
            reader.remove_existing(&key("absent"), b"").await.unwrap()
        );
        assert_eq!(true, reader.remove_existing(&k_cold, b"").await.unwrap());
        assert_eq!(false, reader.remove_existing(&k_cold, b"").await.unwrap());

        // `clear_all` deletes all cache objects and resets `current_size` to 0
        // while keeping the root directory and non-cache files intact.
        let stats = reader.clear_all().await.unwrap();
        assert_eq!(1, stats.success);
        assert_eq!(0, stats.fail);
        assert_eq!(0, reader.current_size.load(Ordering::Relaxed));
        assert_eq!(true, reader.get_hot(&k_hot).is_none());
        assert_eq!(true, reader.get(&k_hot, b"").await.unwrap().is_none());
        assert_eq!(true, dir.path().exists());
        assert_eq!(true, marker_file.exists());
    }

    #[tokio::test]
    async fn test_max_hot_body_bytes_boundary_and_put_evicts_stale_hot() {
        let dir = tempdir().unwrap();
        let dir_str = dir.path().to_str().unwrap();

        let no_hot = FileCache::new(&format!("{dir_str}?cache_max=0")).unwrap();
        assert_eq!(Some(0), no_hot.max_hot_body_bytes());

        let w1 = FileCache::new(&format!(
            "{dir_str}?cache_max=100&cache_file_max_weight=1"
        ))
        .unwrap();
        assert_eq!(Some(0), w1.max_hot_body_bytes());

        let w2 = FileCache::new(&format!(
            "{dir_str}?cache_max=100&cache_file_max_weight=2"
        ))
        .unwrap();
        assert_eq!(Some(PAGE_SIZE), w2.max_hot_body_bytes());

        let capped_by_cache_max = FileCache::new(&format!(
            "{dir_str}?cache_max=3&cache_file_max_weight=10"
        ))
        .unwrap();
        assert_eq!(
            Some(3 * PAGE_SIZE),
            capped_by_cache_max.max_hot_body_bytes()
        );

        // Replacing a hot entry with one exceeding `cache_file_max_weight`
        // evicts the stale hot entry instead of leaving it behind.
        let k_hot = key("hot-replace-big");
        let small = CacheObject {
            meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
            body: Bytes::from_static(b"small-v1"),
        };
        w2.put(&k_hot, b"ns", small).await.unwrap();
        assert_eq!(true, w2.get_hot(&k_hot).is_some());

        let big_for_hot = CacheObject {
            meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
            body: Bytes::from(vec![7u8; PAGE_SIZE * 2]),
        };
        w2.put(&k_hot, b"ns", big_for_hot.clone()).await.unwrap();
        assert_eq!(true, w2.get_hot(&k_hot).is_none());
        assert_eq!(Some(big_for_hot), w2.get(&k_hot, b"ns").await.unwrap());

        // Replacing a hot entry with one exceeding `max_size` (`!written`)
        // also evicts any stale hot entry.
        let bounded = FileCache::new(&format!(
            "{dir_str}?cache_max=100&cache_file_max_weight=10&max_size=2048"
        ))
        .unwrap();
        let k_budget = key("budget-replace-big");
        let fits_budget = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from_static(b"fits"),
        };
        bounded.put(&k_budget, b"ns", fits_budget).await.unwrap();
        assert_eq!(true, bounded.get_hot(&k_budget).is_some());

        let exceeds_budget = CacheObject {
            meta: (Bytes::from_static(b"k"), Bytes::from_static(b"v")),
            body: Bytes::from(vec![9u8; 3072]),
        };
        bounded.put(&k_budget, b"ns", exceeds_budget).await.unwrap();
        assert_eq!(true, bounded.get_hot(&k_budget).is_none());
    }

    #[tokio::test]
    async fn test_update_meta_purge_and_concurrent_put_race() {
        use super::super::http_cache::HttpCache;
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheKey, CacheMeta, Storage};
        use pingora::http::ResponseHeader;

        let dir = tempdir().unwrap();
        let cfg = format!(
            "{}?cache_max=100&max_size=1mb",
            dir.path().to_str().unwrap()
        );
        let file_cache = Arc::new(FileCache::new(&cfg).unwrap());
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(
                Some(file_cache.directory.clone()),
                file_cache.clone(),
                0,
            )));
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        // 1. Concurrent PURGE during update_meta must NOT resurrect the purged
        //    file, hot entry, meta_index entry, or corrupt `current_size`.
        let ck_purge = CacheKey::new("nsGET:example.com/purge-race", "ns");
        let k_purge = ck_purge.combined();
        let mut h1 = ResponseHeader::build(200, None).unwrap();
        h1.insert_header("cache-tag", "tag-1").unwrap();
        let m1 = CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, h1);
        let mut miss = http_cache
            .get_miss_handler(&ck_purge, &m1, &span)
            .await
            .unwrap();
        miss.write_body(Bytes::from_static(b"purge-race-body"), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();
        assert_eq!(true, file_cache.get_hot(&k_purge).is_some());
        assert_eq!(true, http_cache.meta_index.contains("ns", &k_purge));
        let purge_path = file_cache.get_file_path(&k_purge, "ns");
        assert_eq!(true, purge_path.exists());

        let mut h2 = ResponseHeader::build(200, None).unwrap();
        h2.insert_header("cache-tag", "tag-2").unwrap();
        let m2 = CacheMeta::new(now + Duration::from_secs(120), now, 0, 0, h2);
        let gate = file_cache.install_update_meta_gate();
        let gate_release = gate.clone();
        defer!(gate_release.release());
        let gate_wait = gate.clone();
        let update_task = tokio::spawn(async move {
            http_cache.update_meta(&ck_purge, &m2, &span).await
        });
        tokio::task::spawn_blocking(move || gate_wait.wait_entered())
            .await
            .unwrap();

        assert_eq!(
            true,
            http_cache.remove_existing(&k_purge, "ns").await.unwrap()
        );
        assert_eq!(false, purge_path.exists());
        assert_eq!(0, file_cache.current_size.load(Ordering::Relaxed));
        assert_eq!(false, http_cache.meta_index.contains("ns", &k_purge));

        gate.release();
        let err = update_task
            .await
            .unwrap()
            .expect_err("purged key must fail update_meta");
        assert_eq!(true, err.to_string().contains("no meta found"), "{err}");
        assert_eq!(false, purge_path.exists());
        assert_eq!(0, file_cache.current_size.load(Ordering::Relaxed));
        assert_eq!(true, file_cache.get_hot(&k_purge).is_none());
        assert_eq!(false, http_cache.meta_index.contains("ns", &k_purge));
        assert_eq!(0, count_tmp_files(dir.path()));

        // 2. Concurrent `put` replacing the file while `update_meta` is in flight
        //    must NOT be clobbered by stale `update_meta` content, and
        //    `current_size` must match the replacement file on disk.
        let k_put = key("put-race");
        let obj_v1 = CacheObject {
            meta: (Bytes::from_static(b"v1-m0"), Bytes::from_static(b"v1-m1")),
            body: Bytes::from_static(b"body-v1"),
        };
        file_cache.put(&k_put, b"ns", obj_v1).await.unwrap();

        let gate2 = file_cache.install_update_meta_gate();
        let gate2_release = gate2.clone();
        defer!(gate2_release.release());
        let gate_wait = gate2.clone();
        let fc_for_task = file_cache.clone();
        let k_put_task = k_put.clone();
        let stale_meta = (
            Bytes::from_static(b"stale-304-0"),
            Bytes::from_static(b"stale-304-1"),
        );
        let update_put_task = tokio::spawn(async move {
            fc_for_task
                .update_meta(&k_put_task, b"ns", stale_meta)
                .await
        });
        tokio::task::spawn_blocking(move || gate_wait.wait_entered())
            .await
            .unwrap();

        let obj_v2 = CacheObject {
            meta: (Bytes::from_static(b"v2-m0"), Bytes::from_static(b"v2-m1")),
            body: Bytes::from_static(b"body-v2-longer-payload"),
        };
        file_cache.put(&k_put, b"ns", obj_v2.clone()).await.unwrap();
        let expected_v2_size =
            std::fs::metadata(file_cache.get_file_path(&k_put, "ns"))
                .unwrap()
                .len();
        assert_eq!(
            expected_v2_size,
            file_cache.current_size.load(Ordering::Relaxed)
        );

        gate2.release();
        assert_eq!(false, update_put_task.await.unwrap().unwrap());
        assert_eq!(
            expected_v2_size,
            file_cache.current_size.load(Ordering::Relaxed)
        );
        assert_eq!(Some(obj_v2), file_cache.get(&k_put, b"ns").await.unwrap());
        assert_eq!(0, count_tmp_files(dir.path()));

        // 3. When `Updated` succeeds after hot tier became populated post-start,
        //    metadata is refreshed on the current hot entry rather than lost.
        let k_refresh = key("hot-refresh");
        let obj_r1 = CacheObject {
            meta: (Bytes::from_static(b"r0"), Bytes::from_static(b"r1")),
            body: Bytes::from_static(b"refresh-body"),
        };
        file_cache.put(&k_refresh, b"ns", obj_r1).await.unwrap();
        file_cache.remove_hot(&k_refresh);
        assert_eq!(true, file_cache.get_hot(&k_refresh).is_none());

        let gate3 = file_cache.install_update_meta_gate();
        let gate3_release = gate3.clone();
        defer!(gate3_release.release());
        let gate_wait = gate3.clone();
        let fc_for_refresh = file_cache.clone();
        let k_refresh_task = k_refresh.clone();
        let refreshed_meta =
            (Bytes::from_static(b"new-r0"), Bytes::from_static(b"new-r1"));
        let refresh_task = tokio::spawn(async move {
            fc_for_refresh
                .update_meta(&k_refresh_task, b"ns", refreshed_meta)
                .await
        });
        tokio::task::spawn_blocking(move || gate_wait.wait_entered())
            .await
            .unwrap();
        // Cold read populates hot tier while update_meta is paused before rename.
        assert_eq!(
            true,
            file_cache.get(&k_refresh, b"ns").await.unwrap().is_some()
        );
        assert_eq!(true, file_cache.get_hot(&k_refresh).is_some());

        gate3.release();
        assert_eq!(true, refresh_task.await.unwrap().unwrap());
        let hot_after = file_cache.get_hot(&k_refresh).unwrap();
        assert_eq!(
            (Bytes::from_static(b"new-r0"), Bytes::from_static(b"new-r1")),
            hot_after.meta
        );
        assert_eq!(b"refresh-body", hot_after.body.as_ref());
    }

    #[tokio::test]
    async fn test_clear_preserves_active_streaming_tmp_with_stale_atime() {
        let dir = tempdir().unwrap();
        let cache = FileCache::new(dir.path().to_str().unwrap()).unwrap();

        let old_time = SystemTime::now() - Duration::from_secs(72 * 3600);
        let fresh_time = SystemTime::now();

        let active_tmp = dir
            .path()
            .join(format!("{}.101.1.tmp", key("active-stream")));
        std::fs::write(&active_tmp, b"streaming-chunk").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&active_tmp)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_accessed(old_time)
                    .set_modified(fresh_time),
            )
            .unwrap();

        let stale_tmp = dir
            .path()
            .join(format!("{}.101.2.tmp", key("abandoned-stream")));
        std::fs::write(&stale_tmp, b"abandoned-chunk").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&stale_tmp)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_accessed(old_time)
                    .set_modified(old_time),
            )
            .unwrap();

        let access_before = SystemTime::now() - Duration::from_secs(48 * 3600);
        let stats = cache.clear(access_before).await.unwrap();
        assert_eq!(1, stats.success);
        assert_eq!(0, stats.fail);
        assert_eq!(true, active_tmp.exists());
        assert_eq!(false, stale_tmp.exists());
    }

    #[test]
    fn test_max_hot_body_bytes_caps_at_max_object_cache_size() {
        let dir = tempdir().unwrap();
        let dir_str = dir.path().to_str().unwrap();
        let large = FileCache::new(&format!(
            "{dir_str}?cache_max=11000&cache_file_max_weight=11000"
        ))
        .unwrap();
        assert_eq!(
            Some(super::super::http_cache::MAX_OBJECT_CACHE_SIZE - 1),
            large.max_hot_body_bytes()
        );
    }

    #[tokio::test]
    async fn test_streaming_miss_oversized_evicts_hot_and_stale_disk_entry() {
        use super::super::http_cache::HttpCache;
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheKey, CacheMeta, Storage};

        let dir = tempdir().unwrap();
        let cfg = format!(
            "{}?cache_max=100&cache_file_max_weight=10&max_size=150000",
            dir.path().to_str().unwrap()
        );
        let file_cache = Arc::new(FileCache::new(&cfg).unwrap());
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(
                Some(file_cache.directory.clone()),
                file_cache.clone(),
                0,
            )));
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        let seed_hot = async |path: &str| {
            let ck = CacheKey::new(path, "ns");
            let resp = pingora::http::ResponseHeader::build(200, None).unwrap();
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = http_cache
                .get_miss_handler(&ck, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"stale-hot-v1"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            assert_eq!(true, file_cache.get_hot(&ck.combined()).is_some());
            assert_eq!(
                true,
                http_cache.lookup(&ck, &span).await.unwrap().is_some()
            );
            ck
        };

        // (a) Overwriting a previously hot-cached key with known Content-Length > max_size.
        let k_known = seed_hot("/hot-known-too-big").await;
        let mut resp_known =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        resp_known
            .insert_header("content-length", "200000")
            .unwrap();
        let meta_known = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            resp_known,
        );
        let mut miss_known = http_cache
            .get_miss_handler(&k_known, &meta_known, &span)
            .await
            .unwrap();
        miss_known
            .write_body(Bytes::from(vec![1u8; 200_000]), true)
            .await
            .unwrap();
        miss_known.finish().await.unwrap();

        assert_eq!(true, file_cache.get_hot(&k_known.combined()).is_none());
        assert_eq!(
            true,
            http_cache.lookup(&k_known, &span).await.unwrap().is_none()
        );
        assert_eq!(
            true,
            file_cache
                .get(&k_known.combined(), b"ns")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(0, file_cache.current_size.load(Ordering::Relaxed));

        // (b) Overwriting a previously hot-cached key with chunked mid-stream > max_size.
        let k_chunked = seed_hot("/hot-chunked-too-big").await;
        let resp_chunked =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        let meta_chunked = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            resp_chunked,
        );
        let mut miss_chunked = http_cache
            .get_miss_handler(&k_chunked, &meta_chunked, &span)
            .await
            .unwrap();
        for _ in 0..5 {
            miss_chunked
                .write_body(Bytes::from(vec![2u8; 40_000]), false)
                .await
                .unwrap();
        }
        miss_chunked.finish().await.unwrap();

        assert_eq!(true, file_cache.get_hot(&k_chunked.combined()).is_none());
        assert_eq!(
            true,
            http_cache
                .lookup(&k_chunked, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            true,
            file_cache
                .get(&k_chunked.combined(), b"ns")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(0, file_cache.current_size.load(Ordering::Relaxed));
        assert_eq!(0, count_tmp_files(dir.path()));
    }

    #[tokio::test]
    async fn test_finish_streaming_refreshes_atime_before_rename() {
        use super::super::http_cache::HttpCache;
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheKey, CacheMeta, Storage};

        let dir = tempdir().unwrap();
        let cfg = format!(
            "{}?cache_max=100&cache_file_max_weight=4&max_size=2mb",
            dir.path().to_str().unwrap()
        );
        let file_cache = Arc::new(FileCache::new(&cfg).unwrap());
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(
                Some(file_cache.directory.clone()),
                file_cache.clone(),
                0,
            )));
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        let ck = CacheKey::new("/slow-stream-atime", "ns");
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("content-length", "200000").unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
        let mut miss = http_cache
            .get_miss_handler(&ck, &meta, &span)
            .await
            .unwrap();
        miss.write_body(Bytes::from(vec![5u8; 150_000]), false)
            .await
            .unwrap();

        let tmp_file = WalkDir::new(dir.path())
            .into_iter()
            .filter_map(|e| e.ok())
            .find(|e| e.file_name().to_str().is_some_and(is_cache_tmp_file))
            .expect("active streaming tmp file")
            .into_path();
        let stale_atime = SystemTime::now() - Duration::from_secs(72 * 3600);
        set_atime(&tmp_file, stale_atime);
        assert_eq!(
            true,
            std::fs::metadata(&tmp_file).unwrap().accessed().unwrap()
                < SystemTime::now() - Duration::from_secs(48 * 3600)
        );

        miss.write_body(Bytes::from(vec![5u8; 50_000]), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();

        let final_file = file_cache.get_file_path(&ck.combined(), "ns");
        let final_atime =
            std::fs::metadata(&final_file).unwrap().accessed().unwrap();
        assert_eq!(
            true,
            final_atime > SystemTime::now() - Duration::from_secs(60),
            "expected refreshed atime on finished file, got {final_atime:?}"
        );

        let stats = file_cache
            .clear(SystemTime::now() - Duration::from_secs(48 * 3600))
            .await
            .unwrap();
        assert_eq!(0, stats.success);
        assert_eq!(true, final_file.exists());
    }
}
