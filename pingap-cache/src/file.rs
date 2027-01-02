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
use parking_lot::{Mutex, RwLock};
#[cfg(feature = "tracing")]
use prometheus::Histogram;
use scopeguard::defer;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};
use tracing::{debug, error, info, warn};
use walkdir::WalkDir;

mod cold_read;
mod disk_io;
mod evict;
mod params;
mod streaming;
#[cfg(test)]
mod tests;

#[cfg(test)]
use cold_read::{ColdReadGate, SyncTestGate};
use cold_read::{
    ColdReadGuard, ColdReadRole, ColdReadSlot, ColdReadState, wait_cold_read,
    wait_cold_read_hit,
};
use disk_io::{
    ColdHitInspect, DiskUpdateMetaOutcome, FileLocks, PutFileParams,
    UpdateMetaParams, find_keys_by_tags_sync, inspect_cache_file_sync,
    inspect_meta_only_sync, put_file_sync, read_cache_file_sync,
    update_meta_file_sync, validate_meta_lengths,
};
use evict::{
    MAX_PENDING_TOUCHES, clear_files_sync, drain_pending_touches,
    flush_pending_touches_sync, measure_dir_size, measure_dir_size_bounded,
    rearm_touch_drainer, remove_empty_dirs, remove_tracked_sync,
    track_removed_atomic,
};
pub(crate) use params::FileCacheParams;
use params::{cache_file_path, namespace_str, walk_cache_files};
use streaming::{
    FileStreamingMissWriter, StreamingInitParams, WritingCounterGuard,
    init_streaming_file_sync,
};

#[derive(Clone)]
pub(super) struct HotCache {
    cache: Arc<RwLock<MemoryCache>>,
    cache_max: usize,
    file_max_weight: u16,
}

impl HotCache {
    fn get(&self, key: &str) -> Option<CacheObject> {
        self.cache.read().get(key)
    }

    pub(super) fn remove(&self, key: &str) -> Option<CacheObject> {
        self.cache.read().remove(key)
    }

    pub(super) fn put(&self, key: &str, obj: &CacheObject) {
        let weight = obj.get_weight();
        if weight >= self.file_max_weight {
            self.remove(key);
            return;
        }
        debug!(target: LOG_TARGET, key, weight, "put cache to tinyufo");
        self.cache.read().put(key, obj.clone(), weight);
    }

    pub(super) fn apply_meta(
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

/// How often, at most, the file of an object is marked as read.
const TOUCH_INTERVAL: u32 = 60;
/// How soon an object may take a slot of the table below from another.
const TOUCH_TAKEOVER: u32 = 1;
/// The size of the table that keeps, for the objects last marked, which
/// one it was and when: half a megabyte, so that objects seldom share a
/// slot. Those that do take turns, see [`FileCache::touch`].
const TOUCH_SLOTS: usize = 65536;

/// Returns the elapsed time in seconds (as f64) since the given SystemTime
#[cfg(feature = "tracing")]
#[inline]
pub(super) fn elapsed_second(time: SystemTime) -> f64 {
    time.elapsed().unwrap_or_default().as_millis() as f64 / 1000.0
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
        let (tx, _rx) = tokio::sync::watch::channel(ColdReadState::Pending);
        let slot = Arc::new(ColdReadSlot { tx });
        map.insert(file.to_path_buf(), slot.clone());
        ColdReadRole::Leader(ColdReadGuard::new(
            &self.cold_reads,
            file.to_path_buf(),
            slot,
        ))
    }

    #[cfg(test)]
    fn install_cold_read_gate(
        &self,
    ) -> (
        tokio::sync::watch::Receiver<bool>,
        tokio::sync::watch::Sender<bool>,
    ) {
        let (entered_tx, entered_rx) = tokio::sync::watch::channel(false);
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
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
        Ok(Some(Box::new(FileStreamingMissWriter::active(
            self,
            file,
            key.to_string(),
            tmp_path,
            tmp_file,
            header_len,
        ))))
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
