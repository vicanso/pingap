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

use super::HotCache;
use super::disk_io::FileLocks;
use super::params::{CacheFile, is_cache_file, is_cache_key, walk_cache_files};
use crate::LOG_TARGET;
use parking_lot::Mutex;
use scopeguard::defer;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};
use tracing::{debug, error, warn};
use walkdir::WalkDir;

/// Batch threshold that triggers immediate touch flushing without waiting `TOUCH_FLUSH_DELAY`.
const TOUCH_BATCH_SIZE: usize = 64;
/// Delay before flushing a smaller batch of pending `atime` updates.
const TOUCH_FLUSH_DELAY: Duration = Duration::from_millis(50);
/// Hard cap on queued `atime` path updates when disk flushes stall.
pub(super) const MAX_PENDING_TOUCHES: usize = 4096;

/// The share of `max_size` an eviction frees, as its divisor: a tenth.
const EVICT_ROOM_DIVISOR: u64 = 10;

/// Accounts `len` bytes leaving the disk. Saturating: the counter is an
/// estimate (files can be removed behind our back) and must never wrap
/// into a number that makes every write look over budget.
pub(super) fn track_removed_atomic(current_size: &AtomicU64, len: u64) {
    if len == 0 {
        return;
    }
    current_size.update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
        cur.saturating_sub(len)
    });
}

/// Adjusts `current_size` by the exact signed size delta `new_len - old_len`.
pub(super) fn track_written_delta_atomic(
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

pub(super) fn flush_pending_touches_sync(
    pending_touches: &Mutex<Vec<PathBuf>>,
) {
    let batch = {
        let mut guard = pending_touches.lock();
        if guard.is_empty() {
            return;
        }
        std::mem::take(&mut *guard)
    };
    apply_touch_batch(&batch);
}

pub(super) fn rearm_touch_drainer(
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

pub(super) async fn drain_pending_touches(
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
pub(super) fn evict_disk_space_sync(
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

pub(super) fn remove_tracked_sync(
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

pub(super) struct ClearFilesResult {
    pub(super) success: i32,
    pub(super) fail: i32,
    pub(super) removed_bytes: u64,
    pub(super) hot_keys: Vec<String>,
}

pub(super) fn clear_files_sync(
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

/// Sum of cache file sizes under `directory` (skips missing paths), stopping
/// once visited `WalkDir` entries exceed `max_entries`. Returns `(sum, complete)`.
pub(super) fn measure_dir_size_bounded(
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
pub(super) fn measure_dir_size(directory: &str) -> u64 {
    measure_dir_size_bounded(directory, usize::MAX).0
}

/// Partitions and sorts only the oldest prefix of `files` needed to free at
/// least `bytes_to_free` bytes, avoiding an O(N log N) full sort of the entire
/// directory when evicting a small fraction (~10%) of a large file cache.
pub(super) fn order_oldest_for_eviction(
    files: &mut [CacheFile],
    bytes_to_free: u64,
) {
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
pub(super) fn remove_empty_dirs(dir: &Path) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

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
}
