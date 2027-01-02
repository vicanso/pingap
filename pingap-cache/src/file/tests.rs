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

use super::evict::{
    MAX_PENDING_TOUCHES, flush_pending_touches_sync, measure_dir_size,
};
use super::params::is_cache_tmp_file;
use super::{ColdReadRole, FileCache, TOUCH_SLOTS, wait_cold_read};
use crate::http_cache::{CacheObject, HitBody, HttpCacheStorage};
use crate::{Error, PAGE_SIZE};
use bytes::Bytes;
use pretty_assertions::assert_eq;
use scopeguard::defer;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};
use tempfile::{TempDir, tempdir};
use walkdir::WalkDir;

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
async fn test_read_write_over_quota_degrades() {
    let dir = tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    // Only one concurrent read/write allowed.
    let cache =
        FileCache::new(&format!("{path}?reading_max=1&writing_max=1")).unwrap();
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
    assert_eq!(Some(fresh_obj), cache.get(&fresh_key, b"ns").await.unwrap());
}

/// Tests the `get_file_path` with and without path levels.
#[test]
fn test_get_file_path() {
    let dir = tempdir().unwrap();

    // Case 1: No levels.
    let cache_no_levels = FileCache::new(dir.path().to_str().unwrap()).unwrap();
    let path1 = cache_no_levels.get_file_path("mykey", "namespace");
    assert!(path1.to_string_lossy().ends_with("/namespace/mykey"));

    // Case 2: With levels. Key must be long enough.
    let cache_with_levels_config =
        format!("{}?levels=1:2", dir.path().to_str().unwrap());
    let cache_with_levels = FileCache::new(&cache_with_levels_config).unwrap();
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
async fn test_find_keys_by_tags_and_purge_namespace_reject_invalid_namespaces()
{
    let dir = TempDir::new().unwrap();
    let cache = FileCache::new(dir.path().to_string_lossy().as_ref()).unwrap();

    let invalid_traversal = ["../x", "a/b", "a\\b"];
    let tags = vec!["news".to_string()];

    for bad in invalid_traversal {
        let tag_err = cache
            .find_keys_by_tags(Some(bad), &tags)
            .await
            .expect_err("traversal namespace must be rejected");
        assert!(
            matches!(tag_err, Error::Invalid { .. }),
            "expected Error::Invalid for find_keys_by_tags({bad:?}), got {tag_err:?}"
        );

        let purge_err = cache
            .purge_namespace(bad)
            .await
            .expect_err("traversal namespace must be rejected");
        assert!(
            matches!(purge_err, Error::Invalid { .. }),
            "expected Error::Invalid for purge_namespace({bad:?}), got {purge_err:?}"
        );
    }

    let empty_purge_err = cache
        .purge_namespace("")
        .await
        .expect_err("empty namespace must be rejected");
    assert!(
        matches!(empty_purge_err, Error::Invalid { .. }),
        "expected Error::Invalid for purge_namespace(\"\"), got {empty_purge_err:?}"
    );
}

#[tokio::test]
async fn test_corrupt_cache_file_is_a_miss_and_removed() {
    let dir = TempDir::new().unwrap();
    // no tinyufo, so every get goes to the file
    let cache = FileCache::new(dir.path().to_string_lossy().as_ref()).unwrap();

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
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
        .count();
    assert_eq!(0, leftover);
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
    let three_days_ago = SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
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
    let three_days_ago = SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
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
fn test_stats() {
    let dir = TempDir::new().unwrap();
    let dir = dir.keep().to_string_lossy().to_string();
    let cache = FileCache::new(&dir).unwrap();
    assert_eq!(0, cache.stats().unwrap().reading);
    assert_eq!(0, cache.stats().unwrap().writing);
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
    assert_eq!(initial_file_len, cache.current_size.load(Ordering::Relaxed));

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
    let smaller_meta = (Bytes::from_static(b"m0"), Bytes::from_static(b"m1"));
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

    let expected_len = (8 + new_meta.0.len() + new_meta.1.len() + 17) as u64;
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
    assert_eq!(false, cache.update_meta(&k, b"ns", new_meta).await.unwrap());
    assert_eq!(false, cache.get_file_path(&k, "ns").exists());
    assert_eq!(true, cache.get_hot(&k).is_none());
    assert_eq!(true, cache.get(&k, b"ns").await.unwrap().is_none());
}

#[tokio::test]
async fn test_update_meta_corrupt_file_removed() {
    let dir = tempdir().unwrap();
    let cfg =
        format!("{}?cache_max=0&max_size=1mb", dir.path().to_str().unwrap());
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
    let cfg_no_hot = format!("{}?cache_max=0", dir.path().to_str().unwrap());
    let writer = FileCache::new(&cfg_no_hot).unwrap();
    let k = key("single-flight");
    let obj = CacheObject {
        meta: (Bytes::from_static(b"sf0"), Bytes::from_static(b"sf1")),
        body: Bytes::from(vec![42u8; 32 * 1024]),
    };
    writer.put(&k, b"ns", obj.clone()).await.unwrap();

    let file_path = writer.get_file_path(&k, "ns");
    let three_days_ago = SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
    set_atime(&file_path, three_days_ago);

    async fn release_once_followers_subscribed(
        cache: &FileCache,
        file_path: &Path,
        expected_followers: usize,
        mut entered_rx: tokio::sync::watch::Receiver<bool>,
        release_tx: tokio::sync::watch::Sender<bool>,
    ) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !*entered_rx.borrow_and_update() {
                entered_rx.changed().await.unwrap();
            }
            while cache.cold_read_receiver_count(file_path) < expected_followers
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
    let meta = CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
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
    let three_days_ago = SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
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

    let http_cache: &'static HttpCache = Box::leak(Box::new(HttpCache::new(
        Some(reader.directory.clone()),
        reader.clone(),
        0,
    )));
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
    let cfg_no_hot = format!("{}?cache_max=0", dir.path().to_str().unwrap());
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
    let disk_body: Vec<u8> = (0..150_000u32).map(|i| (i % 241) as u8).collect();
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
    let cfg =
        format!("{}?cache_max=0&max_size=1mb", dir.path().to_str().unwrap());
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

#[tokio::test]
async fn test_bounded_startup_scan_resyncs_in_background() {
    let dir = tempdir().unwrap();
    let cfg =
        format!("{}?cache_max=0&max_size=10mb", dir.path().to_str().unwrap());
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
    let three_days_ago = SystemTime::now() - Duration::from_secs(3 * 24 * 3600);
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
    let http_cache: &'static HttpCache = Box::leak(Box::new(HttpCache::new(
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
    let known_meta =
        CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, known_resp);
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
    assert_eq!(true, known_hit.as_any().downcast_ref::<DiskHit>().is_some());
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
    let unknown_meta =
        CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, unknown_resp);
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
    let http_cache: &'static HttpCache = Box::leak(Box::new(HttpCache::new(
        Some(file_cache.directory.clone()),
        file_cache.clone(),
        0,
    )));
    let span = pingora::cache::trace::Span::inactive().handle();
    let now = SystemTime::now();

    let cache_key = CacheKey::new("/abort-mid-stream", "ns");
    let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
    resp.insert_header("content-length", "300000").unwrap();
    let meta = CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);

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
    let http_cache: &'static HttpCache = Box::leak(Box::new(HttpCache::new(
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
    let meta = CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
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
    let meta = CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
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
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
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
    let meta = CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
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
    let http_cache: &'static HttpCache = Box::leak(Box::new(HttpCache::new(
        Some(cache.directory.clone()),
        cache.clone(),
        0,
    )));
    let span = pingora::cache::trace::Span::inactive().handle();
    // Restore valid `CacheMeta` before `HttpCache::lookup` deserializes it.
    http_cache
        .update_meta(&cache_key, &meta, &span)
        .await
        .unwrap();
    let (_, mut range_hit) =
        http_cache.lookup(&cache_key, &span).await.unwrap().unwrap();
    let len_before_range_update = std::fs::metadata(&file_path).unwrap().len();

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
    let mut hit_clear = DiskHit::from_file(path, file, body_offset, body_len);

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
    let setup_cfg =
        format!("{}?cache_max=0&max_size=10mb", dir.path().to_str().unwrap());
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
        set_atime(writer.get_file_path(&k, ""), now - Duration::from_secs(age));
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
            && reader.current_size.load(Ordering::Relaxed) == initial_disk_bytes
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
    let expected_cold_disk_bytes = (8
        + obj_cold.meta.0.len()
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
    let http_cache: &'static HttpCache = Box::leak(Box::new(HttpCache::new(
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
    let http_cache: &'static HttpCache = Box::leak(Box::new(HttpCache::new(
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
    let meta_known =
        CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp_known);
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
    let resp_chunked = pingora::http::ResponseHeader::build(200, None).unwrap();
    let meta_chunked =
        CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp_chunked);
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
    let http_cache: &'static HttpCache = Box::leak(Box::new(HttpCache::new(
        Some(file_cache.directory.clone()),
        file_cache.clone(),
        0,
    )));
    let span = pingora::cache::trace::Span::inactive().handle();
    let now = SystemTime::now();

    let ck = CacheKey::new("/slow-stream-atime", "ns");
    let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
    resp.insert_header("content-length", "200000").unwrap();
    let meta = CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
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
