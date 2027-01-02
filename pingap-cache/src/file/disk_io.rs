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

use super::super::http_cache::{BinaryMeta, CacheObject, META_SIZE_LENGTH};
use super::HotCache;
#[cfg(test)]
use super::cold_read::SyncTestGate;
use super::evict::{
    evict_disk_space_sync, remove_tracked_sync, track_removed_atomic,
    track_written_delta_atomic,
};
use super::params::{infer_file_namespace, is_cache_key};
use crate::{Error, LOG_TARGET, Result};
use bytes::Bytes;
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(not(unix))]
use std::time::SystemTime;
use tracing::warn;
use walkdir::WalkDir;

/// Distinguishes the temporary files of concurrent `put`s within this process;
/// the pid in the file name distinguishes processes.
static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

const FILE_LOCK_SHARDS: usize = 64;

pub(super) struct FileLocks {
    hasher: ahash::RandomState,
    shards: [Mutex<()>; FILE_LOCK_SHARDS],
}

impl FileLocks {
    pub(super) fn new() -> Self {
        Self {
            hasher: ahash::RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::new(())),
        }
    }

    #[inline]
    pub(super) fn lock(&self, path: &Path) -> parking_lot::MutexGuard<'_, ()> {
        let idx = (self.hasher.hash_one(path) as usize) % FILE_LOCK_SHARDS;
        self.shards[idx].lock()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileIdentity {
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
    pub(super) fn from_metadata(meta: &std::fs::Metadata) -> Self {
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

/// Distinguishes the temporary files of concurrent writes with `<key>.<pid>.<seq>.tmp`.
pub(super) fn temp_path_for(file: &Path) -> PathBuf {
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
pub(super) fn create_temp_file(tmp: &Path) -> std::io::Result<std::fs::File> {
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

pub(super) fn validate_meta_lengths(meta: &BinaryMeta) -> Result<(u32, u32)> {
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

pub(super) fn write_cache_header_and_meta(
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

pub(super) struct PutFileParams<'a> {
    pub(super) dir: &'a Path,
    pub(super) file: &'a Path,
    pub(super) key: &'a str,
    pub(super) data: &'a CacheObject,
    pub(super) meta0_len: u32,
    pub(super) meta1_len: u32,
    pub(super) new_len: u64,
    pub(super) max_size: u64,
    pub(super) current_size: &'a AtomicU64,
    pub(super) evicting: &'a AtomicBool,
    pub(super) pending_touches: &'a Mutex<Vec<PathBuf>>,
    pub(super) file_locks: &'a FileLocks,
    pub(super) hot_cache: Option<&'a HotCache>,
}

pub(super) fn put_file_sync(params: PutFileParams<'_>) -> Result<bool> {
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

pub(super) enum DiskUpdateMetaOutcome {
    Updated,
    NotFound,
    Corrupt,
}

pub(super) struct UpdateMetaParams<'a> {
    pub(super) file: &'a Path,
    pub(super) key: &'a str,
    pub(super) meta: &'a BinaryMeta,
    pub(super) new_meta0_len: u32,
    pub(super) new_meta1_len: u32,
    pub(super) current_size: &'a AtomicU64,
    pub(super) file_locks: &'a FileLocks,
    pub(super) hot_cache: Option<&'a HotCache>,
    #[cfg(test)]
    pub(super) test_gate: Option<&'a SyncTestGate>,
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

pub(super) fn update_meta_file_sync(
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

pub(super) enum ColdHitInspect {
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

pub(super) fn inspect_cache_file_sync(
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
            let weight = super::super::http_cache::payload_weight(payload_len);
            weight < hot_max_weight && (weight as usize) <= hot_cache_max
        });

    let read_body = fits_hot
        || body_len_u64 <= super::super::http_cache::HIT_CHUNK_SIZE as u64;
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

pub(super) fn inspect_meta_only_sync(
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

pub(super) fn read_cache_file_sync(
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

pub(super) fn find_keys_by_tags_sync(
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
