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

use super::LOG_TARGET;
use super::purge::{CachePurgeEntry, HeaderMatchScope, ResourcePurgeSpec};
use super::{Error, PAGE_SIZE, Result};
use crate::get_file_backends;
use ahash::{AHashMap, AHashSet, RandomState};
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use parking_lot::RwLock;
use pingap_core::Error as ServiceError;
use pingap_core::{
    BackgroundTask, CachePhaseObserver, CacheResourceKeyspace, CacheSlot,
    PrimaryKeyOffsets, SliceSlot, VariantSpec,
};
use pingora::cache::key::CacheHashKey;
use pingora::cache::storage::MissFinishType;
use pingora::cache::storage::{HandleHit, HandleMiss};
use pingora::cache::trace::SpanHandle;
use pingora::cache::{
    CacheKey, CacheMeta, CachePhase, HitHandler, MissHandler, NoCacheReason,
    PurgeOutcome, PurgeTarget, PurgeType, Storage,
};
use serde::Serialize;
use std::any::Any;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use std::time::SystemTime;
use tracing::{debug, error, info};

/// The two halves of a serialized `CacheMeta`. `Bytes` so that parsing a
/// cache file and cloning an object out of the memory layer copy nothing.
pub type BinaryMeta = (Bytes, Bytes);

/// Body payload returned by [`HttpCacheStorage::lookup_hit`].
#[derive(Debug)]
pub enum HitBody {
    /// Body already buffered in memory (e.g. TinyUFO hot hit or small entry).
    Memory(Bytes),
    /// Body stored on disk at `path`, starting at `body_offset` for `body_len` bytes,
    /// read lazily in chunks on `HandleHit::read_body`.
    Disk {
        path: PathBuf,
        body_offset: u64,
        body_len: usize,
        file: Option<Arc<std::fs::File>>,
    },
}

#[cfg(test)]
impl PartialEq for HitBody {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Memory(a), Self::Memory(b)) => a == b,
            (
                Self::Disk {
                    path: p1,
                    body_offset: o1,
                    body_len: l1,
                    file: f1,
                },
                Self::Disk {
                    path: p2,
                    body_offset: o2,
                    body_len: l2,
                    file: f2,
                },
            ) => {
                p1 == p2 && o1 == o2 && l1 == l2 && f1.is_some() == f2.is_some()
            },
            _ => false,
        }
    }
}

/// Represents a cached object containing metadata and body content
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CacheObject {
    /// Tuple containing two metadata byte vectors (meta0, meta1)
    pub meta: BinaryMeta,
    /// The actual cached content
    pub body: Bytes,
}

// Maximum size for a single cached object (40MB). Entries at or above this
// threshold saturate `payload_weight` to `u16::MAX` (~256 MiB) so memory caches
// sized up to 256 MiB reject them without evicting existing hot entries; larger
// memory caches enforce the `u16::MAX * PAGE_SIZE` byte ceiling separately.
pub(crate) const MAX_OBJECT_CACHE_SIZE: usize = 10 * 1024 * PAGE_SIZE;

/// Computes the TinyUFO page weight for a serialized cache payload
/// (`meta0.len() + meta1.len() + body.len()`).
#[inline]
pub(crate) fn payload_weight(payload_len: usize) -> u16 {
    if payload_len <= PAGE_SIZE {
        return 1;
    }
    if payload_len >= MAX_OBJECT_CACHE_SIZE {
        return u16::MAX;
    }
    payload_len.div_ceil(PAGE_SIZE) as u16
}

impl CacheObject {
    /// The weight of the object in the memory cache: its size in 4 KB
    /// pages, rounded up. Rounded down, 8191 bytes weighed one page, and
    /// a cache of small objects held up to twice its budget.
    pub fn get_weight(&self) -> u16 {
        payload_weight(self.body.len() + self.meta.0.len() + self.meta.1.len())
    }
}

pub(crate) const META_SIZE_LENGTH: usize = 8;
pub(crate) const STREAMING_SPILL_THRESHOLD: usize = 64 * 1024;

/// Creates a CacheObject from bytes with the following format:
/// - First 4 bytes: meta0 size (u32)
/// - Next 4 bytes: meta1 size (u32)
/// - Next meta0_size bytes: meta0 data
/// - Next meta1_size bytes: meta1 data
/// - Remaining bytes: body data
///
/// Fallible on purpose: the bytes come from a cache file, and a cache file can
/// be shorter than its header claims (a crash or a full disk mid write). The
/// declared sizes MUST be checked against what is actually there -
/// `Bytes::split_to` panics on out of range, and with `panic = "abort"` in the
/// release profile that panic would take the whole process down on every hit
/// of the poisoned key, restart after restart, until someone deletes the file.
impl TryFrom<Bytes> for CacheObject {
    type Error = Error;
    fn try_from(value: Bytes) -> Result<Self, Self::Error> {
        // 8 bytes
        if value.len() < META_SIZE_LENGTH {
            return Err(Error::Invalid {
                message: format!(
                    "cache object is truncated, {} bytes is shorter than the header",
                    value.len()
                ),
            });
        }
        let mut data = value;

        let meta0_size = data.get_u32() as usize;
        let meta1_size = data.get_u32() as usize;
        let meta_size = meta0_size.saturating_add(meta1_size);
        if meta_size > data.len() {
            return Err(Error::Invalid {
                message: format!(
                    "cache object is truncated, meta claims {meta_size} bytes but only {} are present",
                    data.len()
                ),
            });
        }

        let meta0 = data.split_to(meta0_size);
        let meta1 = data.split_to(meta1_size);

        Ok(Self {
            meta: (meta0, meta1),
            body: data,
        })
    }
}
/// Converts a CacheObject into bytes with the following format:
/// - First 4 bytes: meta0 size (u32)
/// - Next 4 bytes: meta1 size (u32)
/// - Next meta0_size bytes: meta0 data
/// - Next meta1_size bytes: meta1 data
/// - Remaining bytes: body data
impl From<CacheObject> for Bytes {
    fn from(value: CacheObject) -> Self {
        let meta_size =
            value.meta.0.len() + value.meta.1.len() + META_SIZE_LENGTH;
        let mut buf = BytesMut::with_capacity(value.body.len() + meta_size);
        buf.put_u32(value.meta.0.len() as u32);
        buf.put_u32(value.meta.1.len() as u32);
        // `put_slice`, not `extend`: `Extend` goes through the byte
        // iterator and copies one byte at a time.
        buf.put_slice(&value.meta.0);
        buf.put_slice(&value.meta.1);
        buf.put_slice(&value.body);

        buf.into()
    }
}

#[derive(Debug)]
pub struct HttpCacheStats {
    pub reading: u32,
    pub writing: u32,
}

#[derive(Debug, Clone)]
pub struct HttpCacheClearStats {
    pub success: i32,
    pub fail: i32,
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct CacheStorageRuntimeInfo {
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_size_bytes: Option<u64>,
    pub max_size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_object_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_cache_max_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inactive_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reading: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reading_max: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writing: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writing_max: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evictions: Option<u64>,
    pub size_scan_pending: bool,
    pub evicting: bool,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct CachePhaseCounts {
    pub hits: u64,
    pub misses: u64,
    pub stales: u64,
    pub revalidated: u64,
    pub expired: u64,
    pub bypasses: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct InspectedCacheEntry {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<String>,
    pub namespace: String,
    pub storage_tier: &'static str,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub tags: Vec<String>,
    pub body_size: usize,
    pub created_at: u64,
    pub updated_at: u64,
    pub fresh_until: u64,
    pub stale_while_revalidate_secs: u32,
    pub stale_if_error_secs: u32,
    pub freshness: &'static str,
    pub has_variance: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct InspectedSliceGroup {
    pub slice_size: u64,
    pub cached_indices: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct InspectedSliceManifest {
    pub manifest_key: String,
    pub groups: Vec<InspectedSliceGroup>,
}

#[derive(Debug, Clone, Default)]
pub struct InspectedResource {
    pub entries: Vec<InspectedCacheEntry>,
    pub slice_manifest: Option<InspectedSliceManifest>,
}

/// Receives streamed cache miss body chunks directly into storage without
/// buffering the entire payload in memory.
#[async_trait]
pub trait StreamingMissWriter: Send + Sync {
    async fn write_chunk(&mut self, data: Bytes) -> Result<()>;
    async fn finish(self: Box<Self>) -> Result<()>;
}

/// Storage interface for HTTP caching operations
///
/// This trait defines the core operations needed to implement a storage backend
/// for HTTP caching. Implementations must be both `Send` and `Sync` to support
/// concurrent access.
#[async_trait]
pub trait HttpCacheStorage: Sync + Send {
    /// Retrieves a cached object from storage
    /// Returns None if not found or Some(CacheObject) if present
    async fn get(
        &self,
        key: &str,
        namespace: &[u8],
    ) -> Result<Option<CacheObject>>;

    /// Retrieves serialized metadata and a body handle (in-memory or lazy disk slice)
    /// for a cache hit. Defaults to [`Self::get`] wrapped in [`HitBody::Memory`].
    async fn lookup_hit(
        &self,
        key: &str,
        namespace: &[u8],
    ) -> Result<Option<(BinaryMeta, HitBody)>> {
        Ok(self
            .get(key, namespace)
            .await?
            .map(|obj| (obj.meta, HitBody::Memory(obj.body))))
    }

    /// Stores a cache object with the given key and namespace
    async fn put(
        &self,
        key: &str,
        namespace: &[u8],
        data: CacheObject,
    ) -> Result<()>;

    /// Updates only the metadata of an existing cached object when supported by
    /// the storage backend, returning `Ok(false)` when no object exists.
    async fn update_meta(
        &self,
        key: &str,
        namespace: &[u8],
        meta: BinaryMeta,
    ) -> Result<bool> {
        let Some(mut obj) = self.get(key, namespace).await? else {
            return Ok(false);
        };
        obj.meta = meta;
        self.put(key, namespace, obj).await?;
        Ok(true)
    }

    /// Removes a cached object from storage.
    ///
    /// # Arguments
    /// * `key` - The unique identifier for the cached object
    /// * `namespace` - The namespace to scope the cache key
    ///
    /// # Returns
    /// * `Result<Option<CacheObject>>` - The removed object if it existed
    async fn remove(
        &self,
        _key: &str,
        _namespace: &[u8],
    ) -> Result<Option<CacheObject>> {
        Ok(None)
    }

    /// Clears cached objects accessed before the specified time.
    ///
    /// # Arguments
    /// * `access_before` - Remove items last accessed before this timestamp
    ///
    /// # Returns
    /// * `Result<HttpCacheClearStats>` - Clear stats
    async fn clear(
        &self,
        _access_before: std::time::SystemTime,
    ) -> Result<HttpCacheClearStats> {
        Ok(HttpCacheClearStats {
            success: -1,
            fail: -1,
            description: "".to_string(),
        })
    }

    /// Removes every cached object in `namespace`.
    ///
    /// Storage keys are hashes, so this is only possible where the namespace
    /// survives as structure - the file backend keeps it as a directory. The
    /// default says "unsupported" (`Ok(None)`) rather than pretending: the
    /// memory backend has no way to enumerate its entries, and a purge that
    /// silently does nothing would leave stale content being served with no
    /// indication why.
    async fn purge_namespace(
        &self,
        _namespace: &str,
    ) -> Result<Option<HttpCacheClearStats>> {
        Ok(None)
    }

    /// Returns current storage statistics.
    ///
    /// # Returns
    /// * `Option<HttpCacheStats>` - Current read/write statistics if available
    fn stats(&self) -> Option<HttpCacheStats> {
        None
    }

    /// Returns the inactive duration for the cache storage.
    ///
    /// # Returns
    /// * `Option<Duration>` - The inactive duration for the cache storage
    fn inactive(&self) -> Option<Duration> {
        None
    }

    /// Called on a storage that another one has taken the place of, to
    /// let go of what it holds in memory.
    fn retire(&self) {}

    /// Maximum body size (bytes) eligible for the hot in-memory layer, or
    /// `None` when streaming miss writes are not used.
    fn max_hot_body_bytes(&self) -> Option<usize> {
        None
    }

    /// Maximum total object size (`meta0 + meta1 + body`, in bytes) this
    /// backend can store, or `None` when no upfront byte cap applies.
    fn max_cacheable_bytes(&self) -> Option<usize> {
        None
    }

    /// Starts a streaming miss write for objects that bypass the hot layer.
    /// Returns `Ok(None)` when the backend prefers buffered `put`.
    async fn begin_streaming_put(
        &self,
        _key: &str,
        _namespace: &[u8],
        _meta: BinaryMeta,
        _content_length: Option<u64>,
    ) -> Result<Option<Box<dyn StreamingMissWriter>>> {
        Ok(None)
    }

    /// Finds cached `(key, namespace)` entries matching any tag in `tags`,
    /// scoped to `namespace` when `Some`. Used by cold disk storage so
    /// pre-restart entries on disk can be purged by `Cache-Tag`.
    async fn find_keys_by_tags(
        &self,
        _namespace: Option<&str>,
        _tags: &[String],
    ) -> Result<Vec<(String, String)>> {
        Ok(Vec::new())
    }

    /// Returns runtime metadata and capacity usage for this storage backend.
    fn runtime_info(&self) -> CacheStorageRuntimeInfo {
        CacheStorageRuntimeInfo::default()
    }

    /// Inspects metadata and body byte length for `key` without modifying
    /// access timestamps, promotion layers, or cache statistics.
    async fn inspect_entry(
        &self,
        key: &str,
        namespace: &[u8],
    ) -> Result<Option<(BinaryMeta, usize, &'static str)>> {
        Ok(self
            .get(key, namespace)
            .await?
            .map(|obj| (obj.meta, obj.body.len(), "memory")))
    }

    /// Removes `key` and reports whether an entry actually existed.
    async fn remove_existing(
        &self,
        key: &str,
        namespace: &[u8],
    ) -> Result<bool> {
        Ok(self.remove(key, namespace).await?.is_some())
    }

    /// Clears every entry stored in this backend.
    async fn clear_all(&self) -> Result<HttpCacheClearStats> {
        Ok(HttpCacheClearStats {
            success: 0,
            fail: 0,
            description: String::new(),
        })
    }
}

/// Sweeps every file backend's inactive files, once every 60 ticks. A
/// backend whose sweep fails is logged and the others still get theirs.
async fn do_file_storage_clear(count: u32) -> bool {
    if !count.is_multiple_of(60) {
        return false;
    }
    for backend in get_file_backends() {
        let cache = &backend.cache;
        let Some(inactive) = cache.inactive() else {
            continue;
        };
        let Some(access_before) = SystemTime::now().checked_sub(inactive)
        else {
            continue;
        };
        match cache.clear(access_before).await {
            Ok(stats) => info!(
                target: LOG_TARGET,
                success = stats.success,
                fail = stats.fail,
                description = stats.description,
            ),
            Err(e) => error!(
                target: LOG_TARGET,
                error = %e,
                directory = backend.directory.as_deref(),
                "clear cache file fail"
            ),
        }
    }
    true
}

struct StorageClearTask {}

#[async_trait]
impl BackgroundTask for StorageClearTask {
    async fn execute(&self, count: u32) -> Result<bool, ServiceError> {
        Ok(do_file_storage_clear(count).await)
    }
}

pub fn new_storage_clear_service() -> Option<Box<dyn BackgroundTask>> {
    Some(Box::new(StorageClearTask {}))
}

const META_INDEX_SHARDS: usize = 16;
const META_INDEX_SHARD_CAP: usize = 8192;

/// Splits `raw` on commas and ASCII whitespace, trimming and appending unique
/// non-empty tag tokens to `tags`.
pub fn push_cache_tag_tokens(raw: &str, tags: &mut Vec<String>) {
    for token in raw
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
    {
        if !tags.iter().any(|existing| existing == token) {
            tags.push(token.to_string());
        }
    }
}

/// Parses deduplicated `Cache-Tag` / `X-Cache-Tag` tokens from header values.
pub fn parse_cache_tag_headers<'a, I>(values: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a http::HeaderValue>,
{
    let mut tags = Vec::new();
    for value in values {
        if let Ok(raw) = value.to_str() {
            push_cache_tag_tokens(raw, &mut tags);
        }
    }
    tags
}

fn parse_cache_tags(meta: &CacheMeta) -> Vec<String> {
    parse_cache_tag_headers(meta.headers().get_all("cache-tag"))
}

fn merge_unique_tags(
    mut existing: Vec<String>,
    incoming: Vec<String>,
) -> (Vec<String>, bool) {
    let mut changed = false;
    for tag in incoming {
        if !existing.iter().any(|t| t == &tag) {
            existing.push(tag);
            changed = true;
        }
    }
    (existing, changed)
}

fn build_slice_manifest_meta(tags: &[String]) -> Result<BinaryMeta> {
    let mut resp =
        pingora::http::ResponseHeader::build(200, None).map_err(|e| {
            Error::Invalid {
                message: e.to_string(),
            }
        })?;
    let joined = tags.join(",");
    resp.insert_header("cache-tag", &joined)
        .map_err(|e| Error::Invalid {
            message: e.to_string(),
        })?;
    resp.insert_header(SLICE_MANIFEST_META_HEADER, "1")
        .map_err(|e| Error::Invalid {
            message: e.to_string(),
        })?;
    let now = SystemTime::now();
    let meta = CacheMeta::new(
        now + Duration::from_secs(365 * 24 * 3600),
        now,
        0,
        0,
        resp,
    );
    let (m0, m1) = meta.serialize().map_err(|e| Error::Invalid {
        message: format!("serialize slice manifest meta failed: {e}"),
    })?;
    Ok((Bytes::from(m0), Bytes::from(m1)))
}

const SLICE_MANIFEST_MAGIC: &[u8; 5] = b"PSLM\x01";
const SLICE_MANIFEST_MAGIC_V2: &[u8; 5] = b"PSLM\x02";
const SLICE_MANIFEST_MAX_GROUPS: usize = 4;
const SLICE_MANIFEST_MAX_INDICES: usize = 65_536;
const SLICE_MANIFEST_MAX_BASE_REST: usize = 64 * 1024;
const SLICE_MANIFEST_META_HEADER: &str = "x-pingap-slice-manifest";
const MANIFEST_LOCK_SHARDS: usize = 32;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SliceManifestGroup {
    slice_size: u64,
    indices: Vec<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SliceManifest {
    base_rest: Option<String>,
    groups: Vec<SliceManifestGroup>,
}

fn decode_manifest_groups(
    data: &mut Bytes,
    group_count: usize,
) -> Option<Vec<SliceManifestGroup>> {
    let mut groups = Vec::with_capacity(group_count);
    for _ in 0..group_count {
        if data.remaining() < 12 {
            return None;
        }
        let slice_size = data.get_u64();
        let count = data.get_u32() as usize;
        if slice_size == 0
            || count > SLICE_MANIFEST_MAX_INDICES
            || data.remaining() < count.saturating_mul(4)
        {
            return None;
        }
        let mut indices = Vec::with_capacity(count);
        for _ in 0..count {
            indices.push(data.get_u32());
        }
        groups.push(SliceManifestGroup {
            slice_size,
            indices,
        });
    }
    if data.has_remaining() {
        return None;
    }
    Some(groups)
}

impl SliceManifest {
    fn encode(&self) -> Bytes {
        let group_count =
            self.groups.len().min(SLICE_MANIFEST_MAX_GROUPS) as u8;
        let base_bytes = self
            .base_rest
            .as_deref()
            .filter(|s| {
                !s.is_empty() && s.len() <= SLICE_MANIFEST_MAX_BASE_REST
            })
            .map(str::as_bytes);
        let base_extra = base_bytes.map_or(0, |b| 4 + b.len());
        let indices_total: usize = self
            .groups
            .iter()
            .take(usize::from(group_count))
            .map(|g| g.indices.len().min(SLICE_MANIFEST_MAX_INDICES) * 4 + 12)
            .sum();
        let mut buf = BytesMut::with_capacity(6 + base_extra + indices_total);
        if let Some(bytes) = base_bytes {
            buf.put_slice(SLICE_MANIFEST_MAGIC_V2);
            buf.put_u32(bytes.len() as u32);
            buf.put_slice(bytes);
        } else {
            buf.put_slice(SLICE_MANIFEST_MAGIC);
        }
        buf.put_u8(group_count);
        for group in self.groups.iter().take(usize::from(group_count)) {
            let count = group.indices.len().min(SLICE_MANIFEST_MAX_INDICES);
            buf.put_u64(group.slice_size);
            buf.put_u32(count as u32);
            for &idx in group.indices.iter().take(count) {
                buf.put_u32(idx);
            }
        }
        buf.freeze()
    }

    fn decode(mut data: Bytes) -> Option<Self> {
        if data.len() < 6 {
            return None;
        }
        let base_rest = match &data[..5] {
            magic if magic == SLICE_MANIFEST_MAGIC => {
                data.advance(5);
                None
            },
            magic if magic == SLICE_MANIFEST_MAGIC_V2 => {
                data.advance(5);
                if data.remaining() < 5 {
                    return None;
                }
                let base_len = data.get_u32() as usize;
                if base_len == 0
                    || base_len > SLICE_MANIFEST_MAX_BASE_REST
                    || data.remaining() < base_len + 1
                {
                    return None;
                }
                let raw = data.split_to(base_len);
                let text = std::str::from_utf8(&raw).ok()?.to_string();
                Some(text)
            },
            _ => return None,
        };
        let group_count = usize::from(data.get_u8());
        if group_count > SLICE_MANIFEST_MAX_GROUPS {
            return None;
        }
        let groups = decode_manifest_groups(&mut data, group_count)?;
        Some(Self { base_rest, groups })
    }

    fn set_base_rest(&mut self, base_rest: &str) -> bool {
        if base_rest.is_empty()
            || base_rest.len() > SLICE_MANIFEST_MAX_BASE_REST
        {
            return false;
        }
        if self.base_rest.as_deref() == Some(base_rest) {
            return false;
        }
        self.base_rest = Some(base_rest.to_string());
        true
    }

    fn into_candidates(
        self,
        namespace: &str,
        base_rest: &str,
        candidates: &mut Vec<CachePurgeEntry>,
    ) {
        for group in self.groups {
            for idx in group.indices {
                if let Some(slot) =
                    SliceSlot::aligned_segment(group.slice_size, idx)
                {
                    let key = CacheResourceKeyspace::slice_key_from_base_rest(
                        namespace, base_rest, slot,
                    );
                    candidates.push(CachePurgeEntry {
                        key: key.combined(),
                        namespace: namespace.to_string(),
                    });
                }
            }
        }
    }

    fn insert(&mut self, slice_size: u64, slice_index: u32) -> bool {
        if slice_size == 0 {
            return false;
        }
        if let Some(group) =
            self.groups.iter_mut().find(|g| g.slice_size == slice_size)
        {
            return match group.indices.binary_search(&slice_index) {
                Ok(_) => false,
                Err(pos) => {
                    if group.indices.len() >= SLICE_MANIFEST_MAX_INDICES {
                        group.indices.remove(0);
                        let adjusted = group
                            .indices
                            .binary_search(&slice_index)
                            .unwrap_or_else(|p| p);
                        group.indices.insert(adjusted, slice_index);
                    } else {
                        group.indices.insert(pos, slice_index);
                    }
                    true
                },
            };
        }
        if self.groups.len() >= SLICE_MANIFEST_MAX_GROUPS {
            self.groups.remove(0);
        }
        self.groups.push(SliceManifestGroup {
            slice_size,
            indices: vec![slice_index],
        });
        true
    }
}

#[derive(Clone, Debug)]
struct MetaIndexEntry {
    namespace: String,
    primary: String,
    offsets: PrimaryKeyOffsets,
    combined_key: String,
    tags: Vec<String>,
    seq: u64,
}

#[derive(Default)]
struct MetaIndexShardInner {
    entries: AHashMap<String, Vec<MetaIndexEntry>>,
    total: usize,
    next_seq: u64,
}

impl MetaIndexShardInner {
    fn evict_oldest_half(&mut self, max_per_shard: usize) {
        let evict_count = (max_per_shard / 2).max(1);
        if self.total < evict_count {
            return;
        }
        let mut seqs: Vec<u64> = self
            .entries
            .values()
            .flat_map(|list| list.iter().map(|entry| entry.seq))
            .collect();
        if seqs.len() < evict_count {
            return;
        }
        let (_, pivot, _) = seqs.select_nth_unstable(evict_count - 1);
        let cutoff = *pivot;
        let mut kept = 0usize;
        self.entries.retain(|_, list| {
            list.retain(|entry| entry.seq > cutoff);
            kept += list.len();
            !list.is_empty()
        });
        self.total = kept;
    }

    fn upsert(
        &mut self,
        namespace: &str,
        primary: &str,
        combined_key: &str,
        tags: Vec<String>,
        max_per_shard: usize,
    ) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        if let Some(list) = self.entries.get_mut(combined_key)
            && let Some(existing) =
                list.iter_mut().find(|entry| entry.namespace == namespace)
        {
            if !primary.is_empty() {
                existing.primary = primary.to_string();
                existing.offsets = PrimaryKeyOffsets::parse(namespace, primary);
            }
            existing.tags = tags;
            existing.seq = seq;
            return;
        }
        if self.total >= max_per_shard {
            self.evict_oldest_half(max_per_shard);
        }
        self.entries
            .entry(combined_key.to_string())
            .or_default()
            .push(MetaIndexEntry {
                namespace: namespace.to_string(),
                primary: primary.to_string(),
                offsets: PrimaryKeyOffsets::parse(namespace, primary),
                combined_key: combined_key.to_string(),
                tags,
                seq,
            });
        self.total += 1;
    }

    fn remove(&mut self, namespace: &str, combined_key: &str) {
        let Some(list) = self.entries.get_mut(combined_key) else {
            return;
        };
        let before = list.len();
        list.retain(|entry| entry.namespace != namespace);
        let removed = before.saturating_sub(list.len());
        self.total = self.total.saturating_sub(removed);
        if list.is_empty() {
            self.entries.remove(combined_key);
        }
    }

    fn remove_namespace(&mut self, namespace: &str) {
        let mut removed = 0usize;
        self.entries.retain(|_, list| {
            let before = list.len();
            list.retain(|entry| entry.namespace != namespace);
            removed += before.saturating_sub(list.len());
            !list.is_empty()
        });
        self.total = self.total.saturating_sub(removed);
    }
}

#[repr(align(128))]
#[derive(Default)]
struct MetaIndexShard {
    inner: RwLock<MetaIndexShardInner>,
}

/// Bounded 16-shard metadata index mapping cache keys to their primary strings
/// and `Cache-Tag` tokens for prefix and tag purges.
pub(crate) struct CacheMetaIndex {
    shards: [MetaIndexShard; META_INDEX_SHARDS],
    hasher: RandomState,
    max_per_shard: usize,
}

impl Default for CacheMetaIndex {
    fn default() -> Self {
        Self::with_shard_cap(META_INDEX_SHARD_CAP)
    }
}

impl CacheMetaIndex {
    pub(crate) fn with_shard_cap(max_per_shard: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| MetaIndexShard::default()),
            hasher: RandomState::new(),
            max_per_shard: max_per_shard.max(1),
        }
    }

    #[inline]
    fn shard(&self, combined_key: &str) -> &MetaIndexShard {
        let idx =
            (self.hasher.hash_one(combined_key) as usize) % META_INDEX_SHARDS;
        &self.shards[idx]
    }

    pub(crate) fn contains(&self, namespace: &str, combined_key: &str) -> bool {
        let guard = self.shard(combined_key).inner.read();
        guard.entries.get(combined_key).is_some_and(|list| {
            list.iter().any(|entry| entry.namespace == namespace)
        })
    }

    pub(crate) fn upsert(
        &self,
        namespace: &str,
        primary: &str,
        combined_key: &str,
        tags: Vec<String>,
    ) {
        let mut guard = self.shard(combined_key).inner.write();
        guard.upsert(
            namespace,
            primary,
            combined_key,
            tags,
            self.max_per_shard,
        );
    }

    pub(crate) fn remove(&self, namespace: &str, combined_key: &str) {
        let mut guard = self.shard(combined_key).inner.write();
        guard.remove(namespace, combined_key);
    }

    pub(crate) fn remove_namespace(&self, namespace: &str) {
        for shard in &self.shards {
            shard.inner.write().remove_namespace(namespace);
        }
    }

    pub(crate) fn find_by_prefix(
        &self,
        namespace: &str,
        host_and_prefix: &str,
    ) -> Vec<CachePurgeEntry> {
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if entry.offsets.matches_prefix(
                        &entry.namespace,
                        &entry.primary,
                        namespace,
                        host_and_prefix,
                    ) {
                        matches.push(CachePurgeEntry {
                            key: entry.combined_key.clone(),
                            namespace: entry.namespace.clone(),
                        });
                    }
                }
            }
        }
        matches
    }

    pub(crate) fn find_by_tags_detailed(
        &self,
        namespace: Option<&str>,
        tags: &[String],
    ) -> Vec<(CachePurgeEntry, Option<String>)> {
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if namespace.is_some_and(|ns| entry.namespace != ns) {
                        continue;
                    }
                    if entry
                        .tags
                        .iter()
                        .any(|t| tags.iter().any(|wanted| wanted == t))
                    {
                        let base_rest = entry
                            .offsets
                            .is_slice()
                            .then(|| {
                                entry
                                    .offsets
                                    .slice_base_rest(&entry.primary)
                                    .map(str::to_string)
                            })
                            .flatten();
                        matches.push((
                            CachePurgeEntry {
                                key: entry.combined_key.clone(),
                                namespace: entry.namespace.clone(),
                            },
                            base_rest,
                        ));
                    }
                }
            }
        }
        matches
    }

    pub(crate) fn get_tags(
        &self,
        namespace: &str,
        combined_key: &str,
    ) -> Option<Vec<String>> {
        let guard = self.shard(combined_key).inner.read();
        guard
            .entries
            .get(combined_key)?
            .iter()
            .find(|entry| entry.namespace == namespace)
            .map(|entry| entry.tags.clone())
    }

    pub(crate) fn find_slice_manifests_by_prefix(
        &self,
        namespace: &str,
        host_and_prefix: &str,
    ) -> Vec<(String, String)> {
        let mut seen = AHashSet::new();
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if !entry.offsets.is_slice()
                        || !entry.offsets.matches_prefix(
                            &entry.namespace,
                            &entry.primary,
                            namespace,
                            host_and_prefix,
                        )
                    {
                        continue;
                    }
                    if let Some(base_rest) =
                        entry.offsets.slice_base_rest(&entry.primary)
                    {
                        let manifest_key =
                            CacheResourceKeyspace::slice_key_from_base_rest(
                                namespace,
                                base_rest,
                                SliceSlot::Manifest,
                            )
                            .combined();
                        if seen.insert(manifest_key.clone()) {
                            matches.push((manifest_key, base_rest.to_string()));
                        }
                    }
                }
            }
        }
        matches
    }

    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.inner.read().total)
            .sum()
    }

    pub(crate) fn clear_all(&self) {
        for shard in &self.shards {
            let mut guard = shard.inner.write();
            guard.entries.clear();
            guard.total = 0;
        }
    }

    pub(crate) fn get_primary(
        &self,
        namespace: &str,
        combined_key: &str,
    ) -> Option<String> {
        let guard = self.shard(combined_key).inner.read();
        guard
            .entries
            .get(combined_key)?
            .iter()
            .find(|entry| entry.namespace == namespace)
            .filter(|entry| !entry.primary.is_empty())
            .map(|entry| entry.primary.clone())
    }

    pub(crate) fn find_by_exact_target(
        &self,
        namespace: &str,
        method_filter: Option<&str>,
        host_and_path_query: &str,
    ) -> Vec<(String, String)> {
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if entry.offsets.matches_exact_representation(
                        &entry.namespace,
                        &entry.primary,
                        namespace,
                        method_filter,
                        host_and_path_query,
                    ) {
                        matches.push((
                            entry.combined_key.clone(),
                            entry.primary.clone(),
                        ));
                    }
                }
            }
        }
        matches
    }

    pub(crate) fn find_slices_by_base(
        &self,
        namespace: &str,
        base_primary: &str,
    ) -> Vec<CachePurgeEntry> {
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if entry.offsets.is_slice_of_base(
                        &entry.namespace,
                        &entry.primary,
                        namespace,
                        base_primary,
                    ) {
                        matches.push(CachePurgeEntry {
                            key: entry.combined_key.clone(),
                            namespace: entry.namespace.clone(),
                        });
                    }
                }
            }
        }
        matches
    }

    pub(crate) fn find_slice_manifests_by_target(
        &self,
        namespace: &str,
        target: &str,
    ) -> Vec<(String, String)> {
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if entry.namespace == namespace
                        && entry.offsets.is_slice_manifest()
                        && entry.offsets.target(&entry.primary) == Some(target)
                        && let Some(base_rest) =
                            entry.offsets.slice_base_rest(&entry.primary)
                    {
                        matches.push((
                            entry.combined_key.clone(),
                            base_rest.to_string(),
                        ));
                    }
                }
            }
        }
        matches
    }
}

pub struct HttpCache {
    pub directory: Option<String>,
    pub cache: Arc<dyn HttpCacheStorage>,
    pub max_size: u64,
    pub(crate) meta_index: Arc<CacheMetaIndex>,
    manifest_locks: [tokio::sync::Mutex<()>; MANIFEST_LOCK_SHARDS],
    hits: AtomicU64,
    misses: AtomicU64,
    stales: AtomicU64,
    revalidated: AtomicU64,
    expired: AtomicU64,
    bypasses: AtomicU64,
}

impl HttpCache {
    pub fn new(
        directory: Option<String>,
        cache: Arc<dyn HttpCacheStorage>,
        max_size: u64,
    ) -> Self {
        Self {
            directory,
            cache,
            max_size,
            meta_index: Arc::new(CacheMetaIndex::default()),
            manifest_locks: std::array::from_fn(
                |_| tokio::sync::Mutex::new(()),
            ),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            stales: AtomicU64::new(0),
            revalidated: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            bypasses: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn record_phase(&self, phase: CachePhase) {
        let counter = match phase {
            CachePhase::Hit => &self.hits,
            CachePhase::Miss => &self.misses,
            CachePhase::Stale | CachePhase::StaleUpdating => &self.stales,
            CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_) => {
                &self.revalidated
            },
            CachePhase::Expired => &self.expired,
            CachePhase::Bypass => &self.bypasses,
            CachePhase::Disabled(NoCacheReason::NeverEnabled)
            | CachePhase::Uninit
            | CachePhase::CacheKey => return,
            CachePhase::Disabled(_) => &self.bypasses,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn phase_counts(&self) -> CachePhaseCounts {
        CachePhaseCounts {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            stales: self.stales.load(Ordering::Relaxed),
            revalidated: self.revalidated.load(Ordering::Relaxed),
            expired: self.expired.load(Ordering::Relaxed),
            bypasses: self.bypasses.load(Ordering::Relaxed),
        }
    }

    #[inline]
    pub fn runtime_info(&self) -> CacheStorageRuntimeInfo {
        self.cache.runtime_info()
    }

    #[inline]
    pub fn meta_index_len(&self) -> usize {
        self.meta_index.len()
    }

    pub fn find_exact_variants(
        &self,
        namespace: &str,
        method_filter: Option<&str>,
        host_and_path_query: &str,
    ) -> Vec<(String, String)> {
        self.meta_index.find_by_exact_target(
            namespace,
            method_filter,
            host_and_path_query,
        )
    }

    pub async fn remove_existing(
        &self,
        key: &str,
        namespace: &str,
    ) -> Result<bool> {
        let removed = self
            .cache
            .remove_existing(key, namespace.as_bytes())
            .await?;
        self.meta_index.remove(namespace, key);
        Ok(removed)
    }

    pub async fn inspect_entry(
        &self,
        key: &str,
        namespace: &str,
        primary_hint: Option<&str>,
    ) -> Result<Option<InspectedCacheEntry>> {
        let Some((binary_meta, body_size, storage_tier)) =
            self.cache.inspect_entry(key, namespace.as_bytes()).await?
        else {
            return Ok(None);
        };
        if binary_meta.0.is_empty() && binary_meta.1.is_empty() {
            return Ok(None);
        }
        let Ok(meta) = CacheMeta::deserialize(&binary_meta.0, &binary_meta.1)
        else {
            return Ok(None);
        };
        let now = SystemTime::now();
        let to_secs = |t: SystemTime| {
            t.duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        };
        let freshness = if meta.is_fresh(now) {
            "fresh"
        } else if meta.serve_stale_while_revalidate(now)
            || meta.serve_stale_if_error(now)
        {
            "stale"
        } else {
            "expired"
        };
        let headers = meta
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        let primary = primary_hint
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| self.meta_index.get_primary(namespace, key));
        Ok(Some(InspectedCacheEntry {
            key: key.to_string(),
            primary,
            namespace: namespace.to_string(),
            storage_tier,
            status: meta.response_header().status.as_u16(),
            headers,
            tags: parse_cache_tags(&meta),
            body_size,
            created_at: to_secs(meta.created()),
            updated_at: to_secs(meta.updated()),
            fresh_until: to_secs(meta.fresh_until()),
            stale_while_revalidate_secs: meta.stale_while_revalidate_sec(),
            stale_if_error_secs: meta.stale_if_error_sec(),
            freshness,
            has_variance: meta.variance().is_some(),
        }))
    }

    async fn inspect_slice_manifest_raw(
        &self,
        manifest_key: &str,
        namespace: &str,
    ) -> Result<Vec<InspectedSliceGroup>> {
        let Some(obj) =
            self.cache.get(manifest_key, namespace.as_bytes()).await?
        else {
            return Ok(Vec::new());
        };
        let Some(manifest) = SliceManifest::decode(obj.body) else {
            return Ok(Vec::new());
        };
        Ok(manifest
            .groups
            .into_iter()
            .map(|group| InspectedSliceGroup {
                slice_size: group.slice_size,
                cached_indices: group.indices,
            })
            .collect())
    }

    /// Inspects any persisted `slice=meta` manifest belonging to `keyspace`.
    pub async fn inspect_slice_manifest(
        &self,
        keyspace: &CacheResourceKeyspace,
    ) -> Result<Vec<InspectedSliceGroup>> {
        let manifest_key = keyspace.slice_key(SliceSlot::Manifest).combined();
        self.inspect_slice_manifest_raw(&manifest_key, keyspace.namespace())
            .await
    }

    /// Inspects all matching cached representations (`method` expanded across
    /// `variants` plus worker-local `meta_index` exact matches) and any
    /// persisted `slice=meta` manifest for `keyspace`.
    pub async fn inspect_resource(
        &self,
        keyspace: &CacheResourceKeyspace,
        method: &str,
        variants: &VariantSpec,
    ) -> Result<InspectedResource> {
        let ns = keyspace.namespace();
        let mut seen = AHashSet::new();
        let mut candidates = Vec::new();
        for prefix_keys in variants.expand_prefixes() {
            let key = keyspace.key_for(CacheSlot::Representation {
                method,
                prefix_keys: &prefix_keys,
            });
            let combined = key.combined();
            if seen.insert(combined.clone()) {
                let hint =
                    key.primary_key_str().unwrap_or_default().to_string();
                candidates.push((combined, hint));
            }
        }
        for (combined, primary) in self.find_exact_variants(
            ns,
            Some(method),
            keyspace.target().as_str(),
        ) {
            if seen.insert(combined.clone()) {
                candidates.push((combined, primary));
            }
        }
        let mut entries = Vec::new();
        for (key, hint) in candidates {
            if let Some(entry) =
                self.inspect_entry(&key, ns, Some(&hint)).await?
            {
                entries.push(entry);
            }
        }
        let manifest_key = keyspace.slice_key(SliceSlot::Manifest).combined();
        let groups = self.inspect_slice_manifest_raw(&manifest_key, ns).await?;
        let slice_manifest =
            (!groups.is_empty()).then_some(InspectedSliceManifest {
                manifest_key,
                groups,
            });
        Ok(InspectedResource {
            entries,
            slice_manifest,
        })
    }

    pub async fn clear_all(&self) -> Result<usize> {
        let stats = self.cache.clear_all().await?;
        self.meta_index.clear_all();
        Ok(stats.success.max(0) as usize)
    }

    #[inline]
    fn manifest_lock(&self, manifest_key: &str) -> &tokio::sync::Mutex<()> {
        let idx = (self.meta_index.hasher.hash_one(manifest_key) as usize)
            % MANIFEST_LOCK_SHARDS;
        &self.manifest_locks[idx]
    }

    #[inline]
    pub fn stats(&self) -> Option<HttpCacheStats> {
        self.cache.stats()
    }
    pub fn max_size(&self) -> u64 {
        self.max_size
    }

    /// Removes `key` in `namespace` from both the storage backend and the
    /// metadata index.
    pub async fn remove(
        &self,
        key: &str,
        namespace: &str,
    ) -> Result<Option<CacheObject>> {
        let removed = self.cache.remove(key, namespace.as_bytes()).await?;
        self.meta_index.remove(namespace, key);
        Ok(removed)
    }

    /// Purges all entries in `namespace` from storage and clears matching
    /// entries from the metadata index.
    pub async fn purge_namespace(
        &self,
        namespace: &str,
    ) -> Result<Option<HttpCacheClearStats>> {
        let stats = self.cache.purge_namespace(namespace).await?;
        if stats.is_some() {
            self.meta_index.remove_namespace(namespace);
        }
        Ok(stats)
    }

    async fn purge_candidates_with_seen(
        &self,
        candidates: Vec<CachePurgeEntry>,
        seen: &mut AHashSet<(String, String)>,
    ) -> Result<Vec<CachePurgeEntry>> {
        let mut purged = Vec::new();
        let is_file_backend = self.directory.is_some();
        for entry in candidates {
            if !seen.insert((entry.namespace.clone(), entry.key.clone())) {
                continue;
            }
            let removed = self
                .cache
                .remove(&entry.key, entry.namespace.as_bytes())
                .await?;
            self.meta_index.remove(&entry.namespace, &entry.key);
            if removed.is_some() || is_file_backend {
                purged.push(entry);
            }
        }
        Ok(purged)
    }

    async fn slice_segment_tags(
        &self,
        keyspace: &CacheResourceKeyspace,
        slice_size: u64,
        slice_index: u32,
    ) -> Result<Vec<String>> {
        let Some(seg_slot) =
            SliceSlot::aligned_segment(slice_size, slice_index)
        else {
            return Ok(Vec::new());
        };
        let ns = keyspace.namespace();
        let seg_key = keyspace.slice_key(seg_slot).combined();
        if let Some(tags) = self.meta_index.get_tags(ns, &seg_key) {
            return Ok(tags);
        }
        let Some((binary_meta, _, _)) =
            self.cache.inspect_entry(&seg_key, ns.as_bytes()).await?
        else {
            return Ok(Vec::new());
        };
        Ok(CacheMeta::deserialize(&binary_meta.0, &binary_meta.1)
            .map(|meta| parse_cache_tags(&meta))
            .unwrap_or_default())
    }

    async fn try_purge_cold_slice_manifest(
        &self,
        namespace: &str,
        key: &str,
        seen: &mut AHashSet<(String, String)>,
    ) -> Result<Option<Vec<CachePurgeEntry>>> {
        let Some((binary_meta, _, _)) =
            self.cache.inspect_entry(key, namespace.as_bytes()).await?
        else {
            return Ok(None);
        };
        let Ok(meta) = CacheMeta::deserialize(&binary_meta.0, &binary_meta.1)
        else {
            return Ok(None);
        };
        if !meta.headers().contains_key(SLICE_MANIFEST_META_HEADER) {
            return Ok(None);
        }
        let Some(obj) = self.cache.get(key, namespace.as_bytes()).await? else {
            return Ok(None);
        };
        let Some(manifest) = SliceManifest::decode(obj.body) else {
            return Ok(None);
        };
        let Some(base_rest) = manifest.base_rest else {
            return Ok(None);
        };
        let base_primary = format!("{namespace}{base_rest}");
        let group_purged = self
            .purge_manifest_group(
                namespace,
                key,
                &base_primary,
                &base_rest,
                seen,
            )
            .await?;
        Ok(Some(group_purged))
    }

    /// Purges cached entries in `namespace` whose primary key matches
    /// `<METHOD>:<host><prefix>`, expanding any `slice=meta` manifests before
    /// deleting them so evicted slice segments are removed together.
    pub async fn purge_by_prefix(
        &self,
        namespace: &str,
        host_and_prefix: &str,
    ) -> Result<Vec<CachePurgeEntry>> {
        let mut seen = AHashSet::new();
        let mut purged = Vec::new();
        for (manifest_key, base_rest) in self
            .meta_index
            .find_slice_manifests_by_prefix(namespace, host_and_prefix)
        {
            let base_primary = format!("{namespace}{base_rest}");
            purged.extend(
                self.purge_manifest_group(
                    namespace,
                    &manifest_key,
                    &base_primary,
                    &base_rest,
                    &mut seen,
                )
                .await?,
            );
        }
        let candidates =
            self.meta_index.find_by_prefix(namespace, host_and_prefix);
        purged.extend(
            self.purge_candidates_with_seen(candidates, &mut seen)
                .await?,
        );
        Ok(purged)
    }

    /// Purges cached entries matching any tag in `tags` (scoped to `namespace`
    /// when `Some`), searching both the in-memory index and cold disk storage
    /// and cascading any matched `Cache Slice` entries with their `slice=meta`
    /// manifest.
    pub async fn purge_by_tags(
        &self,
        namespace: Option<&str>,
        tags: &[String],
    ) -> Result<Vec<CachePurgeEntry>> {
        if tags.is_empty() {
            return Ok(Vec::new());
        }
        let mut seen = AHashSet::new();
        let mut purged = Vec::new();
        let mut direct_candidates = Vec::new();

        for (entry, slice_base_rest) in
            self.meta_index.find_by_tags_detailed(namespace, tags)
        {
            if let Some(base_rest) = slice_base_rest {
                let manifest_key =
                    CacheResourceKeyspace::slice_key_from_base_rest(
                        &entry.namespace,
                        &base_rest,
                        SliceSlot::Manifest,
                    )
                    .combined();
                let base_primary = format!("{}{}", entry.namespace, base_rest);
                purged.extend(
                    self.purge_manifest_group(
                        &entry.namespace,
                        &manifest_key,
                        &base_primary,
                        &base_rest,
                        &mut seen,
                    )
                    .await?,
                );
            } else {
                direct_candidates.push(entry);
            }
        }

        let disk_matches =
            self.cache.find_keys_by_tags(namespace, tags).await?;
        for (key, ns) in disk_matches {
            if seen.contains(&(ns.clone(), key.clone())) {
                continue;
            }
            if let Some(group_purged) = self
                .try_purge_cold_slice_manifest(&ns, &key, &mut seen)
                .await?
            {
                purged.extend(group_purged);
            } else {
                direct_candidates.push(CachePurgeEntry { key, namespace: ns });
            }
        }
        purged.extend(
            self.purge_candidates_with_seen(direct_candidates, &mut seen)
                .await?,
        );
        Ok(purged)
    }

    /// Records a newly cached slice index in `keyspace`'s persisted slice
    /// manifest (`slice=meta`) and indexes the manifest key for prefix and
    /// resource purges.
    pub async fn record_slice_cached(
        &self,
        keyspace: &CacheResourceKeyspace,
        slice_size: u64,
        slice_index: u32,
    ) -> Result<()> {
        if slice_size == 0 {
            return Ok(());
        }
        let seg_tags = self
            .slice_segment_tags(keyspace, slice_size, slice_index)
            .await?;
        let ns = keyspace.namespace();
        let manifest_ck = keyspace.slice_key(SliceSlot::Manifest);
        let manifest_key = manifest_ck.combined();
        let manifest_primary =
            manifest_ck.primary_key_str().unwrap_or_default();
        let base_get = keyspace.plain_representation_key("GET");
        let base_primary = base_get.primary_key_str().unwrap_or_default();
        let base_rest = base_primary.strip_prefix(ns).unwrap_or(base_primary);
        let _guard = self.manifest_lock(&manifest_key).lock().await;
        let existing = self.cache.get(&manifest_key, ns.as_bytes()).await?;
        let existing_tags = existing
            .as_ref()
            .and_then(|obj| {
                CacheMeta::deserialize(&obj.meta.0, &obj.meta.1).ok()
            })
            .map(|meta| parse_cache_tags(&meta))
            .unwrap_or_default();
        let (merged_tags, tags_changed) =
            merge_unique_tags(existing_tags, seg_tags);
        let mut manifest = existing
            .as_ref()
            .and_then(|obj| SliceManifest::decode(obj.body.clone()))
            .unwrap_or_default();
        let base_changed = manifest.set_base_rest(base_rest);
        let index_changed = manifest.insert(slice_size, slice_index);
        if index_changed || tags_changed || base_changed || existing.is_none() {
            let meta = if merged_tags.is_empty() {
                (Bytes::new(), Bytes::new())
            } else {
                build_slice_manifest_meta(&merged_tags)?
            };
            self.cache
                .put(
                    &manifest_key,
                    ns.as_bytes(),
                    CacheObject {
                        meta,
                        body: manifest.encode(),
                    },
                )
                .await?;
        }
        self.meta_index.upsert(
            ns,
            manifest_primary,
            &manifest_key,
            merged_tags,
        );
        Ok(())
    }

    /// Removes a single [`SliceSlot`] belonging to `keyspace`.
    pub async fn remove_slice_slot(
        &self,
        keyspace: &CacheResourceKeyspace,
        slot: SliceSlot,
    ) -> Result<bool> {
        let key = keyspace.slice_key(slot);
        self.remove_existing(&key.combined(), key.user_tag()).await
    }

    async fn purge_existing_candidates(
        &self,
        candidates: Vec<CachePurgeEntry>,
        seen: &mut AHashSet<(String, String)>,
    ) -> Result<Vec<CachePurgeEntry>> {
        let mut purged = Vec::new();
        for entry in candidates {
            if !seen.insert((entry.namespace.clone(), entry.key.clone())) {
                continue;
            }
            if self.remove_existing(&entry.key, &entry.namespace).await? {
                purged.push(entry);
            }
        }
        Ok(purged)
    }

    async fn purge_manifest_group(
        &self,
        namespace: &str,
        manifest_key: &str,
        base_primary: &str,
        base_rest: &str,
        seen: &mut AHashSet<(String, String)>,
    ) -> Result<Vec<CachePurgeEntry>> {
        let mut candidates =
            self.meta_index.find_slices_by_base(namespace, base_primary);
        let _guard = self.manifest_lock(manifest_key).lock().await;
        if let Some(obj) =
            self.cache.get(manifest_key, namespace.as_bytes()).await?
        {
            candidates.push(CachePurgeEntry {
                key: manifest_key.to_string(),
                namespace: namespace.to_string(),
            });
            if let Some(manifest) = SliceManifest::decode(obj.body) {
                manifest.into_candidates(namespace, base_rest, &mut candidates);
            }
        }
        self.purge_existing_candidates(candidates, seen).await
    }

    /// Purges `slice=meta` and all cached slice segments belonging to `keyspace`,
    /// checking both the in-memory metadata index and the persisted manifest.
    pub async fn purge_slices(
        &self,
        keyspace: &CacheResourceKeyspace,
    ) -> Result<Vec<CachePurgeEntry>> {
        let ns = keyspace.namespace();
        let manifest_key = keyspace.slice_key(SliceSlot::Manifest).combined();
        let base_get = keyspace.plain_representation_key("GET");
        let base_primary = base_get.primary_key_str().unwrap_or_default();
        let base_rest = base_primary.strip_prefix(ns).unwrap_or(base_primary);
        let mut seen = AHashSet::new();
        self.purge_manifest_group(
            ns,
            &manifest_key,
            base_primary,
            base_rest,
            &mut seen,
        )
        .await
    }

    /// Executes full worker-local cascade invalidation for `spec` (`GET`/`HEAD`
    /// expanded across `spec.variants`, worker-local `meta_index` exact matches
    /// when `spec.scope == AllIndexedVariants`, `slice=meta`, and all cached
    /// `Cache Slice` segments).
    pub async fn purge_resource(
        &self,
        spec: &ResourcePurgeSpec,
    ) -> Result<Vec<CachePurgeEntry>> {
        let ns = spec.keyspace.namespace();
        let target = spec.keyspace.target().as_str();
        let mut candidates = Vec::new();
        for prefix_keys in spec.variants.expand_prefixes() {
            for method in ["GET", "HEAD"] {
                let key = spec.keyspace.key_for(CacheSlot::Representation {
                    method,
                    prefix_keys: &prefix_keys,
                });
                candidates.push(CachePurgeEntry {
                    key: key.combined(),
                    namespace: ns.to_string(),
                });
            }
        }
        if spec.scope == HeaderMatchScope::AllIndexedVariants {
            for (combined, _) in
                self.meta_index.find_by_exact_target(ns, None, target)
            {
                candidates.push(CachePurgeEntry {
                    key: combined,
                    namespace: ns.to_string(),
                });
            }
        }
        let mut seen = AHashSet::with_capacity(candidates.len());
        let mut purged = self
            .purge_existing_candidates(candidates, &mut seen)
            .await?;

        let primary_manifest =
            spec.keyspace.slice_key(SliceSlot::Manifest).combined();
        let base_get = spec.keyspace.plain_representation_key("GET");
        let base_primary = base_get.primary_key_str().unwrap_or_default();
        let base_rest = base_primary.strip_prefix(ns).unwrap_or(base_primary);
        purged.extend(
            self.purge_manifest_group(
                ns,
                &primary_manifest,
                base_primary,
                base_rest,
                &mut seen,
            )
            .await?,
        );

        if spec.scope == HeaderMatchScope::AllIndexedVariants {
            for (extra_manifest, extra_rest) in
                self.meta_index.find_slice_manifests_by_target(ns, target)
            {
                if extra_manifest == primary_manifest {
                    continue;
                }
                let extra_base = format!("{ns}{extra_rest}");
                purged.extend(
                    self.purge_manifest_group(
                        ns,
                        &extra_manifest,
                        &extra_base,
                        &extra_rest,
                        &mut seen,
                    )
                    .await?,
                );
            }
        }
        Ok(purged)
    }
}

impl CachePhaseObserver for HttpCache {
    #[inline]
    fn on_cache_phase(&self, phase: CachePhase) {
        self.record_phase(phase);
    }
}

/// The most of a cached body that is handed out at once.
///
/// The body is in memory whole, and used to be handed out whole. Whatever
/// holds a response back by what has gone out - the pace of a
/// `bandwidth_limit` - then had one piece to hold back: nothing for as
/// long as all of it takes at the rate, and all of it at once after that.
/// A piece of this size is what a read from an upstream brings.
pub(crate) const HIT_CHUNK_SIZE: usize = 64 * 1024;
/// Read-ahead window size for [`DiskHit`] (4x [`HIT_CHUNK_SIZE`]).
pub(crate) const DISK_READAHEAD_SIZE: usize = 4 * HIT_CHUNK_SIZE;

/// Handles cache hits by managing access to cached content
pub struct CompleteHit {
    /// The cached content
    body: Bytes,
    /// Whether the content has been read
    done: bool,
    /// Start position for range requests
    range_start: usize,
    /// End position for range requests
    range_end: usize,
}

/// Handles cache hits backed by an on-disk file, reading only the requested
/// byte range lazily in [`HIT_CHUNK_SIZE`] pieces.
pub struct DiskHit {
    path: PathBuf,
    body_offset: u64,
    body_len: usize,
    #[cfg(unix)]
    file: Option<Arc<std::fs::File>>,
    #[cfg(not(unix))]
    file: Option<std::fs::File>,
    #[cfg(not(unix))]
    needs_seek: bool,
    buffered: Bytes,
    done: bool,
    range_start: usize,
    range_end: usize,
    #[cfg(test)]
    blocking_reads: usize,
}

/// Whether `hit` - the handler of a response found in a storage of this
/// crate - has handed out the last piece of the body it was asked for.
/// `false` for the handler of any other storage.
///
/// For the proxy, on the one path where pingora does not say where a body
/// from the cache ends: see `Server::response_body_filter`.
pub fn is_hit_read_to_the_end(hit: &(dyn Any + Send + Sync)) -> bool {
    hit.downcast_ref::<CompleteHit>()
        .is_some_and(|hit| hit.done)
        || hit.downcast_ref::<DiskHit>().is_some_and(|hit| hit.done)
}

fn resolve_seek_range(
    body_len: usize,
    start: usize,
    end: Option<usize>,
) -> Result<(usize, usize)> {
    if start >= body_len {
        return Err(Error::Invalid {
            message: format!("seek start out of range {start} >= {body_len}"),
        });
    }
    let range_end = match end {
        Some(end) if end < start => {
            return Err(Error::Invalid {
                message: format!("seek end {end} < start {start}"),
            });
        },
        Some(end) => body_len.min(end),
        None => body_len,
    };
    Ok((start, range_end))
}

impl CompleteHit {
    /// The next piece of what is asked for, `None` once all of it has
    /// been handed out. A body of nothing is one empty piece.
    fn get(&mut self) -> Option<Bytes> {
        if self.done {
            return None;
        }
        if self.body.is_empty() && self.range_start == 0 && self.range_end == 0
        {
            self.done = true;
            return Some(Bytes::new());
        }
        if self.range_start >= self.range_end {
            self.done = true;
            return None;
        }
        let end = self
            .range_end
            .min(self.range_start.saturating_add(HIT_CHUNK_SIZE));
        let piece = self.body.slice(self.range_start..end);
        self.range_start = end;
        self.done = end >= self.range_end;
        Some(piece)
    }

    fn seek(&mut self, start: usize, end: Option<usize>) -> Result<()> {
        let (range_start, range_end) =
            resolve_seek_range(self.body.len(), start, end)?;
        self.range_start = range_start;
        self.range_end = range_end;
        // seek resets read so that one handler can be used for multiple ranges
        self.done = false;
        Ok(())
    }
}

#[async_trait]
impl HandleHit for CompleteHit {
    async fn read_body(&mut self) -> pingora::Result<Option<Bytes>> {
        Ok(self.get())
    }
    async fn finish(
        self: Box<Self>, // because self is always used as a trait object
        _storage: &'static (dyn Storage + Sync),
        _key: &CacheKey,
        _trace: &SpanHandle,
    ) -> pingora::Result<()> {
        Ok(())
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn seek(
        &mut self,
        start: usize,
        end: Option<usize>,
    ) -> pingora::Result<()> {
        self.seek(start, end)?;
        Ok(())
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

impl DiskHit {
    /// Creates a lazy disk-backed hit handler over `[0, body_len)` starting at
    /// `body_offset` in `path`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(path: PathBuf, body_offset: u64, body_len: usize) -> Self {
        Self::from_file(path, None, body_offset, body_len)
    }

    /// Creates a lazy disk-backed hit handler from an already-opened `file`
    /// positioned at `body_offset`, or falls back to opening `path` lazily when
    /// `file` is `None`.
    pub fn from_file(
        path: PathBuf,
        file: Option<Arc<std::fs::File>>,
        body_offset: u64,
        body_len: usize,
    ) -> Self {
        #[cfg(not(unix))]
        let _ = &file;
        Self {
            path,
            body_offset,
            body_len,
            #[cfg(unix)]
            file,
            #[cfg(not(unix))]
            file: None,
            #[cfg(not(unix))]
            needs_seek: true,
            buffered: Bytes::new(),
            done: false,
            range_start: 0,
            range_end: body_len,
            #[cfg(test)]
            blocking_reads: 0,
        }
    }

    fn seek_range(&mut self, start: usize, end: Option<usize>) -> Result<()> {
        let (range_start, range_end) =
            resolve_seek_range(self.body_len, start, end)?;
        self.range_start = range_start;
        self.range_end = range_end;
        self.buffered = Bytes::new();
        #[cfg(not(unix))]
        {
            self.needs_seek = true;
        }
        // seek resets read so that one handler can be used for multiple ranges
        self.done = false;
        Ok(())
    }

    #[cfg(unix)]
    async fn read_ahead_chunk(
        &mut self,
        target_offset: u64,
        read_len: usize,
    ) -> Result<Bytes> {
        let path = self.path.clone();
        let file = self.file.clone();
        let (file, buf) = tokio::task::spawn_blocking(move || {
            let f = match file {
                Some(f) => f,
                None => Arc::new(std::fs::File::open(&path)?),
            };
            let buf = read_at_exact(&f, read_len, target_offset)?;
            Ok::<_, std::io::Error>((f, buf))
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("disk cache read task failed: {e}"),
        })?
        .map_err(|source| Error::Io { source })?;

        if self.file.is_none() {
            self.file = Some(file);
        }
        Ok(Bytes::from(buf))
    }

    #[cfg(not(unix))]
    async fn read_ahead_chunk(
        &mut self,
        target_offset: u64,
        read_len: usize,
    ) -> Result<Bytes> {
        let path = self.path.clone();
        let file = self.file.take();
        let needs_seek = self.needs_seek;
        let (file, buf) = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = match file {
                Some(mut f) => {
                    if needs_seek {
                        f.seek(SeekFrom::Start(target_offset))?;
                    }
                    f
                },
                None => {
                    let mut f = std::fs::File::open(&path)?;
                    f.seek(SeekFrom::Start(target_offset))?;
                    f
                },
            };
            let mut buf = vec![0u8; read_len];
            f.read_exact(&mut buf)?;
            Ok::<_, std::io::Error>((f, buf))
        })
        .await
        .map_err(|e| Error::Invalid {
            message: format!("disk cache read task failed: {e}"),
        })?
        .map_err(|source| Error::Io { source })?;

        self.file = Some(file);
        self.needs_seek = false;
        Ok(Bytes::from(buf))
    }
}

#[cfg(unix)]
fn read_at_exact(
    file: &std::fs::File,
    len: usize,
    target_offset: u64,
) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        let offset = target_offset.saturating_add(filled as u64);
        match file.read_at(&mut buf[filled..], offset) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading cache file",
                ));
            },
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(buf)
}

#[async_trait]
impl HandleHit for DiskHit {
    async fn read_body(&mut self) -> pingora::Result<Option<Bytes>> {
        if self.done || self.range_start >= self.range_end {
            self.done = true;
            return Ok(None);
        }
        if self.buffered.is_empty() {
            let remaining = self.range_end - self.range_start;
            let read_len = remaining.min(DISK_READAHEAD_SIZE);
            let target_offset =
                self.body_offset.saturating_add(self.range_start as u64);
            #[cfg(test)]
            {
                self.blocking_reads += 1;
            }
            self.buffered =
                self.read_ahead_chunk(target_offset, read_len).await?;
        }
        let chunk_len = self.buffered.len().min(HIT_CHUNK_SIZE);
        let piece = self.buffered.split_to(chunk_len);
        self.range_start += chunk_len;
        self.done = self.range_start >= self.range_end;
        Ok(Some(piece))
    }

    async fn finish(
        self: Box<Self>,
        _storage: &'static (dyn Storage + Sync),
        _key: &CacheKey,
        _trace: &SpanHandle,
    ) -> pingora::Result<()> {
        Ok(())
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn seek(
        &mut self,
        start: usize,
        end: Option<usize>,
    ) -> pingora::Result<()> {
        self.seek_range(start, end)?;
        Ok(())
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

fn parse_content_length(meta: &CacheMeta) -> Option<u64> {
    meta.headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok())
}

#[inline]
fn should_spill_payload(
    hot_limit: Option<usize>,
    meta_len: usize,
    body_len: u64,
) -> bool {
    let Some(hot_limit) = hot_limit else {
        return false;
    };
    let total_payload = (meta_len as u64).saturating_add(body_len);
    total_payload > hot_limit as u64
        && total_payload >= STREAMING_SPILL_THRESHOLD as u64
}

/// Handles cache misses by collecting and storing new content
pub struct ObjectMissHandler {
    /// Metadata to store with the cached content
    meta: BinaryMeta,
    /// Buffer for collecting the body content while below spill threshold
    body: BytesMut,
    /// Total body bytes written across buffered and streamed chunks
    body_bytes: usize,
    /// Known Content-Length from response headers, if present
    content_length: Option<u64>,
    /// Whether `begin_streaming_put` has already been attempted on write
    streaming_checked: bool,
    /// Active streaming writer once spilled out of `BytesMut`
    writer: Option<Box<dyn StreamingMissWriter>>,
    /// Whether this miss exceeded `max_cacheable_bytes` and was discarded
    discarded: bool,
    /// Cache key for storing the final object
    key: String,
    /// Primary key for storing the final object
    primary_key: String,
    /// Namespace for storing the final object
    namespace: Vec<u8>,
    /// Parsed `Cache-Tag` tokens for indexing once stored
    tags: Vec<String>,
    /// Shared metadata index on the parent `HttpCache`
    meta_index: Option<Arc<CacheMetaIndex>>,
    /// Reference to the storage backend
    cache: Arc<dyn HttpCacheStorage>,
}

impl ObjectMissHandler {
    fn total_payload_with_incoming(&self, incoming_len: usize) -> u64 {
        let meta_len =
            self.meta.0.len().saturating_add(self.meta.1.len()) as u64;
        let accumulated = self.body_bytes.saturating_add(incoming_len) as u64;
        let known_or_accumulated = self
            .content_length
            .map_or(accumulated, |cl| cl.max(accumulated));
        meta_len.saturating_add(known_or_accumulated)
    }

    fn exceeds_max_cacheable_bytes(&self, incoming_len: usize) -> bool {
        self.cache.max_cacheable_bytes().is_some_and(|max_bytes| {
            self.total_payload_with_incoming(incoming_len) > max_bytes as u64
        })
    }

    fn discard_buffering(&mut self) {
        self.discarded = true;
        self.body = BytesMut::new();
        self.writer = None;
    }

    fn should_spill_on_write(&self, incoming_len: usize) -> bool {
        if self.discarded || self.exceeds_max_cacheable_bytes(incoming_len) {
            return false;
        }
        let meta_len = self.meta.0.len().saturating_add(self.meta.1.len());
        let accumulated = self.body_bytes.saturating_add(incoming_len) as u64;
        let known_or_accumulated = self
            .content_length
            .map_or(accumulated, |cl| cl.max(accumulated));
        should_spill_payload(
            self.cache.max_hot_body_bytes(),
            meta_len,
            known_or_accumulated,
        )
    }

    async fn try_spill_to_writer(
        &mut self,
        data: Bytes,
    ) -> Result<Option<Bytes>> {
        let total_len = (self.body.len().saturating_add(data.len())) as u64;
        let content_length = self.content_length.filter(|&cl| cl >= total_len);
        let Some(mut writer) = self
            .cache
            .begin_streaming_put(
                &self.key,
                &self.namespace,
                self.meta.clone(),
                content_length,
            )
            .await?
        else {
            return Ok(Some(data));
        };
        if !self.body.is_empty() {
            let buffered = self.body.split().freeze();
            writer.write_chunk(buffered).await?;
        }
        writer.write_chunk(data).await?;
        self.writer = Some(writer);
        Ok(None)
    }
}

#[async_trait]
impl HandleMiss for ObjectMissHandler {
    async fn write_body(
        &mut self,
        data: bytes::Bytes,
        _eof: bool,
    ) -> pingora::Result<()> {
        if self.discarded {
            return Ok(());
        }
        let incoming_len = data.len();
        if self.exceeds_max_cacheable_bytes(incoming_len) {
            self.discard_buffering();
            return Ok(());
        }
        let should_spill = !self.streaming_checked
            && self.writer.is_none()
            && self.should_spill_on_write(incoming_len);
        self.body_bytes = self.body_bytes.saturating_add(incoming_len);
        if let Some(writer) = self.writer.as_mut() {
            writer.write_chunk(data).await?;
            return Ok(());
        }
        let data = if should_spill {
            self.streaming_checked = true;
            match self.try_spill_to_writer(data).await? {
                Some(remaining) => remaining,
                None => return Ok(()),
            }
        } else {
            data
        };
        self.body.extend_from_slice(&data);
        Ok(())
    }

    async fn finish(mut self: Box<Self>) -> pingora::Result<MissFinishType> {
        if self.discarded || self.exceeds_max_cacheable_bytes(0) {
            self.discard_buffering();
            let _ = self.cache.remove(&self.key, &self.namespace).await;
            if let Some(index) = &self.meta_index {
                let ns =
                    std::str::from_utf8(&self.namespace).unwrap_or_default();
                index.remove(ns, &self.key);
            }
            debug!(
                target: LOG_TARGET,
                key = self.key,
                primary_key = self.primary_key,
                namespace = std::str::from_utf8(&self.namespace).ok(),
                "discard oversized cache miss object"
            );
            return Ok(MissFinishType::Created(0));
        }
        // The same bytes `CacheObject::get_weight` counts. pingora's
        // eviction admits an entry by this size (`eviction = true` on
        // the memory cache). The body alone under-counted every entry
        // by its headers.
        let size = self.body_bytes + self.meta.0.len() + self.meta.1.len();
        info!(
            target: LOG_TARGET,
            key = self.key,
            primary_key = self.primary_key,
            namespace = std::str::from_utf8(&self.namespace).ok(),
            size,
            "put data to cache"
        );
        if let Some(writer) = self.writer.take() {
            writer.finish().await?;
        } else {
            let _ = self
                .cache
                .put(
                    &self.key,
                    &self.namespace,
                    CacheObject {
                        meta: self.meta,
                        body: self.body.into(),
                    },
                )
                .await?;
        }
        if let Some(index) = &self.meta_index {
            let ns = std::str::from_utf8(&self.namespace).unwrap_or_default();
            index.upsert(
                ns,
                &self.primary_key,
                &self.key,
                std::mem::take(&mut self.tags),
            );
        }

        Ok(MissFinishType::Created(size))
    }
}

impl HttpCache {
    async fn build_miss_handler(
        &self,
        key: &CacheKey,
        meta: &CacheMeta,
    ) -> pingora::Result<ObjectMissHandler> {
        let content_length = parse_content_length(meta);
        let hash = key.combined();
        let (meta0, meta1) = meta.serialize()?;
        let meta_len = meta0.len().saturating_add(meta1.len());
        let binary_meta: BinaryMeta = (meta0.into(), meta1.into());
        let namespace = key.user_tag().as_bytes().to_vec();
        let discarded =
            self.cache.max_cacheable_bytes().is_some_and(|max_bytes| {
                meta_len > max_bytes
                    || content_length.is_some_and(|cl| {
                        (meta_len as u64).saturating_add(cl) > max_bytes as u64
                    })
            });

        let (writer, streaming_checked) = if !discarded
            && let Some(cl) = content_length
            && should_spill_payload(
                self.cache.max_hot_body_bytes(),
                meta_len,
                cl,
            ) {
            let writer = self
                .cache
                .begin_streaming_put(
                    &hash,
                    &namespace,
                    binary_meta.clone(),
                    Some(cl),
                )
                .await?;
            (writer, true)
        } else {
            (None, false)
        };

        // Size the body buffer from Content-Length when there is one, capped
        // at the largest object worth caching: the header is the origin's
        // word, not a reason to reserve gigabytes up front. Skip preallocation
        // when streaming directly to disk or when already discarded.
        let capacity = if discarded || writer.is_some() {
            0
        } else {
            content_length
                .and_then(|cl| usize::try_from(cl).ok())
                .unwrap_or(5 * 1024)
                .min(MAX_OBJECT_CACHE_SIZE)
        };
        Ok(ObjectMissHandler {
            meta: binary_meta,
            key: hash,
            primary_key: key.primary_key_str().unwrap_or_default().to_string(),
            namespace,
            tags: parse_cache_tags(meta),
            meta_index: Some(self.meta_index.clone()),
            cache: self.cache.clone(),
            body: BytesMut::with_capacity(capacity),
            body_bytes: 0,
            content_length,
            streaming_checked,
            writer,
            discarded,
        })
    }
}

#[async_trait]
impl Storage for HttpCache {
    async fn lookup(
        &'static self,
        key: &CacheKey,
        _trace: &SpanHandle,
    ) -> pingora::Result<Option<(CacheMeta, HitHandler)>> {
        let namespace_str = key.user_tag();
        let namespace = namespace_str.as_bytes();
        let hash = key.combined();
        if let Some((binary_meta, body)) =
            self.cache.lookup_hit(&hash, namespace).await?
        {
            let meta = CacheMeta::deserialize(&binary_meta.0, &binary_meta.1)?;
            if !self.meta_index.contains(namespace_str, &hash) {
                let primary = key.primary_key_str().unwrap_or_default();
                self.meta_index.upsert(
                    namespace_str,
                    primary,
                    &hash,
                    parse_cache_tags(&meta),
                );
            }
            let hit_handler: HitHandler = match body {
                HitBody::Memory(body) => {
                    let size = body.len();
                    Box::new(CompleteHit {
                        body,
                        done: false,
                        range_start: 0,
                        range_end: size,
                    })
                },
                HitBody::Disk {
                    path,
                    body_offset,
                    body_len,
                    file,
                } => Box::new(DiskHit::from_file(
                    path,
                    file,
                    body_offset,
                    body_len,
                )),
            };
            Ok(Some((meta, hit_handler)))
        } else {
            Ok(None)
        }
    }

    async fn get_miss_handler(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> pingora::Result<MissHandler> {
        Ok(Box::new(self.build_miss_handler(key, meta).await?))
    }

    async fn purge(
        &'static self,
        target: PurgeTarget<'_>,
        _type: PurgeType,
        _trace: &SpanHandle,
    ) -> pingora::Result<PurgeOutcome> {
        // This usually purges the primary key because, without a lookup,
        // the variance key is usually empty.
        let key = target.key();
        let hash = key.combined();
        let namespace = key.user_tag();
        // The namespace rides in user_tag, which a CompactCacheKey keeps, so
        // the purge reaches the same partition the entry was written to.
        let cache_removed =
            match self.cache.remove(&hash, namespace.as_bytes()).await {
                Ok(result) => result.is_some(),
                Err(_) => false,
            };
        self.meta_index.remove(namespace, &hash);
        // These storages have no per-entry identity beyond the key itself,
        // so an active purge has no CacheEntryId to report.
        Ok(if cache_removed {
            PurgeOutcome::Purged(None)
        } else {
            PurgeOutcome::NotFound
        })
    }

    async fn update_meta(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> pingora::Result<bool> {
        let namespace_str = key.user_tag();
        let namespace = namespace_str.as_bytes();
        let hash = key.combined();
        let (meta0, meta1) = meta.serialize()?;
        if self
            .cache
            .update_meta(&hash, namespace, (meta0.into(), meta1.into()))
            .await?
        {
            self.meta_index.upsert(
                namespace_str,
                key.primary_key_str().unwrap_or_default(),
                &hash,
                parse_cache_tags(meta),
            );
            Ok(true)
        } else {
            Err(Error::Invalid {
                message: "no meta found".to_string(),
            }
            .into())
        }
    }

    fn support_streaming_partial_write(&self) -> bool {
        false
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tiny::{CacheMode, TinyUfoCache};
    use bytes::{Bytes, BytesMut};
    use pingora::cache::storage::{HitHandler, MissHandler};
    use pretty_assertions::assert_eq;
    use std::sync::Arc;

    #[test]
    fn test_cache_object_round_trip() {
        let obj = CacheObject {
            meta: (Bytes::from_static(b"meta0"), Bytes::from_static(b"meta1")),
            body: Bytes::from_static(b"cache body"),
        };
        let buf: Bytes = obj.clone().into();
        assert_eq!(obj, CacheObject::try_from(buf).unwrap());
    }

    #[test]
    fn test_cache_object_rejects_truncated_bytes() {
        // What a crash or a full disk mid write leaves behind: every prefix of
        // a valid encoding. None of them may panic - with `panic = "abort"`
        // that would abort the process on every hit of the poisoned key.
        let full: Bytes = CacheObject {
            meta: (Bytes::from_static(b"meta0"), Bytes::from_static(b"meta1")),
            body: Bytes::from_static(b"cache body"),
        }
        .into();
        for len in 0..full.len() {
            let truncated = full.slice(0..len);
            let result = CacheObject::try_from(truncated);
            // Anything shorter than header + both metas must be rejected;
            // only the body may legitimately be shorter (its length is not
            // recorded, so a torn body is indistinguishable from a short one).
            if len < META_SIZE_LENGTH + b"meta0meta1".len() {
                assert_eq!(true, result.is_err(), "len {len} must be rejected");
            }
        }

        // Sizes that overflow when added must not wrap around the check.
        let mut evil = BytesMut::new();
        evil.put_u32(u32::MAX);
        evil.put_u32(u32::MAX);
        evil.extend_from_slice(b"tiny");
        assert_eq!(true, CacheObject::try_from(Bytes::from(evil)).is_err());
    }

    #[tokio::test]
    async fn test_complete_hit() {
        let body = Bytes::from_static(b"Hello World!");
        let size = body.len();
        let hit = CompleteHit {
            body,
            done: false,
            range_start: 0,
            range_end: size,
        };
        let mut handle: HitHandler = Box::new(hit);
        let body = handle.read_body().await.unwrap();
        assert_eq!(true, body.is_some());
        assert_eq!(b"Hello World!", body.unwrap().as_ref());

        handle.seek(1, Some(size - 1)).unwrap();
        let body = handle.read_body().await.unwrap();
        assert_eq!(true, body.is_some());
        assert_eq!(b"ello World", body.unwrap().as_ref());
        assert_eq!(true, handle.read_body().await.unwrap().is_none());
    }

    /// A start at or past the body is refused. An empty body has no
    /// position 0 to seek to. Leaving the end unset keeps the range that
    /// was already there.
    #[tokio::test]
    async fn test_seek_start_past_the_body_is_an_error() {
        let mut hit = CompleteHit {
            body: Bytes::from_static(b"Hello"),
            done: true,
            range_start: 0,
            range_end: 5,
        };
        match hit.seek(5, Some(6)) {
            Err(Error::Invalid { message }) => {
                assert_eq!("seek start out of range 5 >= 5", message);
            },
            Ok(()) => panic!("a start at the end of the body was accepted"),
            Err(err) => panic!("expected invalid, got {err}"),
        }
        // The refused seek leaves the handler where it was.
        assert_eq!(true, hit.done);
        assert_eq!(0, hit.range_start);

        match hit.seek(1, None) {
            Ok(()) => {},
            Err(err) => panic!("seek inside the body failed: {err}"),
        }
        assert_eq!(false, hit.done);
        assert_eq!(1, hit.range_start);
        assert_eq!(5, hit.range_end);
        assert_eq!(Some(Bytes::from_static(b"ello")), hit.get());

        let mut empty = CompleteHit {
            body: Bytes::new(),
            done: false,
            range_start: 0,
            range_end: 0,
        };
        assert_eq!(true, empty.seek(0, None).is_err());
    }

    /// Regression: a body was handed out in one piece however large it
    /// was, and a response that is held to a rate went out as nothing
    /// for a long while and then all at once.
    #[tokio::test]
    async fn test_complete_hit_is_read_in_pieces() {
        let content: Vec<u8> =
            (0..150_000u32).map(|n| (n % 251) as u8).collect();
        let body = Bytes::from(content.clone());
        let mut handle: HitHandler = Box::new(CompleteHit {
            body: body.clone(),
            done: false,
            range_start: 0,
            range_end: body.len(),
        });
        let read = async |handle: &mut HitHandler| {
            let mut pieces = vec![];
            while let Some(piece) = handle.read_body().await.unwrap() {
                pieces.push(piece);
            }
            pieces
        };
        let pieces = read(&mut handle).await;
        assert_eq!(
            vec![HIT_CHUNK_SIZE, HIT_CHUNK_SIZE, 150_000 - 2 * HIT_CHUNK_SIZE],
            pieces.iter().map(|piece| piece.len()).collect::<Vec<_>>()
        );
        assert_eq!(content, pieces.concat());

        // A range of it, the same way, and no more than the range.
        handle.seek(1000, Some(140_000)).unwrap();
        let pieces = read(&mut handle).await;
        assert_eq!(3, pieces.len());
        assert_eq!(content[1000..140_000].to_vec(), pieces.concat());

        // Empty body yields one empty piece for ServeFromCache EOF and marks the hit as done.
        let mut empty: HitHandler = Box::new(CompleteHit {
            body: Bytes::new(),
            done: false,
            range_start: 0,
            range_end: 0,
        });
        assert_eq!(Some(Bytes::new()), empty.read_body().await.unwrap());
        assert_eq!(true, is_hit_read_to_the_end(empty.as_any()));
        assert_eq!(true, empty.read_body().await.unwrap().is_none());
    }

    /// The storage says when the piece it has handed out was the last:
    /// with it, and not after it. The proxy passes that on as the end of
    /// the body where pingora does not.
    #[tokio::test]
    async fn test_hit_says_when_it_is_read_to_the_end() {
        let body = Bytes::from(vec![7u8; 150_000]);
        let mut handle: HitHandler = Box::new(CompleteHit {
            body: body.clone(),
            done: false,
            range_start: 0,
            range_end: body.len(),
        });
        let mut ends = vec![];
        while handle.read_body().await.unwrap().is_some() {
            ends.push(is_hit_read_to_the_end(handle.as_any()));
        }
        assert_eq!(vec![false, false, true], ends);
        // Asked for another part, it is not at its end again.
        handle.seek(0, Some(10)).unwrap();
        assert_eq!(false, is_hit_read_to_the_end(handle.as_any()));
        assert_eq!(true, handle.read_body().await.unwrap().is_some());
        assert_eq!(true, is_hit_read_to_the_end(handle.as_any()));

        // A body of nothing ends with its one empty piece.
        let mut empty: HitHandler = Box::new(CompleteHit {
            body: Bytes::new(),
            done: false,
            range_start: 0,
            range_end: 0,
        });
        assert_eq!(false, is_hit_read_to_the_end(empty.as_any()));
        assert_eq!(Some(Bytes::new()), empty.read_body().await.unwrap());
        assert_eq!(true, is_hit_read_to_the_end(empty.as_any()));
        assert_eq!(true, empty.read_body().await.unwrap().is_none());

        // What is no handler of this storage is not known to have ended.
        let other: Box<dyn Any + Send + Sync> = Box::new(0u8);
        assert_eq!(false, is_hit_read_to_the_end(other.as_ref()));
    }

    #[tokio::test]
    async fn test_object_miss_handler() {
        let key = "key";

        let cache = Arc::new(TinyUfoCache::new(CacheMode::Normal, 10));
        let obj = ObjectMissHandler {
            meta: (Bytes::from_static(b"Hello"), Bytes::from_static(b"World")),
            body: BytesMut::new(),
            body_bytes: 0,
            content_length: None,
            streaming_checked: false,
            writer: None,
            discarded: false,
            key: key.to_string(),
            primary_key: "".to_string(),
            namespace: b"".to_vec(),
            tags: Vec::new(),
            meta_index: None,
            cache: cache.clone(),
        };
        let mut handle: MissHandler = Box::new(obj);

        handle
            .write_body(Bytes::from_static(b"Hello World!"), true)
            .await
            .unwrap();
        // "Hello World!" (12) plus the meta "Hello" and "World".
        match handle.finish().await {
            Ok(MissFinishType::Created(size)) => assert_eq!(22, size),
            Ok(_) => panic!("expected Created"),
            Err(err) => panic!("finish failed: {err}"),
        }

        let data = cache.get(key, b"").await.unwrap().unwrap();
        assert_eq!("Hello World!", std::str::from_utf8(&data.body).unwrap());
    }

    #[tokio::test]
    async fn test_object_miss_handler_discards_oversized_early() {
        use pingora::cache::key::CacheHashKey;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct RecordingStorage {
            max_bytes: usize,
            put_calls: AtomicUsize,
        }

        #[async_trait]
        impl HttpCacheStorage for RecordingStorage {
            async fn get(
                &self,
                _key: &str,
                _namespace: &[u8],
            ) -> Result<Option<CacheObject>> {
                Ok(None)
            }

            async fn put(
                &self,
                _key: &str,
                _namespace: &[u8],
                _data: CacheObject,
            ) -> Result<()> {
                self.put_calls.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }

            fn max_cacheable_bytes(&self) -> Option<usize> {
                Some(self.max_bytes)
            }
        }

        let now = SystemTime::now();
        let storage = Arc::new(RecordingStorage {
            max_bytes: 1024,
            put_calls: AtomicUsize::new(0),
        });
        let http_cache = HttpCache::new(None, storage.clone(), 1024);

        // 1. Known Content-Length exceeding max_cacheable_bytes discards upfront
        //    with zero buffer preallocation, ignores chunks, and skips put/index.
        let key_cl = CacheKey::new("ns", "/oversized-cl");
        let mut resp_cl =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        resp_cl.insert_header("content-length", "2048").unwrap();
        let meta_cl =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp_cl);
        let mut miss_cl = http_cache
            .build_miss_handler(&key_cl, &meta_cl)
            .await
            .unwrap();
        assert_eq!(true, miss_cl.discarded);
        assert_eq!(0, miss_cl.body.capacity());
        miss_cl
            .write_body(Bytes::from(vec![7u8; 512]), false)
            .await
            .unwrap();
        miss_cl
            .write_body(Bytes::from(vec![7u8; 1536]), true)
            .await
            .unwrap();
        assert_eq!(0, miss_cl.body.capacity());
        assert_eq!(true, miss_cl.body.is_empty());
        match Box::new(miss_cl).finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(0, storage.put_calls.load(Ordering::Relaxed));
        assert_eq!(
            false,
            http_cache.meta_index.contains("ns", &key_cl.combined())
        );

        // 2. Streaming without Content-Length buffers below the limit, then drops
        //    its BytesMut buffer as soon as incoming chunk pushes total over limit.
        let key_stream = CacheKey::new("ns", "/oversized-stream");
        let resp_stream =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        let meta_stream = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            resp_stream,
        );
        let mut miss_stream = http_cache
            .build_miss_handler(&key_stream, &meta_stream)
            .await
            .unwrap();
        assert_eq!(false, miss_stream.discarded);
        miss_stream
            .write_body(Bytes::from(vec![1u8; 500]), false)
            .await
            .unwrap();
        assert_eq!(false, miss_stream.discarded);
        assert_eq!(500, miss_stream.body.len());
        assert_eq!(true, miss_stream.body.capacity() >= 500);

        // Next chunk pushes `meta_len + accumulated > 1024`: buffer is dropped.
        miss_stream
            .write_body(Bytes::from(vec![2u8; 600]), false)
            .await
            .unwrap();
        assert_eq!(true, miss_stream.discarded);
        assert_eq!(0, miss_stream.body.capacity());
        assert_eq!(true, miss_stream.body.is_empty());

        // Subsequent chunks are ignored without buffering or growing `BytesMut`.
        miss_stream
            .write_body(Bytes::from(vec![3u8; 4096]), true)
            .await
            .unwrap();
        assert_eq!(0, miss_stream.body.capacity());
        assert_eq!(true, miss_stream.body.is_empty());

        match Box::new(miss_stream).finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(0, storage.put_calls.load(Ordering::Relaxed));
        assert_eq!(
            false,
            http_cache.meta_index.contains("ns", &key_stream.combined())
        );

        // 3. Large TinyUfoCache (>256 MiB) discards >256 MiB Content-Length via
        //    `HttpCache::get_miss_handler` with zero body allocation.
        let large_mem = Arc::new(TinyUfoCache::new(CacheMode::Normal, 100_000));
        let large_http: &'static HttpCache = Box::leak(Box::new(
            HttpCache::new(None, large_mem.clone(), 4096 * 100_000),
        ));
        let u16_cap_bytes = usize::from(u16::MAX).saturating_mul(PAGE_SIZE);
        let key_256 = CacheKey::new("ns", "/over-256m-cl");
        let mut resp_256 =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        resp_256
            .insert_header(
                "content-length",
                (u16_cap_bytes as u64 + 1).to_string(),
            )
            .unwrap();
        let meta_256 =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp_256);
        let span = pingora::cache::trace::Span::inactive().handle();
        let mut handle = large_http
            .get_miss_handler(&key_256, &meta_256, &span)
            .await
            .unwrap();
        handle
            .write_body(Bytes::from(vec![9u8; 64 * 1024]), true)
            .await
            .unwrap();
        match handle.finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(
            true,
            large_mem
                .get(&key_256.combined(), b"ns")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            false,
            large_http.meta_index.contains("ns", &key_256.combined())
        );

        // 4. Mid-sized TinyUFO (~80 MiB = 20_000 pages) discards a 45 MiB miss
        //    early (never storing a phantom meta_index entry or returning Created(>0)).
        let mid_mem = Arc::new(TinyUfoCache::new(CacheMode::Normal, 20_000));
        let mid_http: &'static HttpCache = Box::leak(Box::new(HttpCache::new(
            None,
            mid_mem.clone(),
            4096 * 20_000,
        )));
        let key_45m = CacheKey::new("ns", "/over-40m-mid");
        let mut resp_45m =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        resp_45m
            .insert_header("content-length", (45 * 1024 * 1024).to_string())
            .unwrap();
        let meta_45m =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp_45m);
        let mut h_45m = mid_http
            .get_miss_handler(&key_45m, &meta_45m, &span)
            .await
            .unwrap();
        h_45m
            .write_body(Bytes::from(vec![3u8; 64 * 1024]), true)
            .await
            .unwrap();
        match h_45m.finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(
            false,
            mid_http.meta_index.contains("ns", &key_45m.combined())
        );

        // 5. Oversized meta_len (> max_bytes) discards upfront even without Content-Length.
        let tiny_storage = Arc::new(RecordingStorage {
            max_bytes: 16,
            put_calls: AtomicUsize::new(0),
        });
        let tiny_http = HttpCache::new(None, tiny_storage.clone(), 16);
        let key_big_meta = CacheKey::new("ns", "/oversized-meta");
        let mut resp_big_meta =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        resp_big_meta
            .insert_header("x-big", "a".repeat(128))
            .unwrap();
        let meta_big = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            resp_big_meta,
        );
        let (m0, m1) = meta_big.serialize().unwrap();
        assert_eq!(true, m0.len().saturating_add(m1.len()) > 16);
        let miss_big_meta = tiny_http
            .build_miss_handler(&key_big_meta, &meta_big)
            .await
            .unwrap();
        assert_eq!(true, miss_big_meta.discarded);
        assert_eq!(0, miss_big_meta.body.capacity());
        match Box::new(miss_big_meta).finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(0, tiny_storage.put_calls.load(Ordering::Relaxed));
    }

    #[test]
    fn test_cache_object_get_weight() {
        // data less than one page
        let obj = CacheObject {
            meta: (Bytes::from_static(b"Hello"), Bytes::from_static(b"World")),
            body: Bytes::from_static(b"Hello World!"),
        };
        assert_eq!(1, obj.get_weight());

        // Regression: the size in pages was rounded down, so an object
        // weighed up to a page less than it takes.
        let sized = |size: usize| CacheObject {
            body: vec![0; size].into(),
            ..Default::default()
        };
        assert_eq!(1, sized(PAGE_SIZE).get_weight());
        assert_eq!(2, sized(PAGE_SIZE + 1).get_weight());
        assert_eq!(2, sized(PAGE_SIZE * 2 - 1).get_weight());
        assert_eq!(2, sized(PAGE_SIZE * 2).get_weight());
        assert_eq!(3, sized(PAGE_SIZE * 2 + 1).get_weight());

        // data larger than max size
        let obj = CacheObject {
            meta: (Bytes::from_static(b"Hello"), Bytes::from_static(b"World")),
            body: vec![0; MAX_OBJECT_CACHE_SIZE + 1].into(),
        };
        assert_eq!(u16::MAX, obj.get_weight());
    }

    #[tokio::test]
    async fn test_http_cache_update_meta() {
        let storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 100));
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(None, storage, 4096 * 100)));
        let key = CacheKey::new("ns", "/update-meta");
        let span = pingora::cache::trace::Span::inactive().handle();

        let now = SystemTime::now();
        let mut h1 = pingora::http::ResponseHeader::build(200, None).unwrap();
        h1.insert_header("etag", "\"v1\"").unwrap();
        let m1 = CacheMeta::new(now + Duration::from_secs(10), now, 0, 0, h1);

        // Missing entry returns Err("no meta found").
        let err = http_cache
            .update_meta(&key, &m1, &span)
            .await
            .expect_err("missing key should error");
        assert!(err.to_string().contains("no meta found"), "{err}");

        // Seed via get_miss_handler.
        let mut miss =
            http_cache.get_miss_handler(&key, &m1, &span).await.unwrap();
        miss.write_body(Bytes::from_static(b"cached-payload"), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();

        // Update meta via Storage::update_meta and verify lookup preserves body.
        let mut h2 = pingora::http::ResponseHeader::build(200, None).unwrap();
        h2.insert_header("etag", "\"v2\"").unwrap();
        let m2 = CacheMeta::new(now + Duration::from_secs(120), now, 0, 0, h2);
        assert_eq!(
            true,
            http_cache.update_meta(&key, &m2, &span).await.unwrap()
        );

        let (looked_meta, mut hit) =
            http_cache.lookup(&key, &span).await.unwrap().unwrap();
        assert_eq!(
            Some(b"\"v2\"".as_slice()),
            looked_meta.headers().get("etag").map(|v| v.as_bytes())
        );
        let body = hit.read_body().await.unwrap().unwrap();
        assert_eq!(b"cached-payload", body.as_ref());
        assert_eq!(true, hit.read_body().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_disk_hit_streaming_seek_and_eof() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk-hit.bin");
        let prefix = b"HEADER_META_BYTES";
        let content: Vec<u8> =
            (0..150_000u32).map(|n| (n % 251) as u8).collect();
        let mut raw = Vec::with_capacity(prefix.len() + content.len());
        raw.extend_from_slice(prefix);
        raw.extend_from_slice(&content);
        std::fs::write(&path, &raw).unwrap();

        let mut handle: HitHandler =
            Box::new(DiskHit::new(path, prefix.len() as u64, content.len()));
        assert_eq!(true, handle.can_seek());
        assert_eq!(false, is_hit_read_to_the_end(handle.as_any()));

        let mut pieces = vec![];
        let mut ends = vec![];
        while let Some(piece) = handle.read_body().await.unwrap() {
            ends.push(is_hit_read_to_the_end(handle.as_any()));
            pieces.push(piece);
        }
        assert_eq!(
            vec![HIT_CHUNK_SIZE, HIT_CHUNK_SIZE, 150_000 - 2 * HIT_CHUNK_SIZE],
            pieces.iter().map(|piece| piece.len()).collect::<Vec<_>>()
        );
        assert_eq!(vec![false, false, true], ends);
        assert_eq!(content, pieces.concat());
        assert_eq!(true, handle.read_body().await.unwrap().is_none());

        // Range seek across multiple chunks resets `done` and reads only the slice.
        handle.seek(1000, Some(140_000)).unwrap();
        assert_eq!(false, is_hit_read_to_the_end(handle.as_any()));
        let mut range_pieces = vec![];
        let mut range_ends = vec![];
        while let Some(piece) = handle.read_body().await.unwrap() {
            range_ends.push(is_hit_read_to_the_end(handle.as_any()));
            range_pieces.push(piece);
        }
        assert_eq!(vec![false, false, true], range_ends);
        assert_eq!(content[1000..140_000].to_vec(), range_pieces.concat());

        // Consecutive seek beyond the previous `range_end` validates against `body_len`.
        handle.seek(149_990, Some(160_000)).unwrap();
        assert_eq!(false, is_hit_read_to_the_end(handle.as_any()));
        let tail = handle.read_body().await.unwrap().unwrap();
        assert_eq!(true, is_hit_read_to_the_end(handle.as_any()));
        assert_eq!(&content[149_990..], tail.as_ref());
        assert_eq!(true, handle.read_body().await.unwrap().is_none());

        // Leaving end unset resets range_end to body_len, and out-of-range start fails.
        handle.seek(149_995, None).unwrap();
        let tail2 = handle.read_body().await.unwrap().unwrap();
        assert_eq!(&content[149_995..], tail2.as_ref());
        assert_eq!(true, handle.seek(150_000, None).is_err());
    }

    #[tokio::test]
    async fn test_disk_hit_readahead_and_seek_reset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk-readahead.bin");
        let prefix = b"HDR_PREFIX_";
        let body: Vec<u8> =
            (0..600_000u32).map(|n| ((n * 13) % 251) as u8).collect();
        let mut raw = Vec::with_capacity(prefix.len() + body.len());
        raw.extend_from_slice(prefix);
        raw.extend_from_slice(&body);
        std::fs::write(&path, &raw).unwrap();

        let opened = Arc::new(std::fs::File::open(&path).unwrap());
        let mut hit = DiskHit::from_file(
            path.clone(),
            Some(opened),
            prefix.len() as u64,
            body.len(),
        );
        // On Unix, `pread` with the retained `Arc<File>` survives unlink and
        // reads up to `DISK_READAHEAD_SIZE` (256 KiB) per blocking task.
        if cfg!(unix) {
            std::fs::remove_file(&path).unwrap();
        }

        let mut chunks = Vec::new();
        while let Some(piece) = hit.read_body().await.unwrap() {
            chunks.push(piece);
        }
        assert_eq!(10, chunks.len());
        assert_eq!(3, hit.blocking_reads);
        assert_eq!(body, chunks.concat());

        // Seeking mid-stream drops any buffered read-ahead slice so subsequent
        // reads start cleanly at the new offset.
        hit.seek(0, Some(300_000)).unwrap();
        let first_piece = hit.read_body().await.unwrap().unwrap();
        assert_eq!(HIT_CHUNK_SIZE, first_piece.len());
        assert_eq!(&body[..HIT_CHUNK_SIZE], first_piece.as_ref());
        assert_eq!(false, hit.buffered.is_empty());
        assert_eq!(4, hit.blocking_reads);

        hit.seek(100_000, Some(180_000)).unwrap();
        assert_eq!(true, hit.buffered.is_empty());
        let mut seek_chunks = Vec::new();
        while let Some(piece) = hit.read_body().await.unwrap() {
            seek_chunks.push(piece);
        }
        assert_eq!(&body[100_000..180_000], seek_chunks.concat().as_slice());
        assert_eq!(5, hit.blocking_reads);
    }

    #[test]
    fn test_should_spill_payload() {
        assert_eq!(false, should_spill_payload(None, 200, 1_000_000));
        assert_eq!(false, should_spill_payload(Some(0), 200, 60_000));
        assert_eq!(true, should_spill_payload(Some(0), 200, 65_536));
        assert_eq!(
            false,
            should_spill_payload(Some(16 * 1024), 200, 32 * 1024)
        );
        assert_eq!(true, should_spill_payload(Some(16 * 1024), 200, 65_536));
        assert_eq!(
            false,
            should_spill_payload(Some(1024 * 1024), 200, 512 * 1024)
        );
        assert_eq!(
            true,
            should_spill_payload(Some(1024 * 1024), 200, 2 * 1024 * 1024)
        );
    }

    #[test]
    fn test_parse_cache_tag_headers() {
        let v1 = http::HeaderValue::from_static("news, blog  featured\tnews");
        let v2 = http::HeaderValue::from_static("  , blog, post-1 ");
        assert_eq!(
            vec![
                "news".to_string(),
                "blog".to_string(),
                "featured".to_string(),
                "post-1".to_string()
            ],
            parse_cache_tag_headers([&v1, &v2])
        );
    }

    #[test]
    fn test_cache_meta_index_prefix_and_bounded_eviction() {
        let index = CacheMetaIndex::with_shard_cap(4);
        // Pick keys that land on the same shard to verify half-eviction deterministically.
        let shard0_keys: Vec<String> = (0..1000)
            .map(|i| format!("k-{i:04}"))
            .filter(|k| {
                (index.hasher.hash_one(k.as_str()) as usize)
                    .is_multiple_of(META_INDEX_SHARDS)
            })
            .take(5)
            .collect();
        assert_eq!(5, shard0_keys.len());
        for (i, k) in shard0_keys.iter().enumerate() {
            index.upsert(
                "ns",
                &format!("nsGET:a.com/p/{i}"),
                k,
                vec![format!("tag-{i}")],
            );
        }
        // Oldest 2 (k[0], k[1]) were evicted when inserting k[4]; newer ones remain.
        assert!(!index.contains("ns", &shard0_keys[0]));
        assert!(!index.contains("ns", &shard0_keys[1]));
        assert!(index.contains("ns", &shard0_keys[2]));
        assert!(index.contains("ns", &shard0_keys[3]));
        assert!(index.contains("ns", &shard0_keys[4]));

        // Verify PrimaryKeyOffsets stored in index drive prefix & slice-manifest queries.
        index.upsert("ns", "nsUS:GET:[::1]/blog/post", "k-ipv6", Vec::new());
        index.upsert("ns", "nsGET:sub.a.com/blog/post", "k-sub", Vec::new());
        index.upsert(
            "ns",
            "nsGET:a.com/other?next=GET:a.com/blog/post",
            "k-adv",
            Vec::new(),
        );
        let ipv6_hits = index.find_by_prefix("ns", "[::1]/blog/");
        assert_eq!(1, ipv6_hits.len());
        assert_eq!("k-ipv6", ipv6_hits[0].key);
        assert!(index.find_by_prefix("ns", "a.com/blog/").is_empty());

        // Uppercase header/prefix slots before `/` or unclosed `[` still index under real host.
        index.upsert(
            "ns",
            "nsUS:text/html:GET:shop.example.com/a",
            "k-hdr-slash",
            Vec::new(),
        );
        index.upsert(
            "ns",
            "nsMOBILE:[v1:GET:shop.example.com/b",
            "k-hdr-bracket",
            Vec::new(),
        );
        let shop_hits = index.find_by_prefix("ns", "shop.example.com/");
        assert_eq!(2, shop_hits.len());
        assert!(index.find_by_prefix("ns", "text/html").is_empty());
    }

    #[tokio::test]
    async fn test_http_cache_purge_by_prefix_and_tags() {
        let storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 200));
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(None, storage, 4096 * 200)));
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        let seed = async |primary: &str, ns: &str, tag_header: Option<&str>| {
            let key = CacheKey::new(primary, ns);
            let mut resp =
                pingora::http::ResponseHeader::build(200, None).unwrap();
            if let Some(tag) = tag_header {
                resp.insert_header("cache-tag", tag).unwrap();
            }
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"payload"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            key
        };

        let k_blog_1 =
            seed("nsGET:a.com/blog/1", "ns", Some("news, home")).await;
        let k_blog_gz =
            seed("nsgzip:GET:a.com/blog/2", "ns", Some("news")).await;
        let k_other_host = seed("nsGET:b.com/blog/1", "ns", Some("news")).await;
        let k_other_path =
            seed("nsGET:a.com/static/app.js", "ns", Some("assets")).await;
        let k_other_ns =
            seed("otherGET:a.com/blog/1", "other", Some("news")).await;

        // Prefix purge isolates both namespace and host.
        let purged = http_cache
            .purge_by_prefix("ns", "a.com/blog/")
            .await
            .unwrap();
        assert_eq!(2, purged.len());
        assert!(http_cache.lookup(&k_blog_1, &span).await.unwrap().is_none());
        assert!(
            http_cache
                .lookup(&k_blog_gz, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            http_cache
                .lookup(&k_other_host, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            http_cache
                .lookup(&k_other_path, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            http_cache
                .lookup(&k_other_ns, &span)
                .await
                .unwrap()
                .is_some()
        );

        // Update meta refreshes tags in the index.
        let mut updated_resp =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        updated_resp
            .insert_header("cache-tag", "assets, refreshed")
            .unwrap();
        let updated_meta = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            updated_resp,
        );
        assert!(
            http_cache
                .update_meta(&k_other_path, &updated_meta, &span)
                .await
                .unwrap()
        );

        // Tag purge scoped to namespace "ns" skips "other".
        let tagged = http_cache
            .purge_by_tags(
                Some("ns"),
                &["news".to_string(), "refreshed".to_string()],
            )
            .await
            .unwrap();
        assert_eq!(2, tagged.len());
        assert!(
            http_cache
                .lookup(&k_other_host, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            http_cache
                .lookup(&k_other_path, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            http_cache
                .lookup(&k_other_ns, &span)
                .await
                .unwrap()
                .is_some()
        );

        // Unscoped tag purge clears remaining "other" entry.
        let remaining = http_cache
            .purge_by_tags(None, &["news".to_string()])
            .await
            .unwrap();
        assert_eq!(1, remaining.len());
        assert!(
            http_cache
                .lookup(&k_other_ns, &span)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_slice_helpers_and_manifest_roundtrip() {
        let mut manifest = SliceManifest::default();
        assert!(manifest.insert(1024, 2));
        assert!(manifest.insert(1024, 0));
        assert!(!manifest.insert(1024, 0));
        assert!(manifest.insert(512, 1));
        let encoded = manifest.encode();
        let decoded = SliceManifest::decode(encoded).unwrap();
        assert_eq!(manifest, decoded);
        assert_eq!(vec![0, 2], decoded.groups[0].indices);
        assert!(SliceManifest::decode(Bytes::from_static(b"bad")).is_none());

        let mut v2 = SliceManifest {
            base_rest: Some("GET:a.com/file.bin".to_string()),
            ..Default::default()
        };
        assert!(v2.insert(512, 3));
        let v2_decoded = SliceManifest::decode(v2.encode()).unwrap();
        assert_eq!(v2, v2_decoded);
    }

    #[tokio::test]
    async fn test_purge_prefix_evicted_slices_and_tag_purge_manifest() {
        use crate::file::FileCache;
        use tempfile::TempDir;

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        let seed_slice = async |http_cache: &'static HttpCache,
                                ks: &CacheResourceKeyspace,
                                idx: u32,
                                slice_size: u64,
                                tag: Option<&str>| {
            let slot = SliceSlot::aligned_segment(slice_size, idx).unwrap();
            let key = ks.slice_key(slot);
            let mut resp =
                pingora::http::ResponseHeader::build(206, None).unwrap();
            if let Some(t) = tag {
                resp.insert_header("cache-tag", t).unwrap();
            }
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"slice-bytes"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            http_cache
                .record_slice_cached(ks, slice_size, idx)
                .await
                .unwrap();
            key
        };

        // 1. Prefix purge expands `slice=meta` even after segment keys are evicted from meta_index.
        let mem_storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 200));
        let mut bounded_cache = HttpCache::new(None, mem_storage, 4096 * 200);
        bounded_cache.meta_index = Arc::new(CacheMetaIndex::with_shard_cap(2));
        let bounded: &'static HttpCache = Box::leak(Box::new(bounded_cache));

        let ks_evicted = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/dir/evicted.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let es0 = seed_slice(bounded, &ks_evicted, 0, 100, Some("evict")).await;
        let es1 = seed_slice(bounded, &ks_evicted, 1, 100, None).await;
        let em = ks_evicted.slice_key(SliceSlot::Manifest).combined();
        // Force meta_index eviction of segment keys while slice=meta stays or vice-versa.
        bounded.meta_index.remove("ns", &es0.combined());
        bounded.meta_index.remove("ns", &es1.combined());

        let prefix_purged =
            bounded.purge_by_prefix("ns", "a.com/dir/").await.unwrap();
        assert_eq!(3, prefix_purged.len());
        assert!(bounded.lookup(&es0, &span).await.unwrap().is_none());
        assert!(bounded.lookup(&es1, &span).await.unwrap().is_none());
        assert!(bounded.cache.get(&em, b"ns").await.unwrap().is_none());

        // Also works when slice=meta itself was evicted from meta_index while a segment stayed.
        let ks_meta_evicted = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/dir/meta-evicted.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let ms0 =
            seed_slice(bounded, &ks_meta_evicted, 0, 100, Some("m-evict"))
                .await;
        let ms1 = seed_slice(bounded, &ks_meta_evicted, 1, 100, None).await;
        let mm = ks_meta_evicted.slice_key(SliceSlot::Manifest).combined();
        bounded.meta_index.remove("ns", &mm);
        bounded.meta_index.remove("ns", &ms1.combined());

        let prefix_purged2 =
            bounded.purge_by_prefix("ns", "a.com/dir/").await.unwrap();
        assert_eq!(3, prefix_purged2.len());
        assert!(bounded.lookup(&ms0, &span).await.unwrap().is_none());
        assert!(bounded.lookup(&ms1, &span).await.unwrap().is_none());
        assert!(bounded.cache.get(&mm, b"ns").await.unwrap().is_none());

        // 2. Warm tag purge clears tagged segments, untagged sibling segments, and slice=meta.
        let ks_warm_tag = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/warm-tagged.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let wt0 =
            seed_slice(bounded, &ks_warm_tag, 0, 100, Some("t-warm")).await;
        let wt1 = seed_slice(bounded, &ks_warm_tag, 1, 100, None).await;
        let wm = ks_warm_tag.slice_key(SliceSlot::Manifest).combined();
        assert!(
            bounded
                .inspect_slice_manifest(&ks_warm_tag)
                .await
                .unwrap()
                .len()
                == 1
        );

        let warm_purged = bounded
            .purge_by_tags(Some("ns"), &["t-warm".to_string()])
            .await
            .unwrap();
        assert_eq!(3, warm_purged.len());
        assert!(bounded.lookup(&wt0, &span).await.unwrap().is_none());
        assert!(bounded.lookup(&wt1, &span).await.unwrap().is_none());
        assert!(bounded.cache.get(&wm, b"ns").await.unwrap().is_none());
        assert!(
            bounded
                .inspect_slice_manifest(&ks_warm_tag)
                .await
                .unwrap()
                .is_empty()
        );

        // 3. Cold disk restart: empty meta_index tag purge removes segments AND slice=meta.
        let dir = TempDir::new().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();
        let disk_1 = Box::leak(Box::new(HttpCache::new(
            Some(dir_str.clone()),
            Arc::new(FileCache::new(&dir_str).unwrap()),
            0,
        )));
        let ks_cold = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/cold-tagged.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let ct0 = seed_slice(disk_1, &ks_cold, 0, 100, Some("t-cold")).await;
        let ct1 = seed_slice(disk_1, &ks_cold, 1, 100, None).await;
        let cm = ks_cold.slice_key(SliceSlot::Manifest).combined();

        let disk_2 = Box::leak(Box::new(HttpCache::new(
            Some(dir_str.clone()),
            Arc::new(FileCache::new(&dir_str).unwrap()),
            0,
        )));
        assert_eq!(0, disk_2.meta_index_len());
        let cold_purged = disk_2
            .purge_by_tags(Some("ns"), &["t-cold".to_string()])
            .await
            .unwrap();
        assert_eq!(3, cold_purged.len());
        assert!(
            disk_2
                .cache
                .get(&ct0.combined(), b"ns")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            disk_2
                .cache
                .get(&ct1.combined(), b"ns")
                .await
                .unwrap()
                .is_none()
        );
        assert!(disk_2.cache.get(&cm, b"ns").await.unwrap().is_none());
        assert!(
            disk_2
                .inspect_slice_manifest(&ks_cold)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_purge_slices_memory_and_cold_disk() {
        use crate::file::FileCache;
        use tempfile::TempDir;

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let seed_slice = async |http_cache: &'static HttpCache,
                                ks: &CacheResourceKeyspace,
                                idx: u32,
                                slice_size: u64| {
            let slot = SliceSlot::aligned_segment(slice_size, idx).unwrap();
            let key = ks.slice_key(slot);
            let resp = pingora::http::ResponseHeader::build(206, None).unwrap();
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"slice-bytes"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            http_cache
                .record_slice_cached(ks, slice_size, idx)
                .await
                .unwrap();
            key
        };

        // Memory cache: prefix purge + linked exact purge remove slices & manifest.
        let mem_storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 200));
        let mem_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(None, mem_storage, 4096 * 200)));
        let ks_a = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/assets/big.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let ks_b = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/assets/other.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let s0 = seed_slice(mem_cache, &ks_a, 0, 100).await;
        let s1 = seed_slice(mem_cache, &ks_a, 1, 100).await;
        let sb = seed_slice(mem_cache, &ks_b, 0, 100).await;

        let purged = mem_cache.purge_slices(&ks_a).await.unwrap();
        assert_eq!(3, purged.len());
        assert!(mem_cache.lookup(&s0, &span).await.unwrap().is_none());
        assert!(mem_cache.lookup(&s1, &span).await.unwrap().is_none());
        assert!(mem_cache.lookup(&sb, &span).await.unwrap().is_some());

        // Cold disk restart: fresh HttpCache (empty meta_index) still purges via slice=meta.
        let dir = TempDir::new().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();
        let disk_storage_1 = Arc::new(FileCache::new(&dir_str).unwrap());
        let disk_cache_1: &'static HttpCache = Box::leak(Box::new(
            HttpCache::new(Some(dir_str.clone()), disk_storage_1, 0),
        ));
        let ds0 = seed_slice(disk_cache_1, &ks_a, 0, 100).await;
        let ds1 = seed_slice(disk_cache_1, &ks_a, 1, 100).await;

        let disk_storage_2 = Arc::new(FileCache::new(&dir_str).unwrap());
        let disk_cache_2: &'static HttpCache = Box::leak(Box::new(
            HttpCache::new(Some(dir_str), disk_storage_2, 0),
        ));
        let base_a = ks_a
            .plain_representation_key("GET")
            .primary_key_str()
            .unwrap()
            .to_string();
        // Fresh instance has empty meta_index, yet purge_slices clears both slices.
        assert!(
            disk_cache_2
                .meta_index
                .find_slices_by_base("ns", &base_a)
                .is_empty()
        );
        let cold_purged = disk_cache_2.purge_slices(&ks_a).await.unwrap();
        assert_eq!(3, cold_purged.len());
        assert!(disk_cache_2.lookup(&ds0, &span).await.unwrap().is_none());
        assert!(disk_cache_2.lookup(&ds1, &span).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_slice_base_matching_tags_and_hit_edge_cases() {
        let mut tags = Vec::new();
        push_cache_tag_tokens(" alpha , beta\t\nalpha  , , gamma ", &mut tags);
        assert_eq!(vec!["alpha", "beta", "gamma"], tags);

        let not_a_hit = 42u32;
        assert_eq!(false, is_hit_read_to_the_end(&not_a_hit));

        let mem_storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 32));
        let http_cache = HttpCache::new(None, mem_storage, 4096 * 32);
        assert_eq!(4096 * 32, http_cache.max_size());
        assert_eq!(true, http_cache.stats().is_none());
        assert_eq!(
            true,
            http_cache.purge_namespace("ns").await.unwrap().is_none()
        );
        assert_eq!(
            true,
            http_cache
                .purge_by_tags(None, &[])
                .await
                .unwrap()
                .is_empty()
        );

        let mut empty_hit = CompleteHit {
            body: Bytes::new(),
            done: false,
            range_start: 0,
            range_end: 0,
        };
        assert_eq!(true, HandleHit::can_seek(&empty_hit));
        assert_eq!(true, HandleHit::seek(&mut empty_hit, 0, None).is_err());
        let first_piece = empty_hit.read_body().await.unwrap();
        assert_eq!(Some(Bytes::new()), first_piece);
        assert_eq!(true, is_hit_read_to_the_end(&empty_hit));
        assert_eq!(None, empty_hit.read_body().await.unwrap());

        let mut missing_disk =
            DiskHit::new(PathBuf::from("/no/such/pingap/cache/object"), 0, 16);
        assert_eq!(true, HandleHit::can_seek(&missing_disk));
        assert_eq!(true, HandleHit::seek(&mut missing_disk, 16, None).is_err());
        assert_eq!(true, missing_disk.read_body().await.is_err());
    }

    #[tokio::test]
    async fn test_http_cache_phase_counts_inspect_variants_slice_and_clear_all()
    {
        use pingora::cache::{CacheKey, CacheMeta, Storage};
        use pingora::http::ResponseHeader;
        use std::time::{Duration, SystemTime};

        let storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 64));
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(None, storage, 4096 * 64)));

        // Phase counter tracking & ignored internal phases.
        http_cache.record_phase(CachePhase::Hit);
        http_cache.record_phase(CachePhase::Hit);
        http_cache.record_phase(CachePhase::Miss);
        http_cache.record_phase(CachePhase::Stale);
        http_cache.record_phase(CachePhase::StaleUpdating);
        http_cache.record_phase(CachePhase::Revalidated);
        http_cache.record_phase(CachePhase::RevalidatedNoCache(
            NoCacheReason::NeverEnabled,
        ));
        http_cache.record_phase(CachePhase::Expired);
        http_cache.record_phase(CachePhase::Bypass);
        http_cache.record_phase(CachePhase::Disabled(
            NoCacheReason::CacheLockTimeout,
        ));
        http_cache
            .record_phase(CachePhase::Disabled(NoCacheReason::NeverEnabled));
        http_cache.record_phase(CachePhase::Uninit);
        http_cache.record_phase(CachePhase::CacheKey);

        assert_eq!(
            CachePhaseCounts {
                hits: 2,
                misses: 1,
                stales: 2,
                revalidated: 2,
                expired: 1,
                bypasses: 2,
            },
            http_cache.phase_counts()
        );

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let primary = "nsGET:a.com/asset.json";
        let key = CacheKey::new(primary, "ns");
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("cache-tag", "tag-a, tag-b").unwrap();
        resp.insert_header("x-custom", "yes").unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
        let mut miss =
            Storage::get_miss_handler(http_cache, &key, &meta, &span)
                .await
                .unwrap();
        miss.write_body(Bytes::from_static(b"json-payload"), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();

        assert_eq!(true, http_cache.meta_index_len() >= 1);
        let asset_ks = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/asset.json",
            None,
            None,
            vec![],
            vec![],
        );
        http_cache
            .record_slice_cached(&asset_ks, 1024, 0)
            .await
            .unwrap();
        http_cache
            .record_slice_cached(&asset_ks, 1024, 2)
            .await
            .unwrap();

        // `find_exact_variants` includes the asset entry and excludes `slice=`.
        let variants = http_cache.find_exact_variants(
            "ns",
            Some("GET"),
            "a.com/asset.json",
        );
        assert_eq!(1, variants.len());
        assert_eq!(key.combined(), variants[0].0);

        let inspected = http_cache
            .inspect_entry(&key.combined(), "ns", Some(primary))
            .await
            .unwrap()
            .unwrap();
        assert_eq!("memory", inspected.storage_tier);
        assert_eq!(200, inspected.status);
        assert_eq!(
            vec!["tag-a".to_string(), "tag-b".to_string()],
            inspected.tags
        );
        assert_eq!(12, inspected.body_size);
        assert_eq!("fresh", inspected.freshness);
        assert_eq!(Some(primary.to_string()), inspected.primary);

        let slices =
            http_cache.inspect_slice_manifest(&asset_ks).await.unwrap();
        assert_eq!(1, slices.len());
        assert_eq!(1024, slices[0].slice_size);
        assert_eq!(vec![0, 2], slices[0].cached_indices);

        let inspected_res = http_cache
            .inspect_resource(&asset_ks, "GET", &VariantSpec::plain_only())
            .await
            .unwrap();
        assert_eq!(1, inspected_res.entries.len());
        assert_eq!(
            vec![0, 2],
            inspected_res.slice_manifest.as_ref().unwrap().groups[0]
                .cached_indices
        );

        assert_eq!(
            true,
            http_cache
                .remove_existing(&key.combined(), "ns")
                .await
                .unwrap()
        );
        assert_eq!(
            false,
            http_cache
                .remove_existing(&key.combined(), "ns")
                .await
                .unwrap()
        );

        let _ = http_cache.clear_all().await.unwrap();
        assert_eq!(0, http_cache.meta_index_len());
        assert_eq!(
            true,
            http_cache
                .inspect_slice_manifest(&asset_ks)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_object_miss_handler_discard_removes_stale_cached_entry() {
        use pingora::cache::{CacheKey, CacheMeta, Storage};
        use pingora::http::ResponseHeader;

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 2));
        let http_cache: &'static HttpCache = Box::leak(Box::new(
            HttpCache::new(None, storage.clone(), (2 * PAGE_SIZE) as u64),
        ));

        let key = CacheKey::new("nsGET:example.com/stale-replacement", "ns");
        let resp = ResponseHeader::build(200, None).unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);

        // 1. Seed a small valid entry and verify it is cached and indexed.
        let mut miss_small = http_cache
            .get_miss_handler(&key, &meta, &span)
            .await
            .unwrap();
        miss_small
            .write_body(Bytes::from_static(b"small-v1"), true)
            .await
            .unwrap();
        miss_small.finish().await.unwrap();
        assert_eq!(
            true,
            http_cache.lookup(&key, &span).await.unwrap().is_some()
        );
        assert_eq!(true, http_cache.meta_index.contains("ns", &key.combined()));

        // 2. Replace with an oversized response without Content-Length that
        //    spills past max_cacheable_bytes during write_body -> stale entry evicted.
        let mut miss_stream_oversized = http_cache
            .get_miss_handler(&key, &meta, &span)
            .await
            .unwrap();
        miss_stream_oversized
            .write_body(Bytes::from(vec![5u8; 3 * PAGE_SIZE]), true)
            .await
            .unwrap();
        match miss_stream_oversized.finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(
            true,
            http_cache.lookup(&key, &span).await.unwrap().is_none()
        );
        assert_eq!(
            false,
            http_cache.meta_index.contains("ns", &key.combined())
        );

        // 3. Re-seed and replace with known oversized Content-Length -> evicted upfront on finish.
        let mut miss_small_again = http_cache
            .get_miss_handler(&key, &meta, &span)
            .await
            .unwrap();
        miss_small_again
            .write_body(Bytes::from_static(b"small-v2"), true)
            .await
            .unwrap();
        miss_small_again.finish().await.unwrap();
        assert_eq!(
            true,
            http_cache.lookup(&key, &span).await.unwrap().is_some()
        );

        let mut big_cl_resp = ResponseHeader::build(200, None).unwrap();
        big_cl_resp
            .insert_header("content-length", (4 * PAGE_SIZE).to_string())
            .unwrap();
        let big_cl_meta = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            big_cl_resp,
        );
        let miss_cl_oversized = http_cache
            .get_miss_handler(&key, &big_cl_meta, &span)
            .await
            .unwrap();
        match miss_cl_oversized.finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(
            true,
            http_cache.lookup(&key, &span).await.unwrap().is_none()
        );
        assert_eq!(
            false,
            http_cache.meta_index.contains("ns", &key.combined())
        );
    }

    #[tokio::test]
    async fn test_complete_hit_and_disk_hit_seek_bounds_and_multi_seek() {
        let payload = b"0123456789abcdefghijklmnopqrstuvwxyz".to_vec();

        // 1. CompleteHit multi-seek with None resets range_end, rejects end < start,
        //    and handles empty/out-of-bounds range_start >= range_end safely.
        let mut complete = CompleteHit {
            body: Bytes::from(payload.clone()),
            done: false,
            range_start: 0,
            range_end: payload.len(),
        };
        complete.seek(0, Some(5)).unwrap();
        assert_eq!(Some(Bytes::from_static(b"01234")), complete.get());
        assert_eq!(None, complete.get());

        // Subsequent seek with `end: None` resets `range_end` to `body.len()`.
        complete.seek(10, None).unwrap();
        assert_eq!(payload.len(), complete.range_end);
        assert_eq!(
            Some(Bytes::from_static(b"abcdefghijklmnopqrstuvwxyz")),
            complete.get()
        );
        assert_eq!(None, complete.get());

        // `end < start` returns Err(Invalid) and preserves prior state.
        assert_eq!(true, complete.seek(8, Some(4)).is_err());
        assert_eq!(true, complete.done);
        assert_eq!(payload.len(), complete.range_end);

        // Zero-length range `start == end` completes cleanly without slicing panic.
        complete.seek(5, Some(5)).unwrap();
        assert_eq!(None, complete.get());
        assert_eq!(true, complete.done);

        // Defensive guard on manual out-of-order range_start >= range_end.
        complete.done = false;
        complete.range_start = 12;
        complete.range_end = 8;
        assert_eq!(None, complete.get());
        assert_eq!(true, complete.done);

        // 2. DiskHit multi-seek with None resets range_end and rejects end < start.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk-multi-seek.bin");
        let prefix = b"HDR";
        let mut disk_bytes = Vec::from(prefix.as_slice());
        disk_bytes.extend_from_slice(&payload);
        std::fs::write(&path, &disk_bytes).unwrap();

        let mut disk = DiskHit::new(path, prefix.len() as u64, payload.len());
        disk.seek_range(0, Some(5)).unwrap();
        assert_eq!(
            Some(Bytes::from_static(b"01234")),
            disk.read_body().await.unwrap()
        );
        assert_eq!(None, disk.read_body().await.unwrap());

        disk.seek_range(10, None).unwrap();
        assert_eq!(payload.len(), disk.range_end);
        assert_eq!(
            Some(Bytes::from_static(b"abcdefghijklmnopqrstuvwxyz")),
            disk.read_body().await.unwrap()
        );
        assert_eq!(None, disk.read_body().await.unwrap());

        assert_eq!(true, disk.seek_range(8, Some(4)).is_err());
        disk.seek_range(5, Some(5)).unwrap();
        assert_eq!(None, disk.read_body().await.unwrap());
        assert_eq!(true, disk.done);
    }

    #[tokio::test]
    async fn test_complete_hit_empty_body_eof_and_out_of_bounds_seek() {
        use pingora::cache::{CacheKey, CacheMeta, Storage};
        use pingora::http::ResponseHeader;

        // 1. Direct CompleteHit 0-byte body yields Some(Bytes::new()) once,
        //    sets done = true, and returns None thereafter.
        let mut empty = CompleteHit {
            body: Bytes::new(),
            done: false,
            range_start: 0,
            range_end: 0,
        };
        assert_eq!(false, is_hit_read_to_the_end(&empty));
        assert_eq!(true, empty.seek(0, None).is_err());
        assert_eq!(true, empty.seek(1, None).is_err());
        assert_eq!(true, empty.seek(0, Some(0)).is_err());
        assert_eq!(false, empty.done);

        assert_eq!(Some(Bytes::new()), empty.get());
        assert_eq!(true, is_hit_read_to_the_end(&empty));
        assert_eq!(None, empty.get());
        assert_eq!(None, empty.get());

        // Manual out-of-bounds range on empty body still returns None cleanly.
        let mut oob_empty = CompleteHit {
            body: Bytes::new(),
            done: false,
            range_start: 2,
            range_end: 0,
        };
        assert_eq!(None, oob_empty.get());
        assert_eq!(true, oob_empty.done);

        // 2. Round-trip 0-byte body through HttpCache Storage::lookup -> read_body.
        let storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 32));
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(None, storage, 4096 * 32)));
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let key = CacheKey::new("nsGET:example.com/empty", "ns");
        let resp = ResponseHeader::build(200, None).unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);

        let mut miss = http_cache
            .get_miss_handler(&key, &meta, &span)
            .await
            .unwrap();
        miss.write_body(Bytes::new(), true).await.unwrap();
        miss.finish().await.unwrap();

        let (_meta, mut hit) =
            http_cache.lookup(&key, &span).await.unwrap().unwrap();
        assert_eq!(false, is_hit_read_to_the_end(hit.as_any()));
        assert_eq!(Some(Bytes::new()), hit.read_body().await.unwrap());
        assert_eq!(true, is_hit_read_to_the_end(hit.as_any()));
        assert_eq!(None, hit.read_body().await.unwrap());
    }
}
