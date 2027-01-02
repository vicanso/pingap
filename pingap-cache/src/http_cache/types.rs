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

use crate::{Error, PAGE_SIZE, Result};
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use pingora::cache::CacheMeta;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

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

pub(super) fn parse_cache_tags(meta: &CacheMeta) -> Vec<String> {
    parse_cache_tag_headers(meta.headers().get_all("cache-tag"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{Bytes, BytesMut};
    use pretty_assertions::assert_eq;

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
}
