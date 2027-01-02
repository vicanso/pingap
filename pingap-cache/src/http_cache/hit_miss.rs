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

use super::meta_index::CacheMetaIndex;
use super::types::{
    BinaryMeta, CacheObject, HttpCacheStorage, STREAMING_SPILL_THRESHOLD,
    StreamingMissWriter,
};
use crate::{Error, LOG_TARGET, Result};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use pingora::cache::storage::MissFinishType;
use pingora::cache::storage::{HandleHit, HandleMiss};
use pingora::cache::trace::SpanHandle;
use pingora::cache::{CacheKey, CacheMeta, Storage};
use std::any::Any;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{debug, info};

/// The most of a cached body that is handed out at once.
///
/// The body is in memory whole, and used to be handed out whole. Whatever
/// holds a response back by what has gone out - the pace of a
/// `bandwidth_limit` - then had one piece to hold back: nothing for as
/// long as all of it takes at the rate, and all of it at once after that.
/// A piece of this size is what a read from an upstream brings.
pub(crate) const HIT_CHUNK_SIZE: usize = 64 * 1024;
/// Read-ahead window size for [`DiskHit`] (4x [`HIT_CHUNK_SIZE`]).
const DISK_READAHEAD_SIZE: usize = 4 * HIT_CHUNK_SIZE;

/// Handles cache hits by managing access to cached content
pub(crate) struct CompleteHit {
    /// The cached content
    pub(super) body: Bytes,
    /// Whether the content has been read
    pub(super) done: bool,
    /// Start position for range requests
    pub(super) range_start: usize,
    /// End position for range requests
    pub(super) range_end: usize,
}

/// Handles cache hits backed by an on-disk file, reading only the requested
/// byte range lazily in [`HIT_CHUNK_SIZE`] pieces.
pub(crate) struct DiskHit {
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
    pub(crate) fn new(
        path: PathBuf,
        body_offset: u64,
        body_len: usize,
    ) -> Self {
        Self::from_file(path, None, body_offset, body_len)
    }

    /// Creates a lazy disk-backed hit handler from an already-opened `file`
    /// positioned at `body_offset`, or falls back to opening `path` lazily when
    /// `file` is `None`.
    pub(crate) fn from_file(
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

pub(super) fn parse_content_length(meta: &CacheMeta) -> Option<u64> {
    meta.headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok())
}

#[inline]
pub(super) fn should_spill_payload(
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
pub(super) struct ObjectMissHandler {
    /// Metadata to store with the cached content
    pub(super) meta: BinaryMeta,
    /// Buffer for collecting the body content while below spill threshold
    pub(super) body: BytesMut,
    /// Total body bytes written across buffered and streamed chunks
    pub(super) body_bytes: usize,
    /// Known Content-Length from response headers, if present
    pub(super) content_length: Option<u64>,
    /// Whether `begin_streaming_put` has already been attempted on write
    pub(super) streaming_checked: bool,
    /// Active streaming writer once spilled out of `BytesMut`
    pub(super) writer: Option<Box<dyn StreamingMissWriter>>,
    /// Whether this miss exceeded `max_cacheable_bytes` and was discarded
    pub(super) discarded: bool,
    /// Cache key for storing the final object
    pub(super) key: String,
    /// Primary key for storing the final object
    pub(super) primary_key: String,
    /// Namespace for storing the final object
    pub(super) namespace: Vec<u8>,
    /// Parsed `Cache-Tag` tokens for indexing once stored
    pub(super) tags: Vec<String>,
    /// Shared metadata index on the parent `HttpCache`
    pub(super) meta_index: Option<Arc<CacheMetaIndex>>,
    /// Reference to the storage backend
    pub(super) cache: Arc<dyn HttpCacheStorage>,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tiny::{CacheMode, TinyUfoCache};
    use bytes::{Bytes, BytesMut};
    use pingora::cache::storage::{HitHandler, MissHandler};
    use pretty_assertions::assert_eq;
    use std::sync::Arc;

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
    }
}
