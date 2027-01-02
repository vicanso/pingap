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

use super::super::http_cache::{BinaryMeta, StreamingMissWriter};
use super::cold_read::ColdReadSlot;
use super::disk_io::{
    FileLocks, create_temp_file, temp_path_for, write_cache_header_and_meta,
};
#[cfg(feature = "tracing")]
use super::elapsed_second;
use super::evict::{
    evict_disk_space_sync, remove_tracked_sync, track_written_delta_atomic,
};
use super::{FileCache, HotCache};
use crate::{Error, LOG_TARGET, Result};
use ahash::AHashMap;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
#[cfg(feature = "tracing")]
use prometheus::Histogram;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::SystemTime;
use tracing::debug;

/// Staging buffer threshold (128 KiB) before dispatching streaming `.tmp` writes.
pub(super) const STREAMING_STAGE_SIZE: usize = 128 * 1024;

pub(super) struct WritingCounterGuard<'a> {
    writing: &'a AtomicU32,
    active: bool,
}

impl<'a> WritingCounterGuard<'a> {
    pub(super) fn acquire(writing: &'a AtomicU32, max: u32) -> Option<Self> {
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

    pub(super) fn disarm(&mut self) {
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

pub(super) struct StreamingInitParams {
    pub(super) dir: PathBuf,
    pub(super) file: PathBuf,
    pub(super) key: String,
    pub(super) meta: BinaryMeta,
    pub(super) meta0_len: u32,
    pub(super) meta1_len: u32,
    pub(super) header_len: u64,
    pub(super) content_length: Option<u64>,
    pub(super) max_size: u64,
    pub(super) current_size: Arc<AtomicU64>,
    pub(super) evicting: Arc<AtomicBool>,
    pub(super) pending_touches: Arc<Mutex<Vec<PathBuf>>>,
    pub(super) file_locks: Arc<FileLocks>,
    pub(super) hot_cache: Option<HotCache>,
    pub(super) cancelled: Arc<AtomicBool>,
}

pub(super) fn init_streaming_file_sync(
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

pub(super) struct FileStreamingMissWriter {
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
    pub(super) fn skipped(cache: &FileCache) -> Self {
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

    pub(super) fn active(
        cache: &FileCache,
        file: PathBuf,
        key: String,
        tmp_path: PathBuf,
        tmp_file: std::fs::File,
        header_len: u64,
    ) -> Self {
        Self {
            dir: PathBuf::from(&cache.directory),
            file,
            key,
            tmp_path: Some(tmp_path),
            tmp_file: Some(tmp_file),
            stage: BytesMut::with_capacity(STREAMING_STAGE_SIZE),
            header_len,
            bytes_received: 0,
            max_size: cache.max_size,
            current_size: cache.current_size.clone(),
            evicting: cache.evicting.clone(),
            pending_touches: cache.pending_touches.clone(),
            cold_reads: cache.cold_reads.clone(),
            file_locks: cache.file_locks.clone(),
            hot_cache: cache.cache.clone(),
            writing: cache.writing.clone(),
            holding_writing: true,
            aborted: false,
            finished: false,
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
