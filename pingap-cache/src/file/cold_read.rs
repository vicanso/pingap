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

use super::super::http_cache::{BinaryMeta, CacheObject, HitBody};
use crate::{Error, Result};
use ahash::AHashMap;
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;
use tokio::sync::watch;

#[derive(Clone)]
pub(super) enum ColdReadState {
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

pub(super) struct ColdReadSlot {
    pub(super) tx: watch::Sender<ColdReadState>,
}

pub(super) enum ColdReadRole<'a> {
    Leader(ColdReadGuard<'a>),
    Follower(watch::Receiver<ColdReadState>),
}

pub(super) struct ColdReadGuard<'a> {
    cold_reads: &'a Mutex<AHashMap<PathBuf, Arc<ColdReadSlot>>>,
    file: PathBuf,
    slot: Arc<ColdReadSlot>,
    published: bool,
}

impl<'a> ColdReadGuard<'a> {
    pub(super) fn new(
        cold_reads: &'a Mutex<AHashMap<PathBuf, Arc<ColdReadSlot>>>,
        file: PathBuf,
        slot: Arc<ColdReadSlot>,
    ) -> Self {
        Self {
            cold_reads,
            file,
            slot,
            published: false,
        }
    }

    pub(super) fn is_current(&self) -> bool {
        self.cold_reads
            .lock()
            .get(&self.file)
            .is_some_and(|cur| Arc::ptr_eq(cur, &self.slot))
    }

    pub(super) fn publish(mut self, state: ColdReadState) {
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
pub(super) struct ColdReadGate {
    pub(super) entered_tx: watch::Sender<bool>,
    pub(super) release_rx: watch::Receiver<bool>,
}

#[cfg(test)]
#[derive(Clone)]
pub(super) struct SyncTestGate {
    entered: Arc<(Mutex<bool>, parking_lot::Condvar)>,
    release: Arc<(Mutex<bool>, parking_lot::Condvar)>,
}

#[cfg(test)]
impl SyncTestGate {
    pub(super) fn new() -> Self {
        Self {
            entered: Arc::new((Mutex::new(false), parking_lot::Condvar::new())),
            release: Arc::new((Mutex::new(false), parking_lot::Condvar::new())),
        }
    }

    pub(super) fn pause(&self) {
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

    pub(super) fn wait_entered(&self) {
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

    pub(super) fn release(&self) {
        let mut released = self.release.0.lock();
        *released = true;
        self.release.1.notify_all();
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

pub(super) async fn wait_cold_read(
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

pub(super) async fn wait_cold_read_hit(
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
