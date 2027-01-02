// Copyright 2024-2026 Tree xie.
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

use super::socket::MAX_UDP_DATAGRAM_SIZE;
use crate::stream::ActiveConnectionGuard;
use ahash::AHashMap;
use parking_lot::Mutex;
use pingap_core::ProxyProtocolHeader;
use std::cell::RefCell;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

const UDP_SESSION_SHARDS: usize = 16;
const RECENT_FAILED_TTL_MS: u64 = 5_000;
pub(super) const MAX_RECENT_FAILED_PER_SHARD: usize = 256;
const GATE_CLOSED_BIT: u64 = 1u64 << 63;
const GATE_CLEAN_CLOSE_BIT: u64 = 1u64 << 62;
pub(super) const GATE_COUNT_MASK: u64 =
    !(GATE_CLOSED_BIT | GATE_CLEAN_CLOSE_BIT);

thread_local! {
    static UDP_SCRATCH_BUF: RefCell<Option<Box<[u8]>>> =
        const { RefCell::new(None) };
}

pub(super) struct UdpScratchGuard {
    buf: Box<[u8]>,
    // Prevent holding the worker thread-local buffer across an `.await`.
    _not_send: PhantomData<*const ()>,
}

impl UdpScratchGuard {
    pub(super) fn acquire() -> Self {
        let buf = UDP_SCRATCH_BUF
            .with(|slot| slot.borrow_mut().take())
            .unwrap_or_else(|| {
                vec![0u8; MAX_UDP_DATAGRAM_SIZE].into_boxed_slice()
            });
        Self {
            buf,
            _not_send: PhantomData,
        }
    }

    pub(super) fn buf_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl Drop for UdpScratchGuard {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        if buf.len() == MAX_UDP_DATAGRAM_SIZE {
            UDP_SCRATCH_BUF.with(|slot| {
                let mut cell = slot.borrow_mut();
                if cell.is_none() {
                    *cell = Some(buf);
                }
            });
        }
    }
}

pub(super) fn monotonic_ms() -> u64 {
    const BASE_MS: u64 = 1_000_000;
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(Instant::now);
    let elapsed =
        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    BASE_MS.saturating_add(elapsed)
}

pub(super) struct UdpSessionGate(AtomicU64);

impl UdpSessionGate {
    pub(super) fn new(initial_requests: u64) -> Self {
        Self(AtomicU64::new(initial_requests & GATE_COUNT_MASK))
    }

    pub(super) fn try_increment(&self) -> bool {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if (cur & GATE_CLOSED_BIT) != 0 {
                    return None;
                }
                let count = cur & GATE_COUNT_MASK;
                if count == GATE_COUNT_MASK {
                    return None;
                }
                Some(count + 1)
            })
            .is_ok()
    }

    pub(super) fn decrement(&self) {
        let _ = self
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let count = cur & GATE_COUNT_MASK;
                if count == 0 {
                    return None;
                }
                let flags = cur & (GATE_CLOSED_BIT | GATE_CLEAN_CLOSE_BIT);
                Some(flags | (count - 1))
            });
    }

    pub(super) fn close(&self) {
        self.0.fetch_or(GATE_CLOSED_BIT, Ordering::AcqRel);
    }

    pub(super) fn close_clean(&self) {
        let _ = self
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                ((cur & GATE_CLOSED_BIT) == 0)
                    .then_some(cur | GATE_CLOSED_BIT | GATE_CLEAN_CLOSE_BIT)
            });
    }

    pub(super) fn try_close_on_responses(
        &self,
        responses_received: u32,
        expected_responses: u32,
    ) -> bool {
        let expected = u64::from(expected_responses);
        let received = u64::from(responses_received);
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if (cur & GATE_CLOSED_BIT) != 0 {
                    return None;
                }
                let reqs = cur & GATE_COUNT_MASK;
                let limit = expected.saturating_mul(reqs);
                if received >= limit {
                    Some(cur | GATE_CLOSED_BIT | GATE_CLEAN_CLOSE_BIT)
                } else {
                    None
                }
            })
            .is_ok()
    }

    pub(super) fn is_clean_closed(&self) -> bool {
        (self.0.load(Ordering::Acquire) & GATE_CLEAN_CLOSE_BIT) != 0
    }

    #[cfg(test)]
    pub(super) fn is_closed(&self) -> bool {
        (self.0.load(Ordering::Acquire) & GATE_CLOSED_BIT) != 0
    }

    #[cfg(test)]
    pub(super) fn requests_sent(&self) -> u64 {
        self.0.load(Ordering::Acquire) & GATE_COUNT_MASK
    }
}

pub(super) struct UdpSessionHandle {
    pub(super) id: u64,
    pub(super) upstream_sock: Arc<UdpSocket>,
    pub(super) backend_addr: SocketAddr,
    pub(super) backend_str: Arc<str>,
    pub(super) upstream_name: String,
    pub(super) proxy_header: Option<ProxyProtocolHeader>,
    pub(super) tx_bytes: AtomicU64,
    pub(super) last_activity_ms: AtomicU64,
    pub(super) gate: UdpSessionGate,
    pub(super) aborted_upstream_error: AtomicBool,
    pub(super) abort_notify: Notify,
    pub(super) active_guard: Mutex<Option<ActiveConnectionGuard>>,
}

pub(super) struct RecentFailedBackend {
    pub(super) upstream_name: String,
    pub(super) backend_str: Arc<str>,
    pub(super) failed_at_ms: u64,
}

pub(super) struct UdpShardState {
    pub(super) sessions: AHashMap<SocketAddr, Arc<UdpSessionHandle>>,
    pub(super) recent_failed: AHashMap<SocketAddr, RecentFailedBackend>,
}

#[repr(align(128))]
pub(super) struct UdpSessionShard(pub(super) Mutex<UdpShardState>);

pub(super) struct UdpSessionMap {
    pub(super) shards: [UdpSessionShard; UDP_SESSION_SHARDS],
    count: AtomicUsize,
    hash_builder: ahash::RandomState,
}

impl UdpSessionMap {
    pub(super) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                UdpSessionShard(Mutex::new(UdpShardState {
                    sessions: AHashMap::new(),
                    recent_failed: AHashMap::new(),
                }))
            }),
            count: AtomicUsize::new(0),
            hash_builder: ahash::RandomState::new(),
        }
    }

    pub(super) fn shard_index(&self, client_addr: SocketAddr) -> usize {
        (self.hash_builder.hash_one(client_addr) as usize)
            & (UDP_SESSION_SHARDS - 1)
    }

    pub(super) fn get(
        &self,
        client_addr: SocketAddr,
    ) -> Option<Arc<UdpSessionHandle>> {
        let idx = self.shard_index(client_addr);
        self.shards[idx]
            .0
            .lock()
            .sessions
            .get(&client_addr)
            .cloned()
    }

    fn try_reserve(&self, max_sessions: Option<usize>) -> bool {
        match max_sessions {
            None => {
                self.count.fetch_add(1, Ordering::AcqRel);
                true
            },
            Some(limit) => self
                .count
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    (cur < limit).then_some(cur + 1)
                })
                .is_ok(),
        }
    }

    pub(super) fn try_insert(
        &self,
        client_addr: SocketAddr,
        handle: Arc<UdpSessionHandle>,
        max_sessions: Option<usize>,
    ) -> bool {
        let idx = self.shard_index(client_addr);
        let mut shard = self.shards[idx].0.lock();
        shard.recent_failed.remove(&client_addr);
        if shard.sessions.contains_key(&client_addr) {
            shard.sessions.insert(client_addr, handle);
            return true;
        }
        if !self.try_reserve(max_sessions) {
            return false;
        }
        shard.sessions.insert(client_addr, handle);
        true
    }

    pub(super) fn remove(
        &self,
        client_addr: SocketAddr,
        session_id: u64,
    ) -> bool {
        self.remove_and_record_failed(client_addr, session_id, None)
    }

    pub(super) fn remove_and_record_failed(
        &self,
        client_addr: SocketAddr,
        session_id: u64,
        failed: Option<(String, Arc<str>)>,
    ) -> bool {
        let idx = self.shard_index(client_addr);
        let mut shard = self.shards[idx].0.lock();
        if !shard
            .sessions
            .get(&client_addr)
            .is_some_and(|s| s.id == session_id)
        {
            return false;
        }
        shard.sessions.remove(&client_addr);
        self.count.fetch_sub(1, Ordering::AcqRel);
        if let Some((upstream_name, backend_str)) = failed {
            let now = monotonic_ms();
            if shard.recent_failed.len() >= MAX_RECENT_FAILED_PER_SHARD {
                shard.recent_failed.retain(|_, entry| {
                    now.saturating_sub(entry.failed_at_ms)
                        <= RECENT_FAILED_TTL_MS
                });
                if shard.recent_failed.len() >= MAX_RECENT_FAILED_PER_SHARD
                    && let Some(&evict_key) = shard.recent_failed.keys().next()
                {
                    shard.recent_failed.remove(&evict_key);
                }
            }
            shard.recent_failed.insert(
                client_addr,
                RecentFailedBackend {
                    upstream_name,
                    backend_str,
                    failed_at_ms: now,
                },
            );
        }
        true
    }

    pub(super) fn take_recent_failed(
        &self,
        client_addr: SocketAddr,
    ) -> Option<(String, Arc<str>)> {
        let idx = self.shard_index(client_addr);
        let entry = self.shards[idx]
            .0
            .lock()
            .recent_failed
            .remove(&client_addr)?;
        if monotonic_ms().saturating_sub(entry.failed_at_ms)
            > RECENT_FAILED_TTL_MS
        {
            return None;
        }
        Some((entry.upstream_name, entry.backend_str))
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn contains_key(&self, client_addr: SocketAddr) -> bool {
        let idx = self.shard_index(client_addr);
        self.shards[idx]
            .0
            .lock()
            .sessions
            .contains_key(&client_addr)
    }
}

pub(super) struct InFlightTaskGuard {
    pub(super) counter: Arc<AtomicUsize>,
    pub(super) drain_notify: Arc<Notify>,
}

impl Drop for InFlightTaskGuard {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drain_notify.notify_waiters();
        }
    }
}
