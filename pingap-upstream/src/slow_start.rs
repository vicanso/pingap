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

use crate::first_round::FirstRound;
use async_trait::async_trait;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use pingora::lb::Backend;
use pingora::lb::health_check::HealthCheck;
use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub(crate) const SLOW_START_FULL_BPS: u64 = 10_000;
const SLOW_START_MIN_BPS: u64 = 1_000;
const SLOW_START_RANGE_BPS: u64 = SLOW_START_FULL_BPS - SLOW_START_MIN_BPS;

#[derive(Debug)]
pub(crate) struct SlowStartBackend {
    was_down: AtomicBool,
    /// `0` = warm; non-zero = `offset_ms.max(1)` from `SlowStart::epoch`.
    pub(crate) recovered_at_ms: AtomicU64,
    seq: AtomicU64,
}

impl SlowStartBackend {
    fn warm() -> Self {
        Self {
            was_down: AtomicBool::new(false),
            recovered_at_ms: AtomicU64::new(0),
            seq: AtomicU64::new(0),
        }
    }

    fn down() -> Self {
        Self {
            was_down: AtomicBool::new(true),
            recovered_at_ms: AtomicU64::new(0),
            seq: AtomicU64::new(0),
        }
    }

    fn warming(recovered_at_ms: u64) -> Self {
        Self {
            was_down: AtomicBool::new(false),
            recovered_at_ms: AtomicU64::new(recovered_at_ms),
            seq: AtomicU64::new(0),
        }
    }
}

#[derive(Debug)]
pub(crate) struct SlowStart {
    duration_ms: u64,
    epoch: Instant,
    pub(crate) states: DashMap<BackendAddr, Arc<SlowStartBackend>>,
}

impl SlowStart {
    pub(crate) fn new(duration: Duration) -> Self {
        let duration_ms = u64::try_from(duration.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        Self {
            duration_ms,
            epoch: Instant::now(),
            states: DashMap::new(),
        }
    }

    pub(crate) fn clone_with_duration(
        &self,
        duration: Duration,
        allowed_addrs: &HashSet<BackendAddr>,
    ) -> Self {
        let duration_ms = u64::try_from(duration.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let states = DashMap::new();
        for entry in &self.states {
            if !allowed_addrs.contains(entry.key()) {
                continue;
            }
            let copied = SlowStartBackend {
                was_down: AtomicBool::new(
                    entry.was_down.load(Ordering::Acquire),
                ),
                recovered_at_ms: AtomicU64::new(
                    entry.recovered_at_ms.load(Ordering::Acquire),
                ),
                seq: AtomicU64::new(entry.seq.load(Ordering::Relaxed)),
            };
            states.insert(entry.key().clone(), Arc::new(copied));
        }
        Self {
            duration_ms,
            epoch: self.epoch,
            states,
        }
    }

    pub(crate) fn retain_addrs(&self, live_addrs: &HashSet<BackendAddr>) {
        self.states.retain(|addr, _| live_addrs.contains(addr));
    }

    #[inline]
    fn now_offset_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    #[inline]
    fn ramp_bps_for_state(
        state: &SlowStartBackend,
        duration_ms: u64,
        epoch: &Instant,
    ) -> u64 {
        let recovered_at = state.recovered_at_ms.load(Ordering::Relaxed);
        if recovered_at == 0 {
            return SLOW_START_FULL_BPS;
        }
        let now_ms =
            u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        let elapsed_ms = now_ms.saturating_sub(recovered_at);
        if elapsed_ms >= duration_ms {
            let _ = state.recovered_at_ms.compare_exchange(
                recovered_at,
                0,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            return SLOW_START_FULL_BPS;
        }
        SLOW_START_MIN_BPS
            + (u128::from(SLOW_START_RANGE_BPS) * u128::from(elapsed_ms)
                / u128::from(duration_ms)) as u64
    }

    #[inline]
    pub(crate) fn ramp_bps(&self, addr: &BackendAddr) -> u64 {
        let Some(state) = self.states.get(addr) else {
            return SLOW_START_FULL_BPS;
        };
        Self::ramp_bps_for_state(&state, self.duration_ms, &self.epoch)
    }

    #[inline]
    pub(crate) fn allow_admission(&self, addr: &BackendAddr) -> bool {
        let Some(state) = self.states.get(addr) else {
            return true;
        };
        let bps =
            Self::ramp_bps_for_state(&state, self.duration_ms, &self.epoch);
        if bps >= SLOW_START_FULL_BPS {
            return true;
        }
        let s = state.seq.fetch_add(1, Ordering::Relaxed);
        let cur =
            u128::from(s) * u128::from(bps) / u128::from(SLOW_START_FULL_BPS);
        let next = (u128::from(s) + 1) * u128::from(bps)
            / u128::from(SLOW_START_FULL_BPS);
        next > cur
    }

    pub(crate) fn record_initial_healthy(&self, addr: &BackendAddr) {
        if let Some(state) = self.states.get(addr) {
            state.was_down.store(false, Ordering::Release);
            state.recovered_at_ms.store(0, Ordering::Release);
            return;
        }
        self.states
            .entry(addr.clone())
            .and_modify(|state| {
                state.was_down.store(false, Ordering::Release);
                state.recovered_at_ms.store(0, Ordering::Release);
            })
            .or_insert_with(|| Arc::new(SlowStartBackend::warm()));
    }

    pub(crate) fn mark_down(&self, addr: &BackendAddr) {
        if let Some(state) = self.states.get(addr) {
            state.was_down.store(true, Ordering::Release);
            state.recovered_at_ms.store(0, Ordering::Release);
            return;
        }
        self.states
            .entry(addr.clone())
            .and_modify(|state| {
                state.was_down.store(true, Ordering::Release);
                state.recovered_at_ms.store(0, Ordering::Release);
            })
            .or_insert_with(|| Arc::new(SlowStartBackend::down()));
    }

    pub(crate) fn on_check_pass(&self, addr: &BackendAddr) {
        if let Some(state) = self.states.get(addr) {
            if state.was_down.swap(false, Ordering::AcqRel) {
                state
                    .recovered_at_ms
                    .store(self.now_offset_ms().max(1), Ordering::Release);
            }
            return;
        }
        let start = self.now_offset_ms().max(1);
        match self.states.entry(addr.clone()) {
            Entry::Occupied(entry) => {
                if entry.get().was_down.swap(false, Ordering::AcqRel) {
                    entry.get().recovered_at_ms.store(start, Ordering::Release);
                }
            },
            Entry::Vacant(entry) => {
                entry.insert(Arc::new(SlowStartBackend::warming(start)));
            },
        }
    }

    pub(crate) fn note_recovered(&self, addr: &BackendAddr) {
        let start = self.now_offset_ms().max(1);
        if let Some(state) = self.states.get(addr) {
            state.was_down.store(false, Ordering::Release);
            state.recovered_at_ms.store(start, Ordering::Release);
            return;
        }
        self.states
            .entry(addr.clone())
            .and_modify(|state| {
                state.was_down.store(false, Ordering::Release);
                state.recovered_at_ms.store(start, Ordering::Release);
            })
            .or_insert_with(|| Arc::new(SlowStartBackend::warming(start)));
    }
}

pub(crate) struct SlowStartHealthCheck {
    inner: Box<dyn HealthCheck + Send + Sync>,
    first_round: Arc<FirstRound>,
    slow_start: Arc<SlowStart>,
    seed_initial_warm: bool,
}

impl SlowStartHealthCheck {
    pub(crate) fn new(
        inner: Box<dyn HealthCheck + Send + Sync>,
        first_round: Arc<FirstRound>,
        slow_start: Arc<SlowStart>,
        seed_initial_warm: bool,
    ) -> Self {
        Self {
            inner,
            first_round,
            slow_start,
            seed_initial_warm,
        }
    }
}

#[async_trait]
impl HealthCheck for SlowStartHealthCheck {
    async fn check(&self, target: &Backend) -> pingora::Result<()> {
        let is_first_round = self.first_round.is_active();
        let result = self.inner.check(target).await;
        match (is_first_round, self.seed_initial_warm, result.is_ok()) {
            (true, true, true) => {
                self.slow_start.record_initial_healthy(&target.addr)
            },
            (true, false, true) | (false, _, true) => {
                self.slow_start.on_check_pass(&target.addr)
            },
            (_, _, false) => self.slow_start.mark_down(&target.addr),
        }
        result
    }

    async fn health_status_change(&self, target: &Backend, healthy: bool) {
        if !healthy {
            self.slow_start.mark_down(&target.addr);
        } else if !self.first_round.is_active() {
            self.slow_start.note_recovered(&target.addr);
        }
        self.inner.health_status_change(target, healthy).await;
    }

    fn backend_summary(&self, target: &Backend) -> String {
        self.inner.backend_summary(target)
    }

    fn health_threshold(&self, success: bool) -> usize {
        self.inner.health_threshold(success)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[tokio::test]
    async fn test_slow_start_ramp_curve() {
        let ss = SlowStart::new(Duration::from_millis(200));
        let b1: BackendAddr = "127.0.0.1:9101"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        let b2: BackendAddr = "127.0.0.1:9102"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();

        // Unknown / initial healthy backends are warm at 100%.
        assert_eq!(SLOW_START_FULL_BPS, ss.ramp_bps(&b1));
        ss.record_initial_healthy(&b1);
        assert_eq!(SLOW_START_FULL_BPS, ss.ramp_bps(&b1));

        // Failure + pass after first round triggers warmup from ~10%.
        ss.mark_down(&b1);
        ss.on_check_pass(&b1);
        let initial_bps = ss.ramp_bps(&b1);
        assert!(
            (1_000..=3_000).contains(&initial_bps),
            "expected ~10% initially, got {initial_bps}"
        );

        // Brand-new backend seen after first round also triggers warmup.
        ss.on_check_pass(&b2);
        let b2_bps = ss.ramp_bps(&b2);
        assert!(
            (1_000..=3_000).contains(&b2_bps),
            "expected ~10% for new backend, got {b2_bps}"
        );

        // Once slow_start duration elapses, ramp reaches 100% and resets to 0.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(SLOW_START_FULL_BPS, ss.ramp_bps(&b1));
        assert_eq!(
            0,
            ss.states
                .get(&b1)
                .unwrap()
                .recovered_at_ms
                .load(Ordering::Relaxed)
        );
    }
}
