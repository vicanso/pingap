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

use crate::backend_stats::BackendStats;
use dashmap::DashMap;
use parking_lot::Mutex;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct CircuitBreakerConfig {
    /// The maximum number of consecutive failures required to trip the circuit breaker.
    /// If set to 0, circuit breaking based on consecutive failures is disabled.
    pub max_consecutive_failures: u32,

    /// The maximum failure rate (percentage, 0.0 to 100.0) required to trip the circuit breaker.
    /// If set to 0.0 or > 100.0, circuit breaking based on failure rate is disabled.
    pub max_failure_percent: f64,

    /// The minimum total number of requests (within the statistics window) required
    /// before the failure rate is considered significant for circuit breaking.
    /// Prevents tripping the breaker when traffic is very low.
    pub min_requests_threshold: u64,
    /// The number of consecutive successes required to reset the circuit breaker to closed.
    pub half_open_consecutive_success_threshold: u32,

    /// The duration of the open state of the circuit breaker.
    pub open_duration: Duration,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        // Provides a reasonable set of default values
        Self {
            max_consecutive_failures: 5, // Trip after 5 consecutive failures
            max_failure_percent: 50.0,   // Trip if failure rate exceeds 50%
            min_requests_threshold: 10, // Only consider failure rate if >= 10 requests in the window
            half_open_consecutive_success_threshold: 5,
            open_duration: Duration::from_secs(10),
        }
    }
}

const STATE_CLOSED: u8 = 0;
const STATE_OPEN: u8 = 1;
const STATE_HALF_OPEN: u8 = 2;

struct BreakerStateData {
    /// The time point when the circuit breaker is opened
    open_until: Instant,
    /// The number of probes sent in the half-open state
    probes_sent: u32,
    /// The number of probe successes observed in the current half-open round
    probes_succeeded: u32,
    /// Half-open: when the probes handed out so far are given up on and a
    /// new round starts.
    probes_expire_at: Instant,
}

impl BreakerStateData {
    fn new_at(now: Instant, open_duration: Duration) -> Self {
        Self {
            open_until: now + open_duration,
            probes_sent: 0,
            probes_succeeded: 0,
            probes_expire_at: now,
        }
    }
    /// Starts a round of probes with its first one.
    fn start_probes(&mut self, now: Instant, round: Duration) {
        self.probes_sent = 1;
        self.probes_succeeded = 0;
        self.probes_expire_at = now + round;
    }
}

/// The complete state of a single backend
struct BackendCircuitState {
    /// The atomic state machine (99.9% of the time only read this)
    /// 0 = Closed, 1 = Open, 2 = HalfOpen
    current_state: AtomicU8,

    /// The additional data of the state (only locked when state is changed)
    data: Mutex<BreakerStateData>,
}

impl BackendCircuitState {
    fn new() -> Self {
        Self {
            current_state: AtomicU8::new(STATE_CLOSED),
            data: Mutex::new(BreakerStateData::new_at(
                Instant::now(),
                Duration::ZERO,
            )),
        }
    }
}

/// A small stack buffer for formatting a socket address into a lookup key
/// without allocating on the hot path. Socket addresses (`ip:port`, including
/// IPv6) are far shorter than this capacity; anything longer (e.g. a long unix
/// socket path) falls back to a heap-allocated key.
struct AddrKeyBuf {
    buf: [u8; 64],
    len: usize,
}

impl AddrKeyBuf {
    fn new() -> Self {
        Self {
            buf: [0; 64],
            len: 0,
        }
    }
    fn as_str(&self) -> &str {
        // Only valid UTF-8 is ever written (via Display in `write_str`).
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or_default()
    }
}

impl std::fmt::Write for AddrKeyBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        let end = self.len + bytes.len();
        if end > self.buf.len() {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

pub struct BackendCircuitStates {
    backend_states: DashMap<String, Arc<BackendCircuitState>>,
    config: CircuitBreakerConfig,
}

impl BackendCircuitStates {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            backend_states: DashMap::new(),
            config,
        }
    }

    pub fn retain_addresses(
        &self,
        live_addrs: &std::collections::HashSet<String>,
    ) {
        self.backend_states
            .retain(|addr, _| live_addrs.contains(addr));
    }

    pub fn migrate_from(
        &self,
        old: &Self,
        allowed_addrs: &std::collections::HashSet<String>,
    ) {
        self.migrate_from_at(old, allowed_addrs, Instant::now());
    }

    fn migrate_from_at(
        &self,
        old: &Self,
        allowed_addrs: &std::collections::HashSet<String>,
        now: Instant,
    ) {
        let max_open_until = now + self.config.open_duration;
        for entry in &old.backend_states {
            let addr = entry.key();
            if !allowed_addrs.contains(addr) {
                continue;
            }
            let old_state = entry.value();
            let migrated = {
                let old_data = old_state.data.lock();
                let code = old_state.current_state.load(Ordering::Acquire);
                if code != STATE_OPEN && code != STATE_HALF_OPEN {
                    continue;
                }
                BackendCircuitState {
                    current_state: AtomicU8::new(code),
                    data: Mutex::new(BreakerStateData {
                        open_until: old_data.open_until.min(max_open_until),
                        probes_sent: old_data.probes_sent,
                        probes_succeeded: old_data.probes_succeeded,
                        probes_expire_at: old_data
                            .probes_expire_at
                            .min(max_open_until),
                    }),
                }
            };
            self.backend_states.insert(addr.clone(), Arc::new(migrated));
        }
    }
    fn get_or_create_backend_circuit_state(
        &self,
        address: &str,
    ) -> Arc<BackendCircuitState> {
        // Fast path: the state already exists (true after the first request to
        // a backend) — look it up by &str with no allocation.
        if let Some(state) = self.backend_states.get(address) {
            return state.value().clone();
        }
        // Slow path: first time we see this backend — allocate the key once.
        self.backend_states
            .entry(address.to_string())
            .or_insert_with(|| Arc::new(BackendCircuitState::new()))
            .clone()
    }
    fn check_open_state_non_blocking_at(
        &self,
        state: &BackendCircuitState,
        now: Instant,
    ) -> bool {
        // Try to get the lock
        let Some(mut data) = state.data.try_lock() else {
            // The lock is being contested (for example, another thread is breaking it)
            return false;
        };

        // The lock was successfully acquired, check the timer
        if now >= data.open_until {
            // Send the first probe
            data.start_probes(now, self.config.open_duration);
            state
                .current_state
                .store(STATE_HALF_OPEN, Ordering::Release);
            true // Accept (as the first probe)
        } else {
            false // Still in the cooling period
        }
    }
    fn check_half_open_state_non_blocking_at(
        &self,
        state: &BackendCircuitState,
        now: Instant,
    ) -> bool {
        let Some(mut data) = state.data.try_lock() else {
            return false; // The lock is being contested, reject
        };

        if data.probes_sent
            < self.config.half_open_consecutive_success_threshold
        {
            data.probes_sent += 1;
            return true; // Accept (as a probe)
        }
        // Probe count used up. The outcomes are what moves the state on,
        // and not every probe reports one: the client may go away while it
        // waits, the request may be answered from somewhere else. With
        // nothing to wait for, the backend used to stay half-open and
        // refused for good. After one more `open_duration` the missing
        // probes are given up on and a new round starts.
        if now >= data.probes_expire_at {
            data.start_probes(now, self.config.open_duration);
            return true;
        }
        false
    }

    /// Returns the circuit state code for a backend address:
    /// `0` = closed, `1` = open, `2` = half-open.
    /// Unknown backends are reported as closed (0).
    pub fn get_state_code(&self, address: &str) -> u8 {
        self.backend_states
            .get(address)
            .map(|state| state.current_state.load(Ordering::Relaxed))
            .unwrap_or(STATE_CLOSED)
    }

    /// Snapshot of circuit state codes for every backend we have tracked.
    pub fn get_all_state_codes(&self) -> std::collections::HashMap<String, u8> {
        self.backend_states
            .iter()
            .map(|entry| {
                (
                    entry.key().clone(),
                    entry.current_state.load(Ordering::Relaxed),
                )
            })
            .collect()
    }

    fn lookup_backend_circuit_state(
        &self,
        addr: impl std::fmt::Display,
    ) -> Arc<BackendCircuitState> {
        // Format the address into a stack buffer so this per-request lookup
        // avoids a heap allocation; only the rare first-time insert allocates.
        let mut key = AddrKeyBuf::new();
        if write!(key, "{addr}").is_ok() {
            self.get_or_create_backend_circuit_state(key.as_str())
        } else {
            self.get_or_create_backend_circuit_state(&addr.to_string())
        }
    }

    fn check_state(
        &self,
        state: &BackendCircuitState,
        now: impl FnOnce() -> Instant,
    ) -> bool {
        // 1. Read the atomic state (no lock, very fast)
        match state.current_state.load(Ordering::Acquire) {
            STATE_CLOSED => {
                // 99.9% of the time: the state is Closed, immediately allow
                // without calling `Instant::now()`.
                true
            },
            STATE_OPEN => {
                // The state is Open, we need to check the timer (rare)
                // This is a "slow path", we need a non-blocking check
                self.check_open_state_non_blocking_at(state, now())
            },
            STATE_HALF_OPEN => {
                // The state is HalfOpen, we need to check the probe count (rare)
                // This is a "slow path", we need a non-blocking check
                self.check_half_open_state_non_blocking_at(state, now())
            },
            _ => false, // Impossible state
        }
    }

    pub fn is_backend_acceptable(&self, addr: impl std::fmt::Display) -> bool {
        let state = self.lookup_backend_circuit_state(addr);
        self.check_state(&state, Instant::now)
    }

    /// Checks whether a backend identified by its formatted `&str` address is
    /// acceptable without formatting into a stack key buffer.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "available for pre-formatted &str callers; module is crate-private"
        )
    )]
    pub fn is_backend_acceptable_str(&self, address: &str) -> bool {
        let state = self.get_or_create_backend_circuit_state(address);
        self.check_state(&state, Instant::now)
    }

    #[cfg(test)]
    fn is_backend_acceptable_at(
        &self,
        addr: impl std::fmt::Display,
        now: Instant,
    ) -> bool {
        let state = self.lookup_backend_circuit_state(addr);
        self.check_state(&state, || now)
    }

    pub fn update_state_after_request(
        &self,
        address: &str,
        is_request_failure: bool,
        stats: &BackendStats,
    ) {
        self.update_state_after_request_at(
            address,
            is_request_failure,
            stats,
            Instant::now(),
        );
    }

    fn update_state_after_request_at(
        &self,
        address: &str,
        is_request_failure: bool,
        stats: &BackendStats,
        now: Instant,
    ) {
        if !is_request_failure {
            let state = {
                let Some(entry) = self.backend_states.get(address) else {
                    return;
                };
                // Fast path: 99.9% of requests succeed while the circuit is
                // closed.
                if entry.current_state.load(Ordering::Acquire)
                    != STATE_HALF_OPEN
                {
                    return;
                }
                Arc::clone(entry.value())
            };
            let mut data = state.data.lock();
            if state.current_state.load(Ordering::Acquire) != STATE_HALF_OPEN {
                return;
            }
            data.probes_succeeded = data.probes_succeeded.saturating_add(1);
            if data.probes_succeeded
                >= self.config.half_open_consecutive_success_threshold
            {
                state.current_state.store(STATE_CLOSED, Ordering::Release);
                data.probes_sent = 0;
                data.probes_succeeded = 0;
            }
        } else {
            let state = self.get_or_create_backend_circuit_state(address);
            let mut data = state.data.lock();
            let state_now = state.current_state.load(Ordering::Acquire);

            match state_now {
                STATE_CLOSED => {
                    // check if need to trip the breaker
                    let mut is_fail = false;
                    let config = &self.config;
                    if config.max_consecutive_failures > 0
                        && stats.get_consecutive_failures(address)
                            >= config.max_consecutive_failures
                    {
                        is_fail = true
                    }
                    // A percent of 0 is "not configured": every failure rate
                    // is >= 0, so checking it tripped the breaker on the
                    // first failure once the request threshold was met.
                    if !is_fail
                        && config.max_failure_percent > 0.0
                        && config.max_failure_percent <= 100.0
                    {
                        let stats = stats.get_window_stats(address);
                        if stats.total_requests >= config.min_requests_threshold
                            && stats.failure_rate_percent
                                >= config.max_failure_percent
                        {
                            is_fail = true
                        }
                    }

                    // Tripping opens the breaker: the backend is skipped for
                    // `open_duration` and probed afterwards. It used to go
                    // straight to half-open, which kept sending it up to a
                    // probe window of requests right after the failures
                    // that tripped it.
                    if is_fail {
                        state
                            .current_state
                            .store(STATE_OPEN, Ordering::Release);
                        *data = BreakerStateData::new_at(
                            now,
                            self.config.open_duration,
                        );
                    }
                },
                STATE_HALF_OPEN => {
                    // current state is HalfOpen, set to Open if request fail
                    state.current_state.store(STATE_OPEN, Ordering::Release);
                    *data = BreakerStateData::new_at(
                        now,
                        self.config.open_duration,
                    );
                },
                _ => {}, // Open state
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::StatusCode;
    use pretty_assertions::assert_eq;

    /// Closed -> open on consecutive failures, half-open after the open
    /// duration with a bounded number of probes, closed again after enough
    /// consecutive successes.
    #[test]
    fn test_state_machine() {
        let addr = "127.0.0.1:8080";
        let stats = BackendStats::new(Duration::from_secs(60), vec![]);
        let states = BackendCircuitStates::new(CircuitBreakerConfig {
            max_consecutive_failures: 3,
            max_failure_percent: 0.0,
            min_requests_threshold: 1,
            half_open_consecutive_success_threshold: 2,
            open_duration: Duration::from_millis(50),
        });
        let mut now = Instant::now();
        let fail = |t: Instant| {
            stats.on_transport_failure(addr);
            states.update_state_after_request_at(addr, true, &stats, t);
        };
        let succeed = |t: Instant| {
            stats.on_response(addr, StatusCode::OK);
            states.update_state_after_request_at(addr, false, &stats, t);
        };

        fail(now);
        fail(now);
        assert_eq!(STATE_CLOSED, states.get_state_code(addr));
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        // The third consecutive failure trips it: open, not half-open.
        fail(now);
        assert_eq!(STATE_OPEN, states.get_state_code(addr));
        assert_eq!(false, states.is_backend_acceptable_at(addr, now));

        // After the open duration the first request is let through as a
        // probe, then at most `threshold` of them.
        now += Duration::from_millis(60);
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        assert_eq!(STATE_HALF_OPEN, states.get_state_code(addr));
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        assert_eq!(false, states.is_backend_acceptable_at(addr, now));

        // Enough consecutive successes close it.
        succeed(now);
        assert_eq!(STATE_HALF_OPEN, states.get_state_code(addr));
        succeed(now);
        assert_eq!(STATE_CLOSED, states.get_state_code(addr));
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));

        // A failure while half-open reopens it.
        fail(now);
        fail(now);
        fail(now);
        now += Duration::from_millis(60);
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        fail(now);
        assert_eq!(STATE_OPEN, states.get_state_code(addr));
    }

    /// Regression: probes that never report an outcome used up the probe
    /// count, and the backend stayed half-open and refused forever.
    #[test]
    fn test_half_open_recovers_from_lost_probes() {
        let addr = "127.0.0.1:8080";
        let stats = BackendStats::new(Duration::from_secs(60), vec![]);
        let states = BackendCircuitStates::new(CircuitBreakerConfig {
            max_consecutive_failures: 1,
            max_failure_percent: 0.0,
            min_requests_threshold: 1,
            half_open_consecutive_success_threshold: 2,
            open_duration: Duration::from_millis(50),
        });
        let mut now = Instant::now();
        stats.on_transport_failure(addr);
        states.update_state_after_request_at(addr, true, &stats, now);
        assert_eq!(STATE_OPEN, states.get_state_code(addr));

        // Both probes go out, neither reports.
        now += Duration::from_millis(60);
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        assert_eq!(false, states.is_backend_acceptable_at(addr, now));
        assert_eq!(STATE_HALF_OPEN, states.get_state_code(addr));

        // One more open duration and a new round of probes starts.
        now += Duration::from_millis(60);
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        assert_eq!(false, states.is_backend_acceptable_at(addr, now));

        // This round reports, and the breaker closes.
        for _ in 0..2 {
            stats.on_response(addr, StatusCode::OK);
            states.update_state_after_request_at(addr, false, &stats, now);
        }
        assert_eq!(STATE_CLOSED, states.get_state_code(addr));
    }

    /// `max_failure_percent = 0` means the rate rule is off; it used to
    /// trip on the first failure once the request threshold was met.
    #[test]
    fn test_failure_percent_zero_is_disabled() {
        let addr = "127.0.0.1:8080";
        // 9 successes and 1 failure in the stats window.
        let stats = BackendStats::new(Duration::from_secs(60), vec![]);
        for _ in 0..9 {
            stats.on_response(addr, StatusCode::OK);
        }
        stats.on_response(addr, StatusCode::BAD_GATEWAY);
        assert_eq!(10, stats.get_window_stats(addr).total_requests);

        let states = BackendCircuitStates::new(CircuitBreakerConfig {
            max_consecutive_failures: 100,
            max_failure_percent: 0.0,
            min_requests_threshold: 1,
            ..Default::default()
        });
        states.update_state_after_request(addr, true, &stats);
        assert_eq!(STATE_CLOSED, states.get_state_code(addr));

        // With a rate configured the same traffic trips it.
        let states = BackendCircuitStates::new(CircuitBreakerConfig {
            max_consecutive_failures: 100,
            max_failure_percent: 10.0,
            min_requests_threshold: 1,
            ..Default::default()
        });
        states.update_state_after_request(addr, true, &stats);
        assert_eq!(STATE_OPEN, states.get_state_code(addr));
    }

    #[test]
    fn test_is_backend_acceptable_stack_key() {
        let states = BackendCircuitStates::new(CircuitBreakerConfig::default());

        // A fresh backend starts closed → acceptable. The first call takes the
        // slow path and inserts the state keyed by the formatted address.
        let v4 = "127.0.0.1:8080";
        assert!(states.is_backend_acceptable(v4));
        // The repeat call hits the read-first fast path (no allocation) and
        // must resolve to the same state, so it stays acceptable.
        assert!(states.is_backend_acceptable(v4));

        // An IPv6 address exercises a longer Display output in the stack buffer.
        let v6 = "[2001:db8::1]:443";
        assert!(states.is_backend_acceptable(v6));

        // Exactly one entry per distinct address, keyed by the formatted string
        // — proving the stack-buffer key matches the previous to_string key.
        assert_eq!(states.backend_states.len(), 2);
        assert!(states.backend_states.contains_key(v4));
        assert!(states.backend_states.contains_key(v6));
        assert!(states.is_backend_acceptable_str(v4));
        assert!(states.is_backend_acceptable_str(v6));
    }

    #[test]
    fn test_retain_and_migrate_from_clamps_open_duration() {
        let now = Instant::now();
        let stats = BackendStats::new(Duration::from_secs(60), vec![]);
        let old_states = BackendCircuitStates::new(CircuitBreakerConfig {
            max_consecutive_failures: 1,
            max_failure_percent: 0.0,
            min_requests_threshold: 1,
            half_open_consecutive_success_threshold: 2,
            open_duration: Duration::from_secs(60),
        });

        let open_addr = "127.0.0.1:8080";
        let half_open_addr = "127.0.0.1:8081";
        let removed_addr = "127.0.0.1:8082";

        stats.on_transport_failure(open_addr);
        old_states.update_state_after_request_at(open_addr, true, &stats, now);
        assert_eq!(STATE_OPEN, old_states.get_state_code(open_addr));

        stats.on_transport_failure(half_open_addr);
        old_states.update_state_after_request_at(
            half_open_addr,
            true,
            &stats,
            now,
        );
        assert!(old_states.is_backend_acceptable_at(
            half_open_addr,
            now + Duration::from_secs(61)
        ));
        assert_eq!(STATE_HALF_OPEN, old_states.get_state_code(half_open_addr));

        stats.on_transport_failure(removed_addr);
        old_states.update_state_after_request_at(
            removed_addr,
            true,
            &stats,
            now,
        );
        assert_eq!(STATE_OPEN, old_states.get_state_code(removed_addr));

        let new_states = BackendCircuitStates::new(CircuitBreakerConfig {
            max_consecutive_failures: 1,
            max_failure_percent: 0.0,
            min_requests_threshold: 1,
            half_open_consecutive_success_threshold: 2,
            open_duration: Duration::from_secs(5),
        });
        let allowed = std::collections::HashSet::from([
            open_addr.to_string(),
            half_open_addr.to_string(),
        ]);
        new_states.migrate_from_at(&old_states, &allowed, now);

        assert_eq!(STATE_OPEN, new_states.get_state_code(open_addr));
        assert!(
            !new_states.is_backend_acceptable_at(
                open_addr,
                now + Duration::from_secs(1)
            )
        );
        assert!(
            new_states.is_backend_acceptable_at(
                open_addr,
                now + Duration::from_secs(6)
            )
        );
        assert_eq!(STATE_HALF_OPEN, new_states.get_state_code(half_open_addr));
        assert_eq!(STATE_CLOSED, new_states.get_state_code(removed_addr));

        old_states.retain_addresses(&std::collections::HashSet::from([
            open_addr.to_string(),
        ]));
        assert_eq!(STATE_OPEN, old_states.get_state_code(open_addr));
        assert_eq!(STATE_CLOSED, old_states.get_state_code(removed_addr));
    }

    #[test]
    fn test_half_open_probes_succeeded_isolated_and_no_drop_on_contention() {
        let addr = "127.0.0.1:8080";
        let stats = BackendStats::new(Duration::from_secs(60), vec![]);
        let states =
            Arc::new(BackendCircuitStates::new(CircuitBreakerConfig {
                max_consecutive_failures: 1,
                max_failure_percent: 0.0,
                min_requests_threshold: 1,
                half_open_consecutive_success_threshold: 3,
                open_duration: Duration::from_millis(50),
            }));
        let mut now = Instant::now();

        // Trip to Open.
        stats.on_transport_failure(addr);
        states.update_state_after_request_at(addr, true, &stats, now);
        assert_eq!(STATE_OPEN, states.get_state_code(addr));

        // Pollute global `stats` consecutive successes while the breaker is
        // Open (e.g., via `fail_open` or late in-flight responses).
        for _ in 0..5 {
            stats.on_response(addr, StatusCode::OK);
            states.update_state_after_request_at(addr, false, &stats, now);
        }
        assert_eq!(5, stats.get_consecutive_successes(addr));
        assert_eq!(STATE_OPEN, states.get_state_code(addr));

        // Transition to Half-Open: must still require 3 actual Half-Open probe
        // successes, NOT immediately close on the 1st probe.
        now += Duration::from_millis(60);
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        assert_eq!(STATE_HALF_OPEN, states.get_state_code(addr));

        stats.on_response(addr, StatusCode::OK);
        states.update_state_after_request_at(addr, false, &stats, now);
        assert_eq!(STATE_HALF_OPEN, states.get_state_code(addr));

        stats.on_response(addr, StatusCode::OK);
        states.update_state_after_request_at(addr, false, &stats, now);
        assert_eq!(STATE_HALF_OPEN, states.get_state_code(addr));

        stats.on_response(addr, StatusCode::OK);
        states.update_state_after_request_at(addr, false, &stats, now);
        assert_eq!(STATE_CLOSED, states.get_state_code(addr));

        // Re-trip to Open, enter Half-Open, and verify a probe failure is NOT
        // dropped while `state.data` is momentarily locked by another thread.
        stats.on_transport_failure(addr);
        states.update_state_after_request_at(addr, true, &stats, now);
        assert_eq!(STATE_OPEN, states.get_state_code(addr));

        now += Duration::from_millis(60);
        assert_eq!(true, states.is_backend_acceptable_at(addr, now));
        assert_eq!(STATE_HALF_OPEN, states.get_state_code(addr));

        let state = states.get_or_create_backend_circuit_state(addr);
        let guard = state.data.lock();
        let states_bg = Arc::clone(&states);
        let stats_bg = BackendStats::new(Duration::from_secs(60), vec![]);
        let handle = std::thread::spawn(move || {
            stats_bg.on_transport_failure(addr);
            states_bg.update_state_after_request_at(addr, true, &stats_bg, now);
        });
        std::thread::sleep(Duration::from_millis(20));
        // Still blocked waiting for `guard`; once dropped, failure transitions
        // Half-Open -> Open without being dropped.
        drop(guard);
        handle.join().unwrap();
        assert_eq!(STATE_OPEN, states.get_state_code(addr));
    }

    #[test]
    fn test_late_success_after_retain_does_not_resurrect_ghost_entry() {
        let stats = BackendStats::new(Duration::from_secs(60), vec![]);
        let states = BackendCircuitStates::new(CircuitBreakerConfig {
            max_consecutive_failures: 1,
            max_failure_percent: 0.0,
            min_requests_threshold: 1,
            half_open_consecutive_success_threshold: 2,
            open_duration: Duration::from_millis(50),
        });
        let now = Instant::now();

        let live_addr = "127.0.0.1:8080";
        let pruned_closed = "127.0.0.1:8081";
        let pruned_open = "127.0.0.1:8082";
        let never_seen = "127.0.0.1:8083";

        assert!(states.is_backend_acceptable_at(live_addr, now));
        assert!(states.is_backend_acceptable_at(pruned_closed, now));
        stats.on_transport_failure(pruned_open);
        states.update_state_after_request_at(pruned_open, true, &stats, now);
        assert_eq!(STATE_OPEN, states.get_state_code(pruned_open));

        states.retain_addresses(&std::collections::HashSet::from([
            live_addr.to_string()
        ]));
        assert_eq!(
            std::collections::HashMap::from([(
                live_addr.to_string(),
                STATE_CLOSED
            )]),
            states.get_all_state_codes()
        );

        // Late 200 OK completions on pruned or unknown addresses must not
        // resurrect ghost entries in `backend_states`.
        stats.on_response(pruned_closed, StatusCode::OK);
        states.update_state_after_request_at(pruned_closed, false, &stats, now);
        stats.on_response(pruned_open, StatusCode::OK);
        states.update_state_after_request_at(pruned_open, false, &stats, now);
        stats.on_response(never_seen, StatusCode::OK);
        states.update_state_after_request_at(never_seen, false, &stats, now);

        assert_eq!(
            std::collections::HashMap::from([(
                live_addr.to_string(),
                STATE_CLOSED
            )]),
            states.get_all_state_codes()
        );
    }

    #[test]
    fn test_migrate_from_at_reads_state_and_data_coherently() {
        let now = Instant::now();
        let stats = BackendStats::new(Duration::from_secs(60), vec![]);
        let old_states =
            Arc::new(BackendCircuitStates::new(CircuitBreakerConfig {
                max_consecutive_failures: 1,
                max_failure_percent: 0.0,
                min_requests_threshold: 1,
                half_open_consecutive_success_threshold: 2,
                open_duration: Duration::from_secs(30),
            }));

        let closing_addr = "127.0.0.1:8080";
        let opening_addr = "127.0.0.1:8081";

        // Put `closing_addr` into Half-Open with 1 probe already out.
        stats.on_transport_failure(closing_addr);
        old_states.update_state_after_request_at(
            closing_addr,
            true,
            &stats,
            now,
        );
        let probe_now = now + Duration::from_secs(31);
        assert!(old_states.is_backend_acceptable_at(closing_addr, probe_now));
        assert_eq!(STATE_HALF_OPEN, old_states.get_state_code(closing_addr));

        // Keep `opening_addr` in Open past cooldown so a transition to
        // Half-Open can occur coherently.
        stats.on_transport_failure(opening_addr);
        old_states.update_state_after_request_at(
            opening_addr,
            true,
            &stats,
            now,
        );
        assert_eq!(STATE_OPEN, old_states.get_state_code(opening_addr));

        // Hold `closing_addr`'s data lock across spawning `migrate_from_at`,
        // then transition Half-Open -> Closed before releasing the lock.
        // Because `migrate_from_at` locks `data` before reading
        // `current_state`, it must observe the coherent post-transition
        // Closed state and skip `closing_addr` instead of migrating a stale
        // Half-Open code with cleared probe counters.
        let closing_state =
            old_states.get_or_create_backend_circuit_state(closing_addr);
        let mut closing_guard = closing_state.data.lock();

        let old_for_thread = Arc::clone(&old_states);
        let migrate_handle = std::thread::spawn(move || {
            let new_states = BackendCircuitStates::new(CircuitBreakerConfig {
                max_consecutive_failures: 1,
                max_failure_percent: 0.0,
                min_requests_threshold: 1,
                half_open_consecutive_success_threshold: 2,
                open_duration: Duration::from_secs(5),
            });
            let allowed = std::collections::HashSet::from([
                closing_addr.to_string(),
                opening_addr.to_string(),
            ]);
            new_states.migrate_from_at(&old_for_thread, &allowed, probe_now);
            new_states
        });

        std::thread::sleep(Duration::from_millis(15));
        closing_state
            .current_state
            .store(STATE_CLOSED, Ordering::Release);
        closing_guard.probes_sent = 0;
        closing_guard.probes_succeeded = 0;
        drop(closing_guard);

        let new_states = migrate_handle.join().unwrap();
        assert_eq!(
            std::collections::HashMap::from([(
                opening_addr.to_string(),
                STATE_OPEN
            )]),
            new_states.get_all_state_codes()
        );

        // Now verify migrating an Open -> Half-Open transition under lock
        // preserves `probes_sent` and clamped `probes_expire_at` coherently.
        let opening_state =
            old_states.get_or_create_backend_circuit_state(opening_addr);
        let mut opening_guard = opening_state.data.lock();

        let old_for_thread_2 = Arc::clone(&old_states);
        let migrate_handle_2 = std::thread::spawn(move || {
            let new_states = BackendCircuitStates::new(CircuitBreakerConfig {
                max_consecutive_failures: 1,
                max_failure_percent: 0.0,
                min_requests_threshold: 1,
                half_open_consecutive_success_threshold: 2,
                open_duration: Duration::from_secs(5),
            });
            let allowed =
                std::collections::HashSet::from([opening_addr.to_string()]);
            new_states.migrate_from_at(&old_for_thread_2, &allowed, probe_now);
            new_states
        });

        std::thread::sleep(Duration::from_millis(15));
        opening_guard.start_probes(probe_now, Duration::from_secs(30));
        opening_state
            .current_state
            .store(STATE_HALF_OPEN, Ordering::Release);
        drop(opening_guard);

        let new_states_2 = migrate_handle_2.join().unwrap();
        assert_eq!(STATE_HALF_OPEN, new_states_2.get_state_code(opening_addr));
        // `probes_sent` was migrated as 1 (threshold=2), so only 1 more probe
        // is allowed before `probes_expire_at` (clamped to +5s).
        assert_eq!(
            true,
            new_states_2.is_backend_acceptable_at(opening_addr, probe_now)
        );
        assert_eq!(
            false,
            new_states_2.is_backend_acceptable_at(opening_addr, probe_now)
        );
        assert_eq!(
            true,
            new_states_2.is_backend_acceptable_at(
                opening_addr,
                probe_now + Duration::from_secs(6)
            )
        );
    }
}
