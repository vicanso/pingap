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

use crate::{now_ms, now_sec};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use tokio::sync::broadcast;

/// Maximum number of live request entries retained in the in-memory buffer
/// (and the upper bound on `limit` returned by [`query_live_requests`]).
pub const MAX_LIVE_REQUESTS: usize = 500;

/// Maximum number of concurrent live-tail stream subscribers.
pub const MAX_LIVE_TAIL_SUBSCRIBERS: usize = 16;

/// Maximum retained UTF-8 byte length for [`LiveRequestEntry::uri`].
pub const MAX_LIVE_URI_BYTES: usize = 1024;

const MAX_LIVE_PATH_BYTES: usize = 512;
const MAX_LEASE_TTL_SECS: u64 = 30;

static LIVE_TAIL_SUBSCRIBERS: AtomicUsize = AtomicUsize::new(0);
static LIVE_TAIL_LEASE_UNTIL_SEC: AtomicU64 = AtomicU64::new(0);
static LIVE_TAIL_SAMPLE_RATE: AtomicU32 = AtomicU32::new(100);
static LIVE_TAIL_COUNTER: AtomicU64 = AtomicU64::new(0);
static NEXT_LIVE_REQUEST_ID: AtomicU64 = AtomicU64::new(0);

static LIVE_REQUESTS: LazyLock<parking_lot::Mutex<VecDeque<LiveRequestEntry>>> =
    LazyLock::new(|| {
        parking_lot::Mutex::new(VecDeque::with_capacity(MAX_LIVE_REQUESTS))
    });

static LIVE_REQUEST_TX: LazyLock<broadcast::Sender<LiveRequestEntry>> =
    LazyLock::new(|| broadcast::channel(MAX_LIVE_REQUESTS).0);

fn truncate_utf8_bytes(value: &mut String, max_bytes: usize) {
    if value.len() <= max_bytes {
        return;
    }
    let end = value.floor_char_boundary(max_bytes);
    value.truncate(end);
}

fn normalize_filter_str(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn status_matches(status: u16, expr: &str) -> bool {
    let bytes = expr.as_bytes();
    if bytes.len() == 3
        && matches!(bytes[0], b'1'..=b'5')
        && matches!(bytes[1], b'x' | b'X')
        && matches!(bytes[2], b'x' | b'X')
    {
        let base = u16::from(bytes[0] - b'0') * 100;
        return (base..=base + 99).contains(&status);
    }
    if let Some((start, end)) = expr.split_once('-') {
        if let (Ok(start), Ok(end)) =
            (start.trim().parse::<u16>(), end.trim().parse::<u16>())
        {
            return start <= end && (start..=end).contains(&status);
        }
        return false;
    }
    expr.parse::<u16>().is_ok_and(|exact| status == exact)
}

/// Returns `true` when at least one stream subscriber is active or an
/// interactive polling lease has not yet expired.
#[inline]
pub fn is_live_tail_active() -> bool {
    if LIVE_TAIL_SUBSCRIBERS.load(Ordering::Relaxed) > 0 {
        return true;
    }
    let lease = LIVE_TAIL_LEASE_UNTIL_SEC.load(Ordering::Relaxed);
    if lease == 0 {
        return false;
    }
    if lease > now_sec() {
        return true;
    }
    let _ = LIVE_TAIL_LEASE_UNTIL_SEC.compare_exchange(
        lease,
        0,
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
    false
}

/// Returns the current number of active live-tail stream subscribers.
#[inline]
pub fn live_tail_subscriber_count() -> usize {
    LIVE_TAIL_SUBSCRIBERS.load(Ordering::Relaxed)
}

/// Returns the current live-tail sampling rate percentage (`1..=100`).
#[inline]
pub fn live_tail_sample_rate() -> u32 {
    LIVE_TAIL_SAMPLE_RATE.load(Ordering::Relaxed)
}

/// Sets the live-tail sampling rate percentage, clamped to `1..=100`.
pub fn set_live_tail_sample_rate(percent: u32) {
    LIVE_TAIL_SAMPLE_RATE.store(percent.clamp(1, 100), Ordering::Relaxed);
}

/// Returns whether the current request should be sampled for live tail.
///
/// Immediately returns `false` when [`is_live_tail_active`] is `false` without
/// touching sampling counters; otherwise samples `live_tail_sample_rate()`% of
/// requests.
#[inline]
pub fn should_sample_live_request() -> bool {
    if !is_live_tail_active() {
        return false;
    }
    let sample_rate =
        u64::from(LIVE_TAIL_SAMPLE_RATE.load(Ordering::Relaxed).clamp(1, 100));
    if sample_rate >= 100 {
        return true;
    }
    let count = LIVE_TAIL_COUNTER.fetch_add(1, Ordering::Relaxed);
    (count % 100) < sample_rate
}

/// Activates or extends the live-tail polling lease for `ttl_secs` seconds
/// (clamped to `<= 30`). Passing `0` clears the lease.
pub fn touch_live_tail_lease(ttl_secs: u64) {
    let ttl = ttl_secs.min(MAX_LEASE_TTL_SECS);
    if ttl == 0 {
        LIVE_TAIL_LEASE_UNTIL_SEC.store(0, Ordering::Relaxed);
        return;
    }
    let until = now_sec().saturating_add(ttl);
    LIVE_TAIL_LEASE_UNTIL_SEC.fetch_max(until, Ordering::Relaxed);
}

/// Sanitized metadata for a single completed request captured by live tail.
///
/// Deliberately excludes request/response bodies and sensitive headers such as
/// `Authorization` or `Cookie`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveRequestEntry {
    /// Monotonically increasing in-process sequence identifier.
    pub id: u64,
    /// Unix timestamp in milliseconds when the request was recorded.
    pub timestamp: u64,
    /// Name of the Pingap server that handled the request.
    pub server: String,
    /// Request URL scheme (for example `"http"` or `"https"`).
    pub scheme: String,
    /// Request `Host` header / authority.
    pub host: String,
    /// HTTP request method.
    pub method: String,
    /// Request URI (path and query), truncated safely to
    /// [`MAX_LIVE_URI_BYTES`] UTF-8 bytes.
    pub uri: String,
    /// Request path without query string, truncated safely to 512 UTF-8 bytes.
    pub path: String,
    /// Matched location name.
    pub location: String,
    /// Matched upstream name.
    pub upstream: String,
    /// Selected upstream peer address.
    pub upstream_addr: String,
    /// HTTP response status code.
    pub status: u16,
    /// Total end-to-end request duration in milliseconds.
    pub latency_ms: u64,
    /// Upstream round-trip duration in milliseconds, if an upstream was called.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_latency_ms: Option<u64>,
    /// Number of request payload bytes received from the client.
    pub req_bytes: u64,
    /// Number of response bytes sent to the client.
    pub resp_bytes: u64,
    /// Resolved client IP address.
    pub client_ip: String,
    /// Request correlation identifier, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Negotiated HTTP protocol version (for example `"HTTP/1.1"` or `"HTTP/2.0"`).
    pub proto: String,
    /// Negotiated TLS protocol version, when TLS was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
}

/// Filter criteria for querying buffered [`LiveRequestEntry`] records.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LiveRequestFilter {
    /// Case-insensitive exact host filter.
    pub host: Option<String>,
    /// Status filter: exact (`"200"`), class (`"2xx"`..`"5xx"`), or inclusive
    /// range (`"400-499"`).
    pub status: Option<String>,
    /// Prefix matched against [`LiveRequestEntry::path`] or
    /// [`LiveRequestEntry::uri`].
    pub path_prefix: Option<String>,
    /// Exact location name filter.
    pub location: Option<String>,
    /// Case-insensitive HTTP method filter.
    pub method: Option<String>,
    /// Maximum number of entries to return (clamped to
    /// `1..=MAX_LIVE_REQUESTS`).
    pub limit: usize,
}

impl LiveRequestEntry {
    /// Returns `true` if this entry matches every non-empty constraint in
    /// `filter`.
    pub fn matches(&self, filter: &LiveRequestFilter) -> bool {
        if let Some(host) = normalize_filter_str(filter.host.as_deref())
            && !self.host.eq_ignore_ascii_case(host)
        {
            return false;
        }
        if let Some(method) = normalize_filter_str(filter.method.as_deref())
            && !self.method.eq_ignore_ascii_case(method)
        {
            return false;
        }
        if let Some(location) = normalize_filter_str(filter.location.as_deref())
            && self.location != location
        {
            return false;
        }
        if let Some(prefix) =
            normalize_filter_str(filter.path_prefix.as_deref())
            && !self.path.starts_with(prefix)
            && !self.uri.starts_with(prefix)
        {
            return false;
        }
        if let Some(status) = normalize_filter_str(filter.status.as_deref())
            && !status_matches(self.status, status)
        {
            return false;
        }
        true
    }
}

/// RAII guard holding one live-tail stream subscription slot.
///
/// Decrements the active subscriber count when dropped.
#[derive(Debug)]
pub struct LiveTailGuard(());

impl Drop for LiveTailGuard {
    fn drop(&mut self) {
        let _ = LIVE_TAIL_SUBSCRIBERS.try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |curr| Some(curr.saturating_sub(1)),
        );
    }
}

/// Records a completed request in the bounded live-tail ring buffer and
/// broadcasts it to active stream subscribers.
pub fn record_live_request(mut entry: LiveRequestEntry) {
    truncate_utf8_bytes(&mut entry.uri, MAX_LIVE_URI_BYTES);
    truncate_utf8_bytes(&mut entry.path, MAX_LIVE_PATH_BYTES);
    if entry.timestamp == 0 {
        entry.timestamp = now_ms();
    }

    let mut ring = LIVE_REQUESTS.lock();
    entry.id = NEXT_LIVE_REQUEST_ID.fetch_add(1, Ordering::Relaxed) + 1;
    if ring.len() >= MAX_LIVE_REQUESTS {
        let _ = ring.pop_front();
    }
    if LIVE_REQUEST_TX.receiver_count() > 0 {
        let _ = LIVE_REQUEST_TX.send(entry.clone());
    }
    ring.push_back(entry);
}

/// Returns buffered live requests matching `filter`, ordered newest first, up
/// to `filter.limit` clamped to `1..=MAX_LIVE_REQUESTS`.
pub fn query_live_requests(
    filter: &LiveRequestFilter,
) -> Vec<LiveRequestEntry> {
    let limit = filter.limit.clamp(1, MAX_LIVE_REQUESTS);
    let ring = LIVE_REQUESTS.lock();
    ring.iter()
        .rev()
        .filter(|entry| entry.matches(filter))
        .take(limit)
        .cloned()
        .collect()
}

/// Subscribes to real-time [`LiveRequestEntry`] broadcasts, enforcing
/// [`MAX_LIVE_TAIL_SUBSCRIBERS`] atomically.
pub fn subscribe_live_requests() -> std::result::Result<
    (LiveTailGuard, broadcast::Receiver<LiveRequestEntry>),
    &'static str,
> {
    LIVE_TAIL_SUBSCRIBERS
        .try_update(Ordering::AcqRel, Ordering::Acquire, |curr| {
            if curr >= MAX_LIVE_TAIL_SUBSCRIBERS {
                None
            } else {
                Some(curr + 1)
            }
        })
        .map_err(|_| "too many live tail subscribers")?;

    let guard = LiveTailGuard(());
    let rx = LIVE_REQUEST_TX.subscribe();
    Ok((guard, rx))
}

/// Clears all buffered entries from the live-tail ring buffer.
pub fn clear_live_requests() {
    LIVE_REQUESTS.lock().clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    static TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    fn reset_live_tail_for_test() {
        clear_live_requests();
        LIVE_TAIL_LEASE_UNTIL_SEC.store(0, Ordering::Relaxed);
        LIVE_TAIL_SAMPLE_RATE.store(100, Ordering::Relaxed);
        LIVE_TAIL_COUNTER.store(0, Ordering::Relaxed);
    }

    fn sample_entry(host: &str, method: &str, status: u16) -> LiveRequestEntry {
        LiveRequestEntry {
            server: "web".to_string(),
            scheme: "https".to_string(),
            host: host.to_string(),
            method: method.to_string(),
            uri: "/v1/items?page=1".to_string(),
            path: "/v1/items".to_string(),
            location: "api".to_string(),
            upstream: "backend".to_string(),
            upstream_addr: "127.0.0.1:8080".to_string(),
            status,
            latency_ms: 12,
            upstream_latency_ms: Some(9),
            req_bytes: 128,
            resp_bytes: 512,
            client_ip: "192.0.2.1".to_string(),
            request_id: Some("req-1".to_string()),
            proto: "HTTP/2.0".to_string(),
            tls_version: Some("TLSv1.3".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn test_inactive_fast_path_and_lease_lifecycle() {
        let _guard = TEST_LOCK.lock();
        reset_live_tail_for_test();

        assert_eq!(false, is_live_tail_active());
        assert_eq!(0, live_tail_subscriber_count());
        assert_eq!(false, should_sample_live_request());

        // TTL is clamped to <= 30 seconds.
        let before = now_sec();
        touch_live_tail_lease(120);
        let stored_lease = LIVE_TAIL_LEASE_UNTIL_SEC.load(Ordering::Relaxed);
        assert_eq!(true, stored_lease <= now_sec() + 30);
        assert_eq!(true, stored_lease >= before + 30);
        assert_eq!(true, is_live_tail_active());
        assert_eq!(true, should_sample_live_request());

        // Zero TTL clears the lease immediately.
        touch_live_tail_lease(0);
        assert_eq!(false, is_live_tail_active());
        assert_eq!(false, should_sample_live_request());

        // Expired lease is cleared automatically on check.
        LIVE_TAIL_LEASE_UNTIL_SEC.store(now_sec(), Ordering::Relaxed);
        assert_eq!(false, is_live_tail_active());
        assert_eq!(0, LIVE_TAIL_LEASE_UNTIL_SEC.load(Ordering::Relaxed));
    }

    #[test]
    fn test_sample_rate_clamping_and_distribution() {
        let _guard = TEST_LOCK.lock();
        reset_live_tail_for_test();

        set_live_tail_sample_rate(0);
        assert_eq!(1, live_tail_sample_rate());
        set_live_tail_sample_rate(250);
        assert_eq!(100, live_tail_sample_rate());

        // Inactive path does not increment counter or sample.
        set_live_tail_sample_rate(50);
        assert_eq!(false, should_sample_live_request());
        assert_eq!(0, LIVE_TAIL_COUNTER.load(Ordering::Relaxed));

        touch_live_tail_lease(15);
        set_live_tail_sample_rate(25);
        let mut sampled_25 = 0_u32;
        for _ in 0..100 {
            if should_sample_live_request() {
                sampled_25 += 1;
            }
        }
        assert_eq!(25, sampled_25);

        set_live_tail_sample_rate(1);
        let mut sampled_1 = 0_u32;
        for _ in 0..100 {
            if should_sample_live_request() {
                sampled_1 += 1;
            }
        }
        assert_eq!(1, sampled_1);

        reset_live_tail_for_test();
    }

    #[test]
    fn test_record_query_ring_eviction_order_and_utf8_truncation() {
        let _guard = TEST_LOCK.lock();
        reset_live_tail_for_test();

        for i in 0..(MAX_LIVE_REQUESTS + 25) {
            let mut entry = sample_entry("example.com", "GET", 200);
            entry.path = format!("/p/{i}");
            entry.uri = format!("/p/{i}?q=1");
            record_live_request(entry);
        }

        // Clamps upper limit to MAX_LIVE_REQUESTS and returns newest first.
        let all = query_live_requests(&LiveRequestFilter {
            limit: 9999,
            ..Default::default()
        });
        assert_eq!(MAX_LIVE_REQUESTS, all.len());
        assert_eq!("/p/524", all[0].path);
        assert_eq!("/p/25", all[MAX_LIVE_REQUESTS - 1].path);
        for pair in all.windows(2) {
            assert_eq!(true, pair[0].id > pair[1].id);
        }
        assert_eq!(true, all[0].timestamp > 0);

        // Zero limit clamps to 1.
        let one = query_live_requests(&LiveRequestFilter {
            limit: 0,
            ..Default::default()
        });
        assert_eq!(1, one.len());
        assert_eq!("/p/524", one[0].path);

        // UTF-8 safe truncation on uri (1024) and path (512).
        let mut utf8_entry = sample_entry("example.com", "POST", 201);
        utf8_entry.timestamp = 1_700_000_000_123;
        utf8_entry.uri = format!("/{}🦀tail", "u".repeat(1021));
        utf8_entry.path = format!("/{}🦀tail", "p".repeat(509));
        record_live_request(utf8_entry);

        let latest = query_live_requests(&LiveRequestFilter {
            limit: 1,
            ..Default::default()
        });
        assert_eq!(1_700_000_000_123, latest[0].timestamp);
        assert_eq!(1022, latest[0].uri.len());
        assert_eq!(true, latest[0].uri.ends_with('u'));
        assert_eq!(510, latest[0].path.len());
        assert_eq!(true, latest[0].path.ends_with('p'));

        clear_live_requests();
        let after_clear = query_live_requests(&LiveRequestFilter {
            limit: 10,
            ..Default::default()
        });
        assert_eq!(true, after_clear.is_empty());
    }

    #[test]
    fn test_live_request_filter_matching() {
        let _guard = TEST_LOCK.lock();
        reset_live_tail_for_test();

        let mut entry = sample_entry("Api.Example.COM", "POST", 404);
        entry.path = "/api/v1/users".to_string();
        entry.uri = "/api/v1/users?active=true".to_string();
        entry.location = "api-v1".to_string();

        // Empty / whitespace filters act as unset.
        assert_eq!(
            true,
            entry.matches(&LiveRequestFilter {
                host: Some("   ".to_string()),
                status: Some("".to_string()),
                path_prefix: Some(" ".to_string()),
                location: Some("".to_string()),
                method: Some("".to_string()),
                limit: 10,
            })
        );

        // Case-insensitive host & method, exact location, path_prefix on path or uri.
        assert_eq!(
            true,
            entry.matches(&LiveRequestFilter {
                host: Some("api.example.com".to_string()),
                method: Some("post".to_string()),
                location: Some("api-v1".to_string()),
                path_prefix: Some("/api/v1".to_string()),
                status: Some("404".to_string()),
                limit: 10,
            })
        );
        assert_eq!(
            true,
            entry.matches(&LiveRequestFilter {
                path_prefix: Some("/api/v1/users?active".to_string()),
                ..Default::default()
            })
        );
        assert_eq!(
            false,
            entry.matches(&LiveRequestFilter {
                location: Some("api".to_string()),
                ..Default::default()
            })
        );
        assert_eq!(
            false,
            entry.matches(&LiveRequestFilter {
                host: Some("other.example.com".to_string()),
                ..Default::default()
            })
        );

        // Status filter modes: exact, class, range, invalid.
        for (expr, expected) in [
            ("404", true),
            ("200", false),
            ("4xx", true),
            ("4XX", true),
            ("2xx", false),
            ("5xx", false),
            ("400-499", true),
            (" 404 - 404 ", true),
            ("500-599", false),
            ("499-400", false),
            ("bad", false),
            ("400-bad", false),
            ("0xx", false),
        ] {
            let filter = LiveRequestFilter {
                status: Some(expr.to_string()),
                ..Default::default()
            };
            assert_eq!(expected, entry.matches(&filter), "status expr: {expr}");
        }

        // JSON round-trip preserves LiveRequestEntry and filter defaults.
        let json = serde_json::to_string(&entry).unwrap();
        let decoded: LiveRequestEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(entry, decoded);
        let empty_filter: LiveRequestFilter =
            serde_json::from_str("{}").unwrap();
        assert_eq!(LiveRequestFilter::default(), empty_filter);
    }

    #[test]
    fn test_subscribe_live_requests_limit_and_broadcast() {
        let _guard = TEST_LOCK.lock();
        reset_live_tail_for_test();

        let mut subs = Vec::with_capacity(MAX_LIVE_TAIL_SUBSCRIBERS);
        for i in 0..MAX_LIVE_TAIL_SUBSCRIBERS {
            let sub = subscribe_live_requests().unwrap();
            assert_eq!(i + 1, live_tail_subscriber_count());
            subs.push(sub);
        }
        assert_eq!(true, is_live_tail_active());
        assert_eq!(MAX_LIVE_TAIL_SUBSCRIBERS, live_tail_subscriber_count());

        let err = subscribe_live_requests().unwrap_err();
        assert_eq!("too many live tail subscribers", err);
        assert_eq!(MAX_LIVE_TAIL_SUBSCRIBERS, live_tail_subscriber_count());

        // Dropping one guard frees its slot.
        let popped = subs.pop().unwrap();
        drop(popped);
        assert_eq!(MAX_LIVE_TAIL_SUBSCRIBERS - 1, live_tail_subscriber_count());
        let (_extra_guard, mut extra_rx) = subscribe_live_requests().unwrap();
        assert_eq!(MAX_LIVE_TAIL_SUBSCRIBERS, live_tail_subscriber_count());

        // Recorded entry arrives over broadcast channel.
        let entry = sample_entry("stream.example.com", "GET", 200);
        record_live_request(entry);
        let received = extra_rx.try_recv().unwrap();
        assert_eq!("stream.example.com", received.host);
        assert_eq!(true, received.id > 0);
        let first_rx = &mut subs[0].1;
        let received_first = first_rx.try_recv().unwrap();
        assert_eq!(received.id, received_first.id);

        drop(_extra_guard);
        drop(subs);
        assert_eq!(0, live_tail_subscriber_count());
        assert_eq!(false, is_live_tail_active());
        reset_live_tail_for_test();
    }
}
