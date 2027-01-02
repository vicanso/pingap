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

use ahash::AHashMap;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use pingora::cache::{CachePhase, NoCacheReason};
use prometheus::local::LocalHistogram;
use prometheus::{
    Histogram, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec,
};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

const HISTOGRAM_SHARDS: usize = 16;

static NEXT_HISTOGRAM_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static HISTOGRAM_SHARD_IDX: usize =
        NEXT_HISTOGRAM_SHARD.fetch_add(1, Ordering::Relaxed)
            & (HISTOGRAM_SHARDS - 1);
}

#[inline]
fn current_histogram_shard() -> usize {
    HISTOGRAM_SHARD_IDX.with(|idx| *idx)
}

#[repr(align(128))]
struct HistogramShard(Mutex<LocalHistogram>);

pub(super) struct ShardedHistogram {
    shards: Box<[HistogramShard; HISTOGRAM_SHARDS]>,
}

impl ShardedHistogram {
    pub(super) fn new(h: Histogram) -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| {
                HistogramShard(Mutex::new(h.local()))
            })),
        }
    }

    #[inline]
    pub(super) fn observe(&self, v: f64) {
        self.shards[current_histogram_shard()].0.lock().observe(v);
    }

    pub(super) fn flush(&self) {
        for shard in self.shards.iter() {
            shard.0.lock().flush();
        }
    }
}

impl Drop for ShardedHistogram {
    fn drop(&mut self) {
        self.flush();
    }
}

/// A counter of this registry that follows a count kept for the whole
/// process, by adding what the count has grown by since it was last
/// looked at.
pub(super) struct Mirrored {
    pub(super) counter: IntCounter,
    pub(super) seen: AtomicU64,
}

impl Mirrored {
    pub(super) fn new(counter: IntCounter) -> Self {
        Self {
            counter,
            seen: AtomicU64::new(0),
        }
    }

    pub(super) fn follow(&self, value: u64) {
        // The largest that was seen, not the last: two scrapes at once
        // read the count one after the other and may get here the other
        // way round, and with the smaller value put back the difference
        // was added a second time by the next.
        let seen = self.seen.fetch_max(value, Ordering::Relaxed);
        if value > seen {
            self.counter.inc_by(value - seen);
        }
    }
}

/// What a cache had for a request, as the `status` label of
/// `cache_responses`, in the order [`cache_class`] indexes them.
pub(super) const CACHE_LABELS: [&str; 7] = [
    "hit",
    "miss",
    "expired",
    "stale",
    "revalidated",
    "bypass",
    "uncacheable",
];

/// Index of a cache phase in [`CACHE_LABELS`]; `None` for a request no
/// cache was asked about, or one that never got as far as an answer.
#[inline]
pub(super) fn cache_class(phase: CachePhase) -> Option<usize> {
    Some(match phase {
        CachePhase::Hit => 0,
        CachePhase::Miss => 1,
        CachePhase::Expired => 2,
        CachePhase::Stale | CachePhase::StaleUpdating => 3,
        CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_) => 4,
        CachePhase::Bypass => 5,
        // Never asked, or not as far as an answer.
        CachePhase::Disabled(NoCacheReason::NeverEnabled)
        | CachePhase::Uninit
        | CachePhase::CacheKey => return None,
        // Asked, had nothing, and what the upstream answered with is not
        // kept: no `Cache-Control` that allows it, a status that is not
        // cached, a body over the limit. pingora switches the cache off
        // for the request then, and left out these were missing from the
        // total a hit ratio is taken of.
        CachePhase::Disabled(_) => 6,
    })
}

/// The counters of the exact status codes of one location, each found in
/// the vector when its code is first answered and kept. A location answers
/// with a handful of codes, so they are a short list that is gone through:
/// no hash of the labels and no lock per request.
#[derive(Default)]
pub(super) struct StatusSeries(ArcSwap<Vec<(u16, IntCounter)>>);

impl StatusSeries {
    #[inline]
    pub(super) fn inc(&self, code: u16, new: impl FnOnce() -> IntCounter) {
        let current = self.0.load();
        if let Some((_, counter)) =
            current.iter().find(|(known, _)| *known == code)
        {
            counter.inc();
            return;
        }
        drop(current);
        let created = new();
        self.0.rcu(|current| {
            let mut next = current.as_ref().clone();
            if !next.iter().any(|(known, _)| *known == code) {
                next.push((code, created.clone()));
            }
            next
        });
        created.inc();
    }
}

/// The per-request metrics of one `location` label value.
pub(super) struct LocationMetrics {
    pub(super) requests_total: IntCounter,
    pub(super) requests_current: IntGauge,
    pub(super) received: ShardedHistogram,
    pub(super) received_bytes: IntCounter,
    pub(super) response_time: ShardedHistogram,
    pub(super) sent: ShardedHistogram,
    pub(super) sent_bytes: IntCounter,
}

impl LocationMetrics {
    /// The children of `location`, resolved once.
    pub(super) fn new(p: &PrometheusVecs<'_>, location: &str) -> Self {
        let labels = [location];
        Self {
            requests_total: p.requests_total.with_label_values(&labels),
            requests_current: p.requests_current.with_label_values(&labels),
            received: ShardedHistogram::new(
                p.received.with_label_values(&labels),
            ),
            received_bytes: p.received_bytes.with_label_values(&labels),
            response_time: ShardedHistogram::new(
                p.response_time.with_label_values(&labels),
            ),
            sent: ShardedHistogram::new(p.sent.with_label_values(&labels)),
            sent_bytes: p.sent_bytes.with_label_values(&labels),
        }
    }

    pub(super) fn flush(&self) {
        self.received.flush();
        self.response_time.flush();
        self.sent.flush();
    }
}

/// The vectors [`LocationMetrics::new`] resolves its children from.
pub(super) struct PrometheusVecs<'a> {
    pub(super) requests_total: &'a IntCounterVec,
    pub(super) requests_current: &'a IntGaugeVec,
    pub(super) received: &'a HistogramVec,
    pub(super) received_bytes: &'a IntCounterVec,
    pub(super) response_time: &'a HistogramVec,
    pub(super) sent: &'a HistogramVec,
    pub(super) sent_bytes: &'a IntCounterVec,
}

/// Status classes of `http_responses_codes`, in the order [`code_class`]
/// indexes them.
pub(super) const CODE_LABELS: [&str; 6] =
    ["1xx", "2xx", "3xx", "4xx", "5xx", "unknown"];

/// The series of one location. Those every request touches are found when
/// the location is first seen; the others when they first have something
/// to count, so a series still appears only once it has a value.
pub(super) struct LocationSeries {
    pub(super) requests_total: IntCounter,
    pub(super) requests_current: IntGauge,
    pub(super) received: ShardedHistogram,
    pub(super) received_bytes: IntCounter,
    pub(super) response_time: ShardedHistogram,
    pub(super) sent: ShardedHistogram,
    pub(super) sent_bytes: OnceLock<IntCounter>,
    pub(super) codes: [OnceLock<IntCounter>; CODE_LABELS.len()],
    pub(super) status: StatusSeries,
    pub(super) cache: [OnceLock<IntCounter>; CACHE_LABELS.len()],
}

impl LocationSeries {
    pub(super) fn flush(&self) {
        self.received.flush();
        self.response_time.flush();
        self.sent.flush();
    }
}

/// The children of one `(location, upstream)` pair for `pingap_llm_tokens_total`.
#[derive(Default)]
pub(super) struct LlmTokenCounters {
    pub(super) prompt: OnceLock<IntCounter>,
    pub(super) completion: OnceLock<IntCounter>,
}

/// Per-location map of upstream LLM token counters.
#[derive(Default)]
pub(super) struct LlmLocationSeries {
    pub(super) by_upstream: ArcSwap<AHashMap<String, Arc<LlmTokenCounters>>>,
}

/// The series of one upstream, each found when it first has a value.
#[derive(Default)]
pub(super) struct UpstreamSeries {
    pub(super) connections: OnceLock<IntGauge>,
    pub(super) connections_current: OnceLock<IntGauge>,
    pub(super) tcp_connect_time: OnceLock<ShardedHistogram>,
    pub(super) tls_handshake_time: OnceLock<ShardedHistogram>,
    pub(super) reuses: OnceLock<IntCounter>,
    pub(super) processing_time: OnceLock<ShardedHistogram>,
    pub(super) response_time: OnceLock<ShardedHistogram>,
    pub(super) first_body_time: OnceLock<ShardedHistogram>,
    pub(super) errors: OnceLock<IntCounter>,
    pub(super) retries: OnceLock<IntCounter>,
}

impl UpstreamSeries {
    pub(super) fn flush(&self) {
        if let Some(h) = self.tcp_connect_time.get() {
            h.flush();
        }
        if let Some(h) = self.tls_handshake_time.get() {
            h.flush();
        }
        if let Some(h) = self.processing_time.get() {
            h.flush();
        }
        if let Some(h) = self.response_time.get() {
            h.flush();
        }
        if let Some(h) = self.first_body_time.get() {
            h.flush();
        }
    }
}

/// Runs `f` on the entry of `name` in a map of series; the entry is made
/// with `new` and added when there is none. Two threads that miss together
/// both make one; one of the two is kept, and both read back the canonical
/// winner entry so writes never land on a losing `Arc`.
///
/// The entry is used where it is, without taking a reference to it: that
/// would be a count every worker thread writes to, per request.
#[inline]
pub(super) fn with_series<T, R>(
    map: &ArcSwap<AHashMap<String, Arc<T>>>,
    name: &str,
    new: impl FnOnce() -> T,
    f: impl FnOnce(&T) -> R,
) -> R {
    let current = map.load();
    if let Some(found) = current.get(name) {
        return f(found);
    }
    drop(current);
    let created = Arc::new(new());
    map.rcu(|current| {
        let mut next = current.as_ref().clone();
        next.entry(name.to_string())
            .or_insert_with(|| created.clone());
        next
    });
    let updated = map.load();
    if let Some(winner) = updated.get(name) {
        return f(winner);
    }
    f(&created)
}

/// Index of a status code in [`CODE_LABELS`].
#[inline]
pub(super) fn code_class(code: u16) -> usize {
    match code {
        100..=199 => 0,
        200..=299 => 1,
        300..=399 => 2,
        400..=499 => 3,
        500..=599 => 4,
        _ => 5,
    }
}
