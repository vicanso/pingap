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

//! What the requests of the last fifteen minutes came to, kept in memory
//! for the dashboard of the admin: how many there were, how they were
//! answered, how long they took, and the same for each upstream. A
//! deployment without Prometheus sees its traffic that way, in any build.
//!
//! The time is cut into buckets of ten seconds, in a ring that each
//! bucket comes round in again fifteen minutes later and is then started
//! anew. A request is counted with a few atomic additions into the bucket
//! of the moment it ends. Counts that come in while a bucket is being
//! started anew can be lost: the figures are for a look, not an account.

use arc_swap::ArcSwap;
use pingap_core::Ctx;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};

/// The seconds of one bucket.
pub const TRAFFIC_INTERVAL: u64 = 10;
/// Ninety buckets of ten seconds: fifteen minutes.
const BUCKETS: u64 = 90;
/// Number of thread-sharded rings to avoid cache-line contention across workers.
const SHARDS: usize = 16;
/// The upper bounds of the latency histogram of a bucket, in
/// milliseconds. The last bucket of it takes everything above.
const LATENCY_BOUNDS: [u64; 11] =
    [5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000];

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static SHARD_INDEX: usize =
        NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (SHARDS - 1);
}

#[inline]
fn current_shard() -> usize {
    SHARD_INDEX.with(|idx| *idx)
}

/// The requests of ten seconds, as the client saw them.
/// Aligned to 128 bytes so shards never share an x86_64 or Apple Silicon cache line.
#[repr(align(128))]
#[derive(Default)]
struct Bucket {
    /// The ten seconds counted here: the time divided by the interval.
    epoch: AtomicU64,
    requests: AtomicU64,
    /// By the class of the status the client was sent: 2xx, 3xx, 4xx and
    /// 5xx. A request without one (the client went away) is in none.
    status: [AtomicU64; 4],
    /// The requests the latency is of: not an upgraded connection, whose
    /// time is that of the tunnel, minutes or hours.
    latency_count: AtomicU64,
    latency_sum: AtomicU64,
    latency_max: AtomicU64,
    latency_histogram: [AtomicU64; LATENCY_BOUNDS.len() + 1],
    llm_prompt_tokens: AtomicU64,
    llm_completion_tokens: AtomicU64,
}

impl Bucket {
    fn reset(&self) {
        let counters = [
            &self.requests,
            &self.latency_count,
            &self.latency_sum,
            &self.latency_max,
            &self.llm_prompt_tokens,
            &self.llm_completion_tokens,
        ]
        .into_iter()
        .chain(self.status.iter())
        .chain(self.latency_histogram.iter());
        for counter in counters {
            counter.store(0, Ordering::Relaxed);
        }
    }
}

/// The requests of ten seconds that went to one upstream.
#[repr(align(128))]
#[derive(Default)]
struct UpstreamBucket {
    epoch: AtomicU64,
    requests: AtomicU64,
    /// Answered with a 5xx, or not at all: no connection, a timeout.
    errors: AtomicU64,
    /// The requests that got a response header, which the latency is of.
    latency_count: AtomicU64,
    latency_sum: AtomicU64,
    latency_max: AtomicU64,
    llm_prompt_tokens: AtomicU64,
    llm_completion_tokens: AtomicU64,
}

impl UpstreamBucket {
    fn reset(&self) {
        for counter in [
            &self.requests,
            &self.errors,
            &self.latency_count,
            &self.latency_sum,
            &self.latency_max,
            &self.llm_prompt_tokens,
            &self.llm_completion_tokens,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }
}

/// Something with an epoch that is started anew when it comes round.
trait Epoch {
    fn epoch(&self) -> &AtomicU64;
    fn reset(&self);
}

impl Epoch for Bucket {
    fn epoch(&self) -> &AtomicU64 {
        &self.epoch
    }
    fn reset(&self) {
        Bucket::reset(self)
    }
}

impl Epoch for UpstreamBucket {
    fn epoch(&self) -> &AtomicU64 {
        &self.epoch
    }
    fn reset(&self) {
        UpstreamBucket::reset(self)
    }
}

/// The ring of the buckets of one kind.
struct Ring<T> {
    buckets: Box<[T]>,
}

impl<T: Default + Epoch> Ring<T> {
    fn new() -> Self {
        Self {
            buckets: (0..BUCKETS).map(|_| T::default()).collect(),
        }
    }

    /// The bucket of `epoch` to count into, started anew when it was
    /// another's.
    fn current(&self, epoch: u64) -> &T {
        let bucket = &self.buckets[(epoch % BUCKETS) as usize];
        let seen = bucket.epoch().load(Ordering::Acquire);
        if seen != epoch
            && bucket
                .epoch()
                .compare_exchange(
                    seen,
                    epoch,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            bucket.reset();
        }
        bucket
    }

    /// The bucket of `epoch` to read, if it still holds that one.
    fn get(&self, epoch: u64) -> Option<&T> {
        let bucket = &self.buckets[(epoch % BUCKETS) as usize];
        (bucket.epoch().load(Ordering::Acquire) == epoch).then_some(bucket)
    }
}

struct UpstreamRing {
    shards: Box<[Ring<UpstreamBucket>]>,
    /// The epoch of the last request: an upstream with none in the window
    /// (one taken out of the configuration) is let go.
    last: AtomicU64,
}

impl UpstreamRing {
    fn new(epoch: u64) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Ring::new()).collect(),
            // Of now: not let go by a snapshot before it counts.
            last: AtomicU64::new(epoch),
        }
    }
}

struct Traffic {
    shards: Box<[Ring<Bucket>]>,
    /// By name. Written when a name is seen first, which is rare, and read
    /// by every request without a lock.
    upstreams: ArcSwap<HashMap<Arc<str>, Arc<UpstreamRing>>>,
}

static TRAFFIC: LazyLock<Traffic> = LazyLock::new(Traffic::new);

#[derive(Default)]
struct AggregatedBucket {
    requests: u64,
    status: [u64; 4],
    latency_count: u64,
    latency_sum: u64,
    latency_max: u64,
    histogram: [u64; LATENCY_BOUNDS.len() + 1],
    llm_prompt_tokens: u64,
    llm_completion_tokens: u64,
}

#[derive(Default)]
struct AggregatedUpstreamBucket {
    requests: u64,
    errors: u64,
    latency_count: u64,
    latency_sum: u64,
    latency_max: u64,
    llm_prompt_tokens: u64,
    llm_completion_tokens: u64,
}

fn record_bucket(bucket: &Bucket, request: &Request) {
    bucket.requests.fetch_add(1, Ordering::Relaxed);
    if request.llm_prompt_tokens > 0 {
        bucket
            .llm_prompt_tokens
            .fetch_add(request.llm_prompt_tokens, Ordering::Relaxed);
    }
    if request.llm_completion_tokens > 0 {
        bucket
            .llm_completion_tokens
            .fetch_add(request.llm_completion_tokens, Ordering::Relaxed);
    }
    if let Some(class) = request
        .status
        .and_then(|status| (200..600).contains(&status).then_some(status))
        .map(|status| usize::from(status / 100 - 2))
    {
        bucket.status[class].fetch_add(1, Ordering::Relaxed);
    }
    if let Some(latency) = request.latency {
        bucket.latency_count.fetch_add(1, Ordering::Relaxed);
        bucket.latency_sum.fetch_add(latency, Ordering::Relaxed);
        bucket.latency_max.fetch_max(latency, Ordering::Relaxed);
        let slot = LATENCY_BOUNDS
            .iter()
            .position(|bound| latency <= *bound)
            .unwrap_or(LATENCY_BOUNDS.len());
        bucket.latency_histogram[slot].fetch_add(1, Ordering::Relaxed);
    }
}

fn record_upstream_bucket(
    bucket: &UpstreamBucket,
    error: bool,
    latency: Option<u64>,
    prompt_tokens: u64,
    completion_tokens: u64,
) {
    bucket.requests.fetch_add(1, Ordering::Relaxed);
    if error {
        bucket.errors.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(latency) = latency {
        bucket.latency_count.fetch_add(1, Ordering::Relaxed);
        bucket.latency_sum.fetch_add(latency, Ordering::Relaxed);
        bucket.latency_max.fetch_max(latency, Ordering::Relaxed);
    }
    if prompt_tokens > 0 {
        bucket
            .llm_prompt_tokens
            .fetch_add(prompt_tokens, Ordering::Relaxed);
    }
    if completion_tokens > 0 {
        bucket
            .llm_completion_tokens
            .fetch_add(completion_tokens, Ordering::Relaxed);
    }
}

fn aggregate_epoch(
    shards: &[Ring<Bucket>],
    epoch: u64,
) -> Option<AggregatedBucket> {
    let mut agg = AggregatedBucket::default();
    let mut seen = false;
    let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
    for ring in shards {
        let Some(bucket) = ring.get(epoch) else {
            continue;
        };
        seen = true;
        agg.requests += load(&bucket.requests);
        for (dst, src) in agg.status.iter_mut().zip(&bucket.status) {
            *dst += load(src);
        }
        agg.latency_count += load(&bucket.latency_count);
        agg.latency_sum += load(&bucket.latency_sum);
        agg.latency_max = agg.latency_max.max(load(&bucket.latency_max));
        for (dst, src) in
            agg.histogram.iter_mut().zip(&bucket.latency_histogram)
        {
            *dst += load(src);
        }
        agg.llm_prompt_tokens += load(&bucket.llm_prompt_tokens);
        agg.llm_completion_tokens += load(&bucket.llm_completion_tokens);
    }
    seen.then_some(agg)
}

fn aggregate_upstream_epoch(
    shards: &[Ring<UpstreamBucket>],
    epoch: u64,
) -> AggregatedUpstreamBucket {
    let mut agg = AggregatedUpstreamBucket::default();
    let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
    for ring in shards {
        let Some(bucket) = ring.get(epoch) else {
            continue;
        };
        agg.requests += load(&bucket.requests);
        agg.errors += load(&bucket.errors);
        agg.latency_count += load(&bucket.latency_count);
        agg.latency_sum += load(&bucket.latency_sum);
        agg.latency_max = agg.latency_max.max(load(&bucket.latency_max));
        agg.llm_prompt_tokens += load(&bucket.llm_prompt_tokens);
        agg.llm_completion_tokens += load(&bucket.llm_completion_tokens);
    }
    agg
}

impl Traffic {
    fn new() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Ring::new()).collect(),
            upstreams: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    /// Runs `f` with the ring of the upstream `name`, which is made for
    /// its first request. Read without taking a reference of the ring:
    /// every request to an upstream comes here.
    fn with_upstream(
        &self,
        name: &Arc<str>,
        epoch: u64,
        f: impl FnOnce(&UpstreamRing),
    ) {
        if let Some(ring) = self.upstreams.load().get(name) {
            f(ring);
            return;
        }
        self.upstreams.rcu(|upstreams| {
            let mut upstreams = HashMap::clone(upstreams);
            upstreams
                .entry(name.clone())
                .or_insert_with(|| Arc::new(UpstreamRing::new(epoch)));
            upstreams
        });
        if let Some(ring) = self.upstreams.load().get(name) {
            f(ring);
        }
    }

    fn record(&self, now: u64, request: &Request) {
        let epoch = now / TRAFFIC_INTERVAL;
        let shard = current_shard();
        record_bucket(self.shards[shard].current(epoch), request);

        if let Some(name) = &request.fallback_from {
            self.with_upstream(name, epoch, |ring| {
                if ring.last.load(Ordering::Relaxed) != epoch {
                    ring.last.store(epoch, Ordering::Relaxed);
                }
                record_upstream_bucket(
                    ring.shards[shard].current(epoch),
                    true,
                    None,
                    0,
                    0,
                );
            });
        }
        let Some((name, upstream)) = &request.upstream else {
            return;
        };
        self.with_upstream(name, epoch, |ring| {
            if ring.last.load(Ordering::Relaxed) != epoch {
                ring.last.store(epoch, Ordering::Relaxed);
            }
            record_upstream_bucket(
                ring.shards[shard].current(epoch),
                upstream.error,
                upstream.latency,
                request.llm_prompt_tokens,
                request.llm_completion_tokens,
            );
        });
    }

    fn snapshot(&self, now: u64) -> TrafficSnapshot {
        self.snapshot_with(
            now,
            super::stream_metrics_snapshot(),
            pingap_cache::memory_cache_evictions(),
        )
    }

    fn snapshot_with(
        &self,
        now: u64,
        stream_snap: super::StreamMetricsSnapshot,
        cache_memory_evictions: u64,
    ) -> TrafficSnapshot {
        let last = now / TRAFFIC_INTERVAL;
        // Fewer buckets on a clock that has not yet run fifteen minutes
        // from its start: a board without a clock that boots in 1970.
        let first = (last + 1).saturating_sub(BUCKETS);
        let mut snapshot = TrafficSnapshot {
            interval: TRAFFIC_INTERVAL,
            streams: summarize_streams(stream_snap),
            cache_memory_evictions,
            ..Default::default()
        };
        for epoch in first..=last {
            snapshot.time.push(epoch * TRAFFIC_INTERVAL);
            let Some(agg) = aggregate_epoch(&self.shards, epoch) else {
                snapshot.push_empty();
                continue;
            };
            snapshot.requests.push(agg.requests);
            snapshot.status_2xx.push(agg.status[0]);
            snapshot.status_3xx.push(agg.status[1]);
            snapshot.status_4xx.push(agg.status[2]);
            snapshot.status_5xx.push(agg.status[3]);
            snapshot.latency_count.push(agg.latency_count);
            snapshot
                .latency_avg
                .push(average(agg.latency_sum, agg.latency_count));
            snapshot.latency_max.push(agg.latency_max);
            snapshot.latency_p95.push(percentile(
                &agg.histogram,
                95,
                agg.latency_max,
            ));
            snapshot.llm_prompt_tokens.push(agg.llm_prompt_tokens);
            snapshot
                .llm_completion_tokens
                .push(agg.llm_completion_tokens);
        }

        // Let go of the upstreams that had no request in the window.
        let stale = |ring: &Arc<UpstreamRing>| {
            ring.last.load(Ordering::Relaxed) < first
        };
        if self.upstreams.load().values().any(stale) {
            self.upstreams.rcu(|upstreams| {
                let mut upstreams = HashMap::clone(upstreams);
                upstreams.retain(|_, ring| !stale(ring));
                upstreams
            });
        }
        for (name, ring) in self.upstreams.load().iter() {
            let mut traffic = UpstreamTraffic::default();
            for epoch in first..=last {
                let agg = aggregate_upstream_epoch(&ring.shards, epoch);
                traffic.requests.push(agg.requests);
                traffic.errors.push(agg.errors);
                traffic.latency_count.push(agg.latency_count);
                traffic
                    .latency_avg
                    .push(average(agg.latency_sum, agg.latency_count));
                traffic.latency_max.push(agg.latency_max);
                traffic.llm_prompt_tokens.push(agg.llm_prompt_tokens);
                traffic
                    .llm_completion_tokens
                    .push(agg.llm_completion_tokens);
            }
            snapshot.upstreams.insert(name.to_string(), traffic);
        }
        snapshot
    }
}

fn average(sum: u64, count: u64) -> u64 {
    sum.checked_div(count).unwrap_or_default()
}

/// The upper bound of the histogram bucket the `percent`th percentile
/// falls in, `max` for the last one, which has no bound: an estimate that
/// is never below the truth.
fn percentile(histogram: &[u64], percent: u64, max: u64) -> u64 {
    let total: u64 = histogram.iter().sum();
    if total == 0 {
        return 0;
    }
    // The rank of the request the percentile is, counted from one.
    let rank = (total * percent).div_ceil(100);
    let mut seen = 0;
    for (index, count) in histogram.iter().enumerate() {
        seen += count;
        if seen >= rank {
            return LATENCY_BOUNDS
                .get(index)
                .map_or(max, |bound| (*bound).min(max));
        }
    }
    max
}

/// What one request comes to.
struct Request {
    /// The status the client was sent.
    status: Option<u16>,
    /// From its arrival to the end, in milliseconds. None for an upgraded
    /// connection (a WebSocket), which ends when the tunnel closes.
    latency: Option<u64>,
    upstream: Option<(Arc<str>, UpstreamRequest)>,
    /// The upstream that could not take the request and left it to the
    /// fallback: an error of that one as well.
    fallback_from: Option<Arc<str>>,
    llm_prompt_tokens: u64,
    llm_completion_tokens: u64,
}

struct UpstreamRequest {
    error: bool,
    /// The wait for the response header, in milliseconds.
    latency: Option<u64>,
}

impl Request {
    fn of(ctx: &Ctx, error: Option<&pingora::Error>) -> Self {
        // A client that went away before the upstream answered is no
        // failure of the upstream.
        let client_gone = error.is_some_and(|error| {
            matches!(error.esource(), pingora::ErrorSource::Downstream)
        });
        // A request on its way to an upstream: also one that found no
        // backend there, which is an error of that upstream. One answered
        // by a plugin or from the cache is not.
        let upstream = (ctx.state.proxying && !ctx.upstream.name.is_empty())
            .then(|| {
                (
                    ctx.upstream.name.clone(),
                    UpstreamRequest {
                        error: ctx
                            .upstream
                            .status
                            .map_or(!client_gone, |status| {
                                status.is_server_error()
                            }),
                        latency: ctx
                            .get_upstream_processing_time()
                            .map(u64::from),
                    },
                )
            });
        let status = ctx.state.status.map(|status| status.as_u16());
        let usage = ctx.features.as_ref().and_then(|f| f.llm_usage);
        Self {
            status,
            latency: (status != Some(101))
                .then(|| ctx.timing.elapsed().as_millis() as u64),
            upstream,
            fallback_from: ctx
                .upstream
                .fallback_from
                .clone()
                .filter(|_| ctx.state.proxying),
            llm_prompt_tokens: usage.and_then(|u| u.prompt_tokens).unwrap_or(0),
            llm_completion_tokens: usage
                .and_then(|u| u.completion_tokens)
                .unwrap_or(0),
        }
    }
}

/// Counts the request of `ctx`, once it has ended with `error` or none,
/// for the dashboard.
pub fn record_traffic(ctx: &Ctx, error: Option<&pingora::Error>) {
    TRAFFIC.record(pingap_core::now_sec(), &Request::of(ctx, error));
}

fn summarize_streams(
    stream_snap: super::StreamMetricsSnapshot,
) -> BTreeMap<String, StreamTrafficSummary> {
    let mut streams: BTreeMap<String, StreamTrafficSummary> = BTreeMap::new();
    for (name, active) in stream_snap.active {
        streams.entry(name).or_default().active_connections = active;
    }
    for ((name, _, _), count) in stream_snap.connections {
        streams.entry(name).or_default().connections_total += count;
    }
    for ((name, direction), bytes) in stream_snap.bytes {
        let entry = streams.entry(name).or_default();
        match direction {
            "tx" => entry.tx_bytes += bytes,
            "rx" => entry.rx_bytes += bytes,
            _ => {},
        }
    }
    streams
}

/// Aggregated Layer 4 stream connection and byte counts for one stream listener.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct StreamTrafficSummary {
    pub active_connections: i64,
    pub connections_total: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// What the requests of the last fifteen minutes came to, by bucket of
/// [`TRAFFIC_INTERVAL`] seconds, the oldest first; the last bucket is the
/// one under way. Each list has one value for each bucket.
#[derive(Debug, Default, Serialize)]
pub struct TrafficSnapshot {
    pub interval: u64,
    /// The start of each bucket, in seconds since the epoch.
    pub time: Vec<u64>,
    pub requests: Vec<u64>,
    pub status_2xx: Vec<u64>,
    pub status_3xx: Vec<u64>,
    pub status_4xx: Vec<u64>,
    pub status_5xx: Vec<u64>,
    /// The requests the latencies are of: not the upgraded connections.
    pub latency_count: Vec<u64>,
    /// In milliseconds, as are the other latencies; 0 for a bucket
    /// without requests.
    pub latency_avg: Vec<u64>,
    /// An estimate that is never below the truth: the upper bound of the
    /// part of the histogram it falls in.
    pub latency_p95: Vec<u64>,
    pub latency_max: Vec<u64>,
    /// Prompt/input LLM tokens recorded in each bucket.
    pub llm_prompt_tokens: Vec<u64>,
    /// Completion/output LLM tokens recorded in each bucket.
    pub llm_completion_tokens: Vec<u64>,
    /// The upstreams that had requests in the window, by name.
    pub upstreams: BTreeMap<String, UpstreamTraffic>,
    /// Aggregated Layer 4 stream metrics, by stream name.
    pub streams: BTreeMap<String, StreamTrafficSummary>,
    /// Objects evicted from the memory cache to stay within its size.
    pub cache_memory_evictions: u64,
}

impl TrafficSnapshot {
    fn push_empty(&mut self) {
        for values in [
            &mut self.requests,
            &mut self.status_2xx,
            &mut self.status_3xx,
            &mut self.status_4xx,
            &mut self.status_5xx,
            &mut self.latency_count,
            &mut self.latency_avg,
            &mut self.latency_p95,
            &mut self.latency_max,
            &mut self.llm_prompt_tokens,
            &mut self.llm_completion_tokens,
        ] {
            values.push(0);
        }
    }
}

/// The requests of one upstream, by the buckets of [`TrafficSnapshot`].
#[derive(Debug, Default, Serialize)]
pub struct UpstreamTraffic {
    pub requests: Vec<u64>,
    /// Answered with a 5xx, or not at all.
    pub errors: Vec<u64>,
    /// The requests that got a response header, which the latencies are
    /// of.
    pub latency_count: Vec<u64>,
    /// The wait for the response header, in milliseconds.
    pub latency_avg: Vec<u64>,
    pub latency_max: Vec<u64>,
    /// Prompt/input LLM tokens routed to this upstream per bucket.
    pub llm_prompt_tokens: Vec<u64>,
    /// Completion/output LLM tokens routed to this upstream per bucket.
    pub llm_completion_tokens: Vec<u64>,
}

/// What the requests of the last fifteen minutes came to: see
/// [`TrafficSnapshot`].
pub fn traffic_snapshot() -> TrafficSnapshot {
    TRAFFIC.snapshot(pingap_core::now_sec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn request(status: u16, latency: u64) -> Request {
        Request {
            status: Some(status),
            latency: Some(latency),
            upstream: None,
            fallback_from: None,
            llm_prompt_tokens: 0,
            llm_completion_tokens: 0,
        }
    }

    fn to_upstream(name: &str, error: bool, latency: Option<u64>) -> Request {
        Request {
            status: Some(if error { 502 } else { 200 }),
            latency,
            upstream: Some((name.into(), UpstreamRequest { error, latency })),
            fallback_from: None,
            llm_prompt_tokens: 0,
            llm_completion_tokens: 0,
        }
    }

    #[test]
    fn test_traffic_buckets() {
        let traffic = Traffic::new();
        // ten seconds a bucket: 1000 and 1009 are one, 1010 the next
        let now = 1_000_000;
        traffic.record(now, &request(200, 20));
        traffic.record(now + 9, &request(404, 40));
        traffic.record(now + 9, &request(503, 3_000));
        traffic.record(now + 10, &request(301, 1));
        // a client that went away
        traffic.record(
            now + 10,
            &Request {
                status: None,
                latency: Some(7),
                upstream: None,
                fallback_from: None,
                llm_prompt_tokens: 0,
                llm_completion_tokens: 0,
            },
        );
        // a WebSocket of an hour: counted, its time not
        traffic.record(
            now + 10,
            &Request {
                status: Some(101),
                latency: None,
                upstream: None,
                fallback_from: None,
                llm_prompt_tokens: 0,
                llm_completion_tokens: 0,
            },
        );

        let snapshot = traffic.snapshot(now + 10);
        assert_eq!(10, snapshot.interval);
        assert_eq!(90, snapshot.time.len());
        assert_eq!(now + 10, *snapshot.time.last().unwrap());
        assert_eq!(now, snapshot.time[88]);
        let last_two = |values: &Vec<u64>| values[88..].to_vec();
        assert_eq!(vec![3, 3], last_two(&snapshot.requests));
        assert_eq!(vec![3, 2], last_two(&snapshot.latency_count));
        assert_eq!(vec![1, 0], last_two(&snapshot.status_2xx));
        assert_eq!(vec![0, 1], last_two(&snapshot.status_3xx));
        assert_eq!(vec![1, 0], last_two(&snapshot.status_4xx));
        assert_eq!(vec![1, 0], last_two(&snapshot.status_5xx));
        assert_eq!(vec![1020, 4], last_two(&snapshot.latency_avg));
        assert_eq!(vec![3000, 7], last_two(&snapshot.latency_max));
        // the third of three: in the part up to 5000, held to the max
        assert_eq!(vec![3000, 7], last_two(&snapshot.latency_p95));
        // nothing before
        assert_eq!(0, snapshot.requests[..88].iter().sum::<u64>());

        // Fifteen minutes on, the bucket of `now` is another's: started
        // anew, and not read as that one any more. The one of `now + 10`
        // is the oldest of the window.
        let later = now + 900;
        traffic.record(later, &request(200, 5));
        let snapshot = traffic.snapshot(later);
        assert_eq!(vec![0, 1], last_two(&snapshot.requests));
        assert_eq!(3, snapshot.requests[0]);
        assert_eq!(4, snapshot.requests.iter().sum::<u64>());

        // A clock that has not run fifteen minutes: the buckets there are.
        let snapshot = Traffic::new().snapshot(25);
        assert_eq!(vec![0, 10, 20], snapshot.time);
        assert_eq!(3, snapshot.latency_p95.len());
    }

    #[test]
    fn test_traffic_upstreams() {
        let traffic = Traffic::new();
        let now = 2_000_000;
        traffic.record(now, &to_upstream("api", false, Some(30)));
        traffic.record(now, &to_upstream("api", true, None));
        traffic.record(now, &to_upstream("standby", false, Some(10)));
        // a request no upstream had a part in
        traffic.record(now, &request(200, 1));
        // one `down` could not take, which went to `standby`: an error of
        // `down` as well
        let mut rescued = to_upstream("standby", false, Some(10));
        rescued.fallback_from = Some("down".into());
        traffic.record(now, &rescued);
        let snapshot = traffic.snapshot(now);
        assert_eq!(5, *snapshot.requests.last().unwrap());
        assert_eq!(
            vec!["api", "down", "standby"],
            snapshot.upstreams.keys().collect::<Vec<_>>()
        );
        let down = &snapshot.upstreams["down"];
        assert_eq!(1, *down.requests.last().unwrap());
        assert_eq!(1, *down.errors.last().unwrap());
        assert_eq!(0, *down.latency_count.last().unwrap());
        assert_eq!(2, *snapshot.upstreams["standby"].requests.last().unwrap());
        let api = &snapshot.upstreams["api"];
        assert_eq!(90, api.requests.len());
        assert_eq!(2, *api.requests.last().unwrap());
        assert_eq!(1, *api.errors.last().unwrap());
        // the latency of the request that had one, not over both
        assert_eq!(1, *api.latency_count.last().unwrap());
        assert_eq!(30, *api.latency_avg.last().unwrap());
        assert_eq!(30, *api.latency_max.last().unwrap());

        // An upstream with no request in the window is let go.
        let later = now + 900;
        traffic.record(later, &to_upstream("api", false, Some(1)));
        let snapshot = traffic.snapshot(later);
        assert_eq!(vec!["api"], snapshot.upstreams.keys().collect::<Vec<_>>());
        assert_eq!(1, traffic.upstreams.load().len());
    }

    #[test]
    fn test_request_of_ctx() {
        let mut ctx = Ctx::default();
        ctx.state.status = Some(pingora::http::StatusCode::OK);
        let request = Request::of(&ctx, None);
        assert_eq!(Some(200), request.status);
        // answered without an upstream
        assert_eq!(true, request.upstream.is_none());
        ctx.upstream.name = "api".into();
        assert_eq!(true, Request::of(&ctx, None).upstream.is_none());
        // on its way to one that had no backend for it: an error of it
        ctx.state.proxying = true;
        let (name, upstream) = Request::of(&ctx, None).upstream.unwrap();
        assert_eq!("api", &*name);
        assert_eq!(true, upstream.error);
        assert_eq!(None, upstream.latency);
        // unless the client went away before it answered
        let gone = pingora::Error::new(pingora::ErrorType::ConnectionClosed)
            .into_down();
        assert_eq!(
            false,
            Request::of(&ctx, Some(&gone)).upstream.unwrap().1.error
        );
        let failed = pingora::Error::new_up(pingora::ErrorType::ConnectRefused);
        assert_eq!(
            true,
            Request::of(&ctx, Some(&failed)).upstream.unwrap().1.error
        );
        ctx.upstream.status = Some(pingora::http::StatusCode::NO_CONTENT);
        assert_eq!(false, Request::of(&ctx, None).upstream.unwrap().1.error);
        // an upgraded connection: no latency
        ctx.state.status = Some(pingora::http::StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(None, Request::of(&ctx, None).latency);
    }

    #[test]
    fn test_percentile() {
        let mut histogram = vec![0; LATENCY_BOUNDS.len() + 1];
        assert_eq!(0, percentile(&histogram, 95, 0));
        // 95 of 100 within 10ms, the rest up to 100ms
        histogram[1] = 95;
        histogram[4] = 5;
        assert_eq!(10, percentile(&histogram, 95, 80));
        histogram[1] = 94;
        histogram[4] = 6;
        assert_eq!(80, percentile(&histogram, 95, 80));
        // above the last bound: the max
        let mut histogram = vec![0; LATENCY_BOUNDS.len() + 1];
        histogram[LATENCY_BOUNDS.len()] = 1;
        assert_eq!(42_000, percentile(&histogram, 95, 42_000));
    }

    #[test]
    fn test_traffic_concurrent_shards() {
        let traffic = Arc::new(Traffic::new());
        let now = 3_000_000;
        let threads = 8usize;
        let per_thread = 50usize;
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let traffic = traffic.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..per_thread {
                    let is_err = (tid + i).is_multiple_of(10);
                    let latency = if is_err { 25 } else { 5 };
                    traffic.record(
                        now,
                        &Request {
                            status: Some(if is_err { 502 } else { 200 }),
                            latency: Some(latency),
                            upstream: Some((
                                "api".into(),
                                UpstreamRequest {
                                    error: is_err,
                                    latency: Some(latency),
                                },
                            )),
                            fallback_from: None,
                            llm_prompt_tokens: 0,
                            llm_completion_tokens: 0,
                        },
                    );
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let snapshot = traffic.snapshot(now);
        let total = (threads * per_thread) as u64;
        assert_eq!(total, *snapshot.requests.last().unwrap());
        let errs = (0..threads)
            .flat_map(|tid| {
                (0..per_thread).map(move |i| (tid + i).is_multiple_of(10))
            })
            .filter(|err| *err)
            .count() as u64;
        assert_eq!(total - errs, *snapshot.status_2xx.last().unwrap());
        assert_eq!(errs, *snapshot.status_5xx.last().unwrap());
        assert_eq!(25, *snapshot.latency_max.last().unwrap());
        let expected_sum = errs * 25 + (total - errs) * 5;
        assert_eq!(expected_sum / total, *snapshot.latency_avg.last().unwrap());
        assert_eq!(25, *snapshot.latency_p95.last().unwrap());

        let api = &snapshot.upstreams["api"];
        assert_eq!(total, *api.requests.last().unwrap());
        assert_eq!(errs, *api.errors.last().unwrap());
        assert_eq!(25, *api.latency_max.last().unwrap());
    }

    #[test]
    fn test_traffic_snapshot_includes_streams_and_cache_evictions() {
        let traffic = Traffic::new();
        let stream_snap = super::super::StreamMetricsSnapshot {
            active: vec![("tls_mux".to_string(), 3), ("idle".to_string(), 0)],
            connections: vec![
                (
                    (
                        "tls_mux".to_string(),
                        "up_a".to_string(),
                        "ok".to_string(),
                    ),
                    4,
                ),
                (
                    (
                        "tls_mux".to_string(),
                        "up_b".to_string(),
                        "err".to_string(),
                    ),
                    2,
                ),
            ],
            bytes: vec![
                (("tls_mux".to_string(), "tx"), 1024),
                (("tls_mux".to_string(), "rx"), 2048),
            ],
            ..Default::default()
        };
        let snapshot = traffic.snapshot_with(1_000_000, stream_snap, 42);
        assert_eq!(42, snapshot.cache_memory_evictions);
        assert_eq!(
            Some(&StreamTrafficSummary {
                active_connections: 3,
                connections_total: 6,
                tx_bytes: 1024,
                rx_bytes: 2048,
            }),
            snapshot.streams.get("tls_mux")
        );
        assert_eq!(
            Some(&StreamTrafficSummary {
                active_connections: 0,
                connections_total: 0,
                tx_bytes: 0,
                rx_bytes: 0,
            }),
            snapshot.streams.get("idle")
        );

        let stream_name = format!("traffic-stream-{}", std::process::id());
        super::super::stream_connection_open(&stream_name);
        super::super::stream_connection_close(
            &stream_name,
            "up",
            "ok",
            100,
            200,
        );
        let live = traffic_snapshot();
        assert_eq!(
            Some(&StreamTrafficSummary {
                active_connections: 0,
                connections_total: 1,
                tx_bytes: 100,
                rx_bytes: 200,
            }),
            live.streams.get(&stream_name)
        );
        assert_eq!(
            pingap_cache::memory_cache_evictions(),
            live.cache_memory_evictions
        );
    }

    #[test]
    fn test_average_percentile_empty_and_fallback_from_recording() {
        assert_eq!(0, average(0, 0));
        assert_eq!(0, average(5, 0));
        assert_eq!(3, average(10, 3));
        assert_eq!(0, percentile(&[], 95, 100));

        let mut ctx = Ctx::default();
        ctx.upstream.name = "primary-up".into();
        ctx.upstream.fallback_from = Some("backup-src".into());
        ctx.state.status = Some(pingora::http::StatusCode::OK);
        // fallback_from is ignored unless proxying is true.
        assert_eq!(true, Request::of(&ctx, None).fallback_from.is_none());

        ctx.state.proxying = true;
        ctx.upstream.status = Some(pingora::http::StatusCode::OK);
        let req = Request::of(&ctx, None);
        assert_eq!(Some("backup-src"), req.fallback_from.as_deref());

        let before = traffic_snapshot().requests.iter().copied().sum::<u64>();
        record_traffic(&ctx, None);
        let after = traffic_snapshot().requests.iter().copied().sum::<u64>();
        assert_eq!(true, after > before);
    }

    #[test]
    fn test_traffic_records_llm_tokens() {
        let traffic = Traffic::new();
        let now = 4_000_000;
        let mut ctx = Ctx::default();
        ctx.state.proxying = true;
        ctx.state.status = Some(pingora::http::StatusCode::OK);
        ctx.upstream.name = "openai".into();
        ctx.upstream.status = Some(pingora::http::StatusCode::OK);
        ctx.features.get_or_insert_default().llm_usage =
            Some(pingap_core::LlmTokenUsage {
                prompt_tokens: Some(120),
                completion_tokens: Some(30),
                total_tokens: Some(150),
            });

        let req1 = Request::of(&ctx, None);
        traffic.record(now, &req1);

        let mut ctx2 = Ctx::default();
        ctx2.state.proxying = true;
        ctx2.state.status = Some(pingora::http::StatusCode::OK);
        ctx2.upstream.name = "openai".into();
        ctx2.upstream.fallback_from = Some("openai_primary".into());
        ctx2.upstream.status = Some(pingora::http::StatusCode::OK);
        ctx2.features.get_or_insert_default().llm_usage =
            Some(pingap_core::LlmTokenUsage {
                prompt_tokens: Some(40),
                completion_tokens: Some(10),
                total_tokens: Some(50),
            });
        traffic.record(now, &Request::of(&ctx2, None));

        let snap = traffic.snapshot(now);
        assert_eq!(Some(&160), snap.llm_prompt_tokens.last());
        assert_eq!(Some(&40), snap.llm_completion_tokens.last());

        let openai = &snap.upstreams["openai"];
        assert_eq!(Some(&160), openai.llm_prompt_tokens.last());
        assert_eq!(Some(&40), openai.llm_completion_tokens.last());

        // Fallback source upstream records error count, not winning LLM tokens.
        let primary = &snap.upstreams["openai_primary"];
        assert_eq!(Some(&0), primary.llm_prompt_tokens.last());
        assert_eq!(Some(&0), primary.llm_completion_tokens.last());

        // Bucket reset after 15 minutes clears stale token counts.
        let later = now + 900;
        traffic.record(later, &request(200, 1));
        let snap_later = traffic.snapshot(later);
        assert_eq!(Some(&0), snap_later.llm_prompt_tokens.last());
        assert_eq!(Some(&0), snap_later.llm_completion_tokens.last());
    }
}
