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

use super::collectors::EntityCollector;
use super::ring::{EntityHotShard, GlobalHotShard};
use super::types::{
    LATENCY_BOUNDS, SEVEN_DAYS_SECS, average, is_reserved_host_key, percentile,
};
use super::*;
use crate::top_n::{MAX_TOP_N_ITEMS, TopTrafficItem, TrafficRequestMeta};
use pretty_assertions::assert_eq;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

fn request(status: u16, latency: u64) -> Request<'static> {
    Request {
        status: Some(status),
        latency: Some(latency),
        host: Some("app.example.com"),
        location: "web",
        is_error: status >= 500,
        ..Default::default()
    }
}

fn to_upstream(name: &str, error: bool, latency: Option<u64>) -> Request<'_> {
    Request {
        status: Some(if error { 502 } else { 200 }),
        latency,
        host: Some("api.example.com"),
        location: "api_loc",
        upstream: Some((name, UpstreamRequest { error, latency })),
        is_error: error,
        ..Default::default()
    }
}

#[test]
fn test_traffic_window_parse_and_specs() {
    assert_eq!(
        Some(TrafficWindow::FifteenMinutes),
        TrafficWindow::parse(None)
    );
    assert_eq!(
        Some(TrafficWindow::FifteenMinutes),
        TrafficWindow::parse(Some(""))
    );
    assert_eq!(
        Some(TrafficWindow::FifteenMinutes),
        TrafficWindow::parse(Some("15m"))
    );
    assert_eq!(
        Some(TrafficWindow::OneHour),
        TrafficWindow::parse(Some(" 1h "))
    );
    assert_eq!(
        Some(TrafficWindow::TwentyFourHours),
        TrafficWindow::parse(Some("24h"))
    );
    assert_eq!(
        Some(TrafficWindow::SevenDays),
        TrafficWindow::parse(Some("7d"))
    );
    assert_eq!(None, TrafficWindow::parse(Some("30d")));
    assert_eq!(10, TrafficWindow::FifteenMinutes.interval());
    assert_eq!(90, TrafficWindow::FifteenMinutes.buckets());
    assert_eq!(60, TrafficWindow::OneHour.interval());
    assert_eq!(60, TrafficWindow::OneHour.buckets());
    assert_eq!(600, TrafficWindow::TwentyFourHours.interval());
    assert_eq!(144, TrafficWindow::TwentyFourHours.buckets());
    assert_eq!(3600, TrafficWindow::SevenDays.interval());
    assert_eq!(168, TrafficWindow::SevenDays.buckets());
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
            ..Default::default()
        },
    );
    // a WebSocket of an hour: counted, its time not
    traffic.record(
        now + 10,
        &Request {
            status: Some(101),
            ..Default::default()
        },
    );

    let snapshot = traffic.snapshot(now + 10);
    assert_eq!(10, snapshot.interval);
    assert_eq!("15m", snapshot.window);
    assert_eq!(true, snapshot.enabled);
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
    rescued.fallback_from = Some("down");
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

    // Fifteen minutes later, 15m omits idle upstreams while 1h still keeps them.
    let later = now + 900;
    traffic.record(later, &to_upstream("api", false, Some(1)));
    let snapshot_15m = traffic.snapshot(later);
    assert_eq!(
        vec!["api"],
        snapshot_15m.upstreams.keys().collect::<Vec<_>>()
    );
    let snapshot_1h = traffic.snapshot_for(later, TrafficWindow::OneHour);
    assert_eq!(
        vec!["api", "down", "standby"],
        snapshot_1h.upstreams.keys().collect::<Vec<_>>()
    );

    // After 7 days of inactivity, stale upstreams are evicted from memory.
    let after_7d = now + SEVEN_DAYS_SECS + 3_600;
    traffic.record(after_7d, &to_upstream("api", false, Some(1)));
    let snapshot_7d = traffic.snapshot_for(after_7d, TrafficWindow::SevenDays);
    assert_eq!(
        vec!["api"],
        snapshot_7d.upstreams.keys().collect::<Vec<_>>()
    );
    assert_eq!(1, traffic.upstreams.map.load().len());
}

#[test]
fn test_multi_window_rollup_and_large_time_jumps() {
    let traffic = Traffic::new();
    // Start aligned cleanly on a 1h boundary.
    let t0 = 3_600 * 1_000;
    for step in [0, 30, 120, 600, 1_800] {
        let mut req = to_upstream("core", step == 600, Some(20 + step));
        req.rx_bytes = 100;
        req.tx_bytes = 500;
        traffic.record(t0 + step, &req);
    }
    // Jump > 2 hours so all hot slots wrap without intermediate snapshots.
    let t_end = t0 + 7_200;
    let mut last_req = to_upstream("core", false, Some(40));
    last_req.rx_bytes = 50;
    last_req.tx_bytes = 250;
    traffic.record(t_end, &last_req);

    let s_1h = traffic.snapshot_for(t_end, TrafficWindow::OneHour);
    assert_eq!(60, s_1h.time.len());
    assert_eq!(60, s_1h.interval);
    assert_eq!(1, s_1h.requests.iter().sum::<u64>());

    let s_24h = traffic.snapshot_for(t_end, TrafficWindow::TwentyFourHours);
    assert_eq!(144, s_24h.time.len());
    assert_eq!(600, s_24h.interval);
    assert_eq!(6, s_24h.requests.iter().sum::<u64>());
    assert_eq!(550, s_24h.rx_bytes.iter().sum::<u64>());
    assert_eq!(2_750, s_24h.tx_bytes.iter().sum::<u64>());
    assert_eq!(1, s_24h.status_5xx.iter().sum::<u64>());
    assert_eq!(5, s_24h.status_2xx.iter().sum::<u64>());
    assert_eq!(1_820, s_24h.latency_max.iter().copied().max().unwrap());

    let s_7d = traffic.snapshot_for(t_end, TrafficWindow::SevenDays);
    assert_eq!(168, s_7d.time.len());
    assert_eq!(3_600, s_7d.interval);
    assert_eq!(6, s_7d.requests.iter().sum::<u64>());
    assert_eq!(6, s_7d.locations["api_loc"].requests.iter().sum::<u64>());
    assert_eq!(6, s_7d.upstreams["core"].requests.iter().sum::<u64>());
}

#[test]
fn test_host_normalization_and_cardinality_cap() {
    assert_eq!(
        "example.com",
        normalize_host("  Example.COM:8443. ").as_ref()
    );
    assert_eq!("example.com", normalize_host("example.com.:443").as_ref());
    assert_eq!(
        "[2001:db8::1]",
        normalize_host("[2001:DB8::1]:8080").as_ref()
    );
    assert_eq!("2001:db8::1", normalize_host("2001:DB8::1").as_ref());

    let traffic = Traffic::new();
    let now = 5_000_000;

    // Unmatched requests never create per-host entries regardless of Host header.
    for i in 0..10 {
        let mut unmatched = request(404, 2);
        unmatched.location = "";
        let host = format!("scanner-{i}.evil.test");
        unmatched.host = Some(&host);
        traffic.record(now, &unmatched);
    }
    // Fill up all 64 matched host slots, plus extra hosts spilling into (other).
    for i in 0..70 {
        let mut matched = request(200, 10);
        let host = format!("Host-{i:02}.Example.COM:8080.");
        matched.host = Some(&host);
        matched.rx_bytes = 10;
        matched.tx_bytes = 20;
        traffic.record(now, &matched);
    }

    let snap = traffic.snapshot(now);
    assert_eq!(Some(&10), snap.hosts[UNMATCHED_KEY].requests.last());
    assert_eq!(Some(&10), snap.locations[UNMATCHED_KEY].requests.last());
    assert_eq!(Some(&6), snap.hosts[OTHER_KEY].requests.last());
    assert_eq!(Some(&1), snap.hosts["host-00.example.com"].requests.last());
    let non_reserved_count = snap
        .hosts
        .keys()
        .filter(|k| !is_reserved_host_key(k))
        .count();
    assert_eq!(MAX_TRACKED_HOSTS, non_reserved_count);

    // Verify per-entity memory stays well under 80 KiB.
    let one_entity = EntityCollector::new(now);
    assert!(
        one_entity.memory_bytes() <= 80 * 1024,
        "unexpected entity size: {}",
        one_entity.memory_bytes()
    );
}

#[test]
fn test_enable_disable_clear_and_persistence_round_trip() {
    let traffic = Traffic::new();
    let now = 6_000_000;
    let mut req = to_upstream("up1", false, Some(15));
    req.rx_bytes = 256;
    req.tx_bytes = 1024;
    req.llm_prompt_tokens = 80;
    req.llm_completion_tokens = 20;
    traffic.record(now, &req);

    assert!(traffic.memory_bytes() > 0);
    let exported = traffic.export_persisted_state_at(now);
    assert_eq!(1, exported.version);
    assert_eq!(1, exported.global[0].len());
    assert_eq!(1, exported.hosts["api.example.com"].tiers[3].len());

    // Clear zeroes counters & resets maps.
    traffic.clear();
    let cleared = traffic.snapshot(now);
    assert_eq!(0, cleared.requests.iter().sum::<u64>());
    assert_eq!(true, cleared.hosts.is_empty());
    assert_eq!(true, cleared.locations.is_empty());
    assert_eq!(true, cleared.upstreams.is_empty());

    // Disabling releases memory and ignores incoming traffic.
    traffic.set_enabled(false);
    assert_eq!(0, traffic.memory_bytes());
    traffic.record(now, &req);
    let disabled_snap = traffic.snapshot(now);
    assert_eq!(false, disabled_snap.enabled);
    assert_eq!(0, disabled_snap.memory_bytes);
    assert_eq!(true, disabled_snap.requests.is_empty());

    // Re-enabling + importing restores all 4 tiers (dropping stale buckets).
    traffic.set_enabled(true);
    assert!(traffic.memory_bytes() > 0);
    traffic.import_persisted_state_at(&exported, now + 3_600);
    // 15m (now + 3600) dropped expired `now`, while 24h & 7d kept it!
    assert_eq!(
        0,
        traffic.snapshot(now + 3_600).requests.iter().sum::<u64>()
    );
    let restored_7d =
        traffic.snapshot_for(now + 3_600, TrafficWindow::SevenDays);
    assert_eq!(1, restored_7d.requests.iter().sum::<u64>());
    assert_eq!(256, restored_7d.rx_bytes.iter().sum::<u64>());
    assert_eq!(1024, restored_7d.tx_bytes.iter().sum::<u64>());
    assert_eq!(
        80,
        restored_7d.upstreams["up1"]
            .llm_prompt_tokens
            .iter()
            .sum::<u64>()
    );
    assert_eq!(
        1,
        restored_7d.hosts["api.example.com"]
            .requests
            .iter()
            .sum::<u64>()
    );
}

#[test]
fn test_request_of_ctx() {
    let mut ctx = Ctx::default();
    ctx.state.status = Some(pingora::http::StatusCode::OK);
    ctx.state.payload_size = 512;
    let request = Request::of(&ctx, Some("Site.Example.Com:443"), 2048, None);
    assert_eq!(Some(200), request.status);
    assert_eq!(512, request.rx_bytes);
    assert_eq!(2048, request.tx_bytes);
    // answered without an upstream
    assert_eq!(true, request.upstream.is_none());
    ctx.upstream.name = "api".into();
    assert_eq!(true, Request::of(&ctx, None, 0, None).upstream.is_none());
    // on its way to one that had no backend for it: an error of it
    ctx.state.proxying = true;
    let (name, upstream) = Request::of(&ctx, None, 0, None).upstream.unwrap();
    assert_eq!("api", name);
    assert_eq!(true, upstream.error);
    assert_eq!(None, upstream.latency);
    // unless the client went away before it answered
    let gone =
        pingora::Error::new(pingora::ErrorType::ConnectionClosed).into_down();
    assert_eq!(
        false,
        Request::of(&ctx, None, 0, Some(&gone))
            .upstream
            .unwrap()
            .1
            .error
    );
    let failed = pingora::Error::new_up(pingora::ErrorType::ConnectRefused);
    assert_eq!(
        true,
        Request::of(&ctx, None, 0, Some(&failed))
            .upstream
            .unwrap()
            .1
            .error
    );
    ctx.upstream.status = Some(pingora::http::StatusCode::NO_CONTENT);
    assert_eq!(
        false,
        Request::of(&ctx, None, 0, None).upstream.unwrap().1.error
    );
    // an upgraded connection: no latency
    ctx.state.status = Some(pingora::http::StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(None, Request::of(&ctx, None, 0, None).latency);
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
                        host: Some("concurrent.example.com"),
                        location: "concurrent",
                        rx_bytes: 10,
                        tx_bytes: 20,
                        upstream: Some((
                            "api",
                            UpstreamRequest {
                                error: is_err,
                                latency: Some(latency),
                            },
                        )),
                        fallback_from: None,
                        llm_prompt_tokens: 0,
                        llm_completion_tokens: 0,
                        is_error: is_err,
                        ..Default::default()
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
    assert_eq!(total * 10, *snapshot.rx_bytes.last().unwrap());
    assert_eq!(total * 20, *snapshot.tx_bytes.last().unwrap());

    let api = &snapshot.upstreams["api"];
    assert_eq!(total, *api.requests.last().unwrap());
    assert_eq!(errs, *api.errors.last().unwrap());
    assert_eq!(25, *api.latency_max.last().unwrap());
}

#[test]
fn test_traffic_concurrent_fold_no_tearing_above_16_threads() {
    assert_eq!(128, std::mem::align_of::<GlobalHotShard>());
    assert_eq!(128, std::mem::align_of::<EntityHotShard>());

    let traffic = Arc::new(Traffic::new());
    let base_now = 5_000_000;
    let writer_threads = 24usize;
    let per_thread = 120usize;
    let stop_fold = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(std::sync::Barrier::new(writer_threads + 2));

    let fold_traffic = traffic.clone();
    let fold_stop = stop_fold.clone();
    let fold_barrier = barrier.clone();
    let folder = std::thread::spawn(move || {
        fold_barrier.wait();
        while !fold_stop.load(Ordering::Acquire) {
            let snap = fold_traffic.snapshot(base_now + 90);
            // Mutually atomic shard fold: totals across fields must never tear.
            for idx in 0..snap.requests.len() {
                let reqs = snap.requests[idx];
                let classes = snap.status_2xx[idx] + snap.status_5xx[idx];
                assert_eq!(reqs, classes);
                assert_eq!(reqs * 10, snap.rx_bytes[idx]);
                assert_eq!(reqs * 20, snap.tx_bytes[idx]);
                assert_eq!(reqs, snap.latency_count[idx]);
                assert_eq!(reqs * 15, snap.llm_prompt_tokens[idx]);
                assert_eq!(reqs * 5, snap.llm_completion_tokens[idx]);
            }
        }
    });

    let mut handles = Vec::with_capacity(writer_threads);
    for tid in 0..writer_threads {
        let t = traffic.clone();
        let b = barrier.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            for i in 0..per_thread {
                // Alternate epochs 90s apart (> HOT_SLOTS * 10s) to force
                // concurrent slot evictions across >16 worker threads.
                let epoch_offset = if i % 2 == 0 { 0 } else { 90 };
                let is_err = (tid + i).is_multiple_of(8);
                let latency = if is_err { 30 } else { 10 };
                t.record(
                    base_now + epoch_offset,
                    &Request {
                        status: Some(if is_err { 502 } else { 200 }),
                        latency: Some(latency),
                        host: Some("shards.example.com"),
                        location: "shards_loc",
                        rx_bytes: 10,
                        tx_bytes: 20,
                        upstream: Some((
                            "shards_up",
                            UpstreamRequest {
                                error: is_err,
                                latency: Some(latency),
                            },
                        )),
                        fallback_from: None,
                        llm_prompt_tokens: 15,
                        llm_completion_tokens: 5,
                        is_error: is_err,
                        ..Default::default()
                    },
                );
            }
        }));
    }

    barrier.wait();
    for handle in handles {
        handle.join().unwrap();
    }
    stop_fold.store(true, Ordering::Release);
    folder.join().unwrap();

    let snap = traffic.snapshot(base_now + 90);
    let half = ((writer_threads * per_thread) / 2) as u64;
    assert_eq!(half * 2, snap.requests.iter().sum::<u64>());
    assert_eq!(half * 2 * 10, snap.rx_bytes.iter().sum::<u64>());
    assert_eq!(half * 2 * 20, snap.tx_bytes.iter().sum::<u64>());
    assert_eq!(half * 2 * 15, snap.llm_prompt_tokens.iter().sum::<u64>());
    assert_eq!(half * 2 * 5, snap.llm_completion_tokens.iter().sum::<u64>());
    // Bucket `base_now` (index len - 10) and `base_now + 90` (index len - 1).
    let n = snap.requests.len();
    assert_eq!(half, snap.requests[n - 10]);
    assert_eq!(half, snap.requests[n - 1]);
    assert_eq!(
        half * 2,
        snap.status_2xx.iter().sum::<u64>()
            + snap.status_5xx.iter().sum::<u64>()
    );
    assert_eq!(
        half * 2,
        snap.top_ua_categories
            .iter()
            .map(|c| c.requests)
            .sum::<u64>()
    );

    let up = &snap.upstreams["shards_up"];
    assert_eq!(half * 2, up.requests.iter().sum::<u64>());
    assert_eq!(
        snap.status_5xx.iter().sum::<u64>(),
        up.errors.iter().sum::<u64>()
    );
    assert_eq!(half * 2 * 15, up.llm_prompt_tokens.iter().sum::<u64>());
    assert_eq!(half * 2 * 5, up.llm_completion_tokens.iter().sum::<u64>());
}

#[test]
fn test_traffic_snapshot_includes_streams_and_cache_evictions() {
    let traffic = Traffic::new();
    let stream_snap = super::super::StreamMetricsSnapshot {
        active: vec![("tls_mux".to_string(), 3), ("idle".to_string(), 0)],
        connections: vec![
            (
                ("tls_mux".to_string(), "up_a".to_string(), "ok".to_string()),
                4,
            ),
            (
                ("tls_mux".to_string(), "up_b".to_string(), "err".to_string()),
                2,
            ),
        ],
        bytes: vec![
            (("tls_mux".to_string(), "tx"), 1024),
            (("tls_mux".to_string(), "rx"), 2048),
        ],
        ..Default::default()
    };
    let snapshot = traffic.snapshot_with(
        1_000_000,
        TrafficWindow::FifteenMinutes,
        stream_snap,
        42,
    );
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
    super::super::stream_connection_close(&stream_name, "up", "ok", 100, 200);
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
    assert_eq!(
        true,
        Request::of(&ctx, None, 0, None).fallback_from.is_none()
    );

    ctx.state.proxying = true;
    ctx.upstream.status = Some(pingora::http::StatusCode::OK);
    let req = Request::of(&ctx, None, 0, None);
    assert_eq!(Some("backup-src"), req.fallback_from);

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
    ctx.upstream.location = "llm".into();
    ctx.upstream.status = Some(pingora::http::StatusCode::OK);
    ctx.features.get_or_insert_default().llm_usage =
        Some(pingap_core::LlmTokenUsage {
            prompt_tokens: Some(120),
            completion_tokens: Some(30),
            total_tokens: Some(150),
        });

    let req1 = Request::of(&ctx, Some("ai.example.com"), 0, None);
    traffic.record(now, &req1);

    let mut ctx2 = Ctx::default();
    ctx2.state.proxying = true;
    ctx2.state.status = Some(pingora::http::StatusCode::OK);
    ctx2.upstream.name = "openai".into();
    ctx2.upstream.location = "llm".into();
    ctx2.upstream.fallback_from = Some("openai_primary".into());
    ctx2.upstream.status = Some(pingora::http::StatusCode::OK);
    ctx2.features.get_or_insert_default().llm_usage =
        Some(pingap_core::LlmTokenUsage {
            prompt_tokens: Some(40),
            completion_tokens: Some(10),
            total_tokens: Some(50),
        });
    traffic.record(now, &Request::of(&ctx2, Some("ai.example.com"), 0, None));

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

#[test]
fn test_persist_dirty_tracking_across_snapshots_and_imports() {
    let traffic = Traffic::new();
    let now = 7_000_000;

    assert_eq!(false, traffic.is_persist_dirty());
    assert_eq!(
        true,
        traffic.take_persisted_state_if_dirty_at(now).is_none()
    );

    traffic.record(now, &to_upstream("up1", false, Some(15)));
    assert_eq!(true, traffic.is_persist_dirty());

    // UI polling folds shards into history without clearing persist dirty state.
    let ui_snap = traffic.snapshot_for(now, TrafficWindow::FifteenMinutes);
    assert_eq!(1, ui_snap.requests.iter().sum::<u64>());
    assert_eq!(true, traffic.is_persist_dirty());

    // Claiming dirty state exports data and resets persist_dirty to false.
    let claimed = traffic
        .take_persisted_state_if_dirty_at(now)
        .expect("dirty state should export");
    assert_eq!(false, traffic.is_persist_dirty());
    assert_eq!(
        true,
        traffic.take_persisted_state_if_dirty_at(now).is_none()
    );

    // Marking dirty restores pending flush status until claimed again.
    traffic.mark_persist_dirty();
    assert_eq!(true, traffic.is_persist_dirty());
    assert_eq!(
        true,
        traffic.take_persisted_state_if_dirty_at(now).is_some()
    );
    assert_eq!(false, traffic.is_persist_dirty());

    // 80s wrap slow path marks persist_dirty when evicting an occupied slot.
    traffic.record(now, &to_upstream("up1", false, Some(15)));
    assert_eq!(
        true,
        traffic.take_persisted_state_if_dirty_at(now).is_some()
    );
    assert_eq!(false, traffic.is_persist_dirty());
    traffic.record(now + 90, &to_upstream("up1", false, Some(15)));
    assert_eq!(true, traffic.is_persist_dirty());
    assert_eq!(
        true,
        traffic.take_persisted_state_if_dirty_at(now + 90).is_some()
    );
    assert_eq!(false, traffic.is_persist_dirty());

    // Importing an existing snapshot does not mark the fresh collector dirty.
    let restored = Traffic::new();
    restored.import_persisted_state_at(&claimed, now);
    assert_eq!(false, restored.is_persist_dirty());
    assert_eq!(
        true,
        restored.take_persisted_state_if_dirty_at(now).is_none()
    );
    assert_eq!(1, restored.snapshot(now).requests.iter().sum::<u64>());

    // Disabled collector never reports dirty.
    restored.set_enabled(false);
    restored.record(now, &to_upstream("up1", false, Some(15)));
    assert_eq!(false, restored.is_persist_dirty());
    assert_eq!(
        true,
        restored.take_persisted_state_if_dirty_at(now).is_none()
    );
}

#[test]
#[ignore]
fn test_bench_record_traffic_hot_path() {
    let traffic = Arc::new(Traffic::new());
    let now = 8_000_000;
    let make_ctx = || {
        let mut c = Ctx::default();
        c.state.status = Some(pingora::http::StatusCode::OK);
        c.state.proxying = true;
        c.state.payload_size = 512;
        c.upstream.location = "api".into();
        c.upstream.name = "backend".into();
        c.upstream.status = Some(pingora::http::StatusCode::OK);
        c
    };
    let ctx = make_ctx();

    // Warm entity map entries once.
    traffic
        .record(now, &Request::of(&ctx, Some("app.example.com"), 2048, None));
    traffic.clear();
    traffic
        .record(now, &Request::of(&ctx, Some("app.example.com"), 2048, None));

    let single_iters: u64 = 1_000_000;
    let start = std::time::Instant::now();
    for _ in 0..single_iters {
        let req = Request::of(
            std::hint::black_box(&ctx),
            std::hint::black_box(Some("app.example.com")),
            2048,
            None,
        );
        traffic.record(pingap_core::now_sec(), &req);
    }
    let elapsed_1t = start.elapsed();
    let ns_1t = elapsed_1t.as_nanos() as f64 / single_iters as f64;
    println!(
        "1-thread record hot path: {single_iters} ops in {:?} ({ns_1t:.2} ns/op)",
        elapsed_1t
    );

    let multi_traffic = Arc::new(Traffic::new());
    multi_traffic.record(
        pingap_core::now_sec(),
        &Request::of(&ctx, Some("app.example.com"), 2048, None),
    );
    let threads = 8usize;
    let per_thread: u64 = 500_000;
    let barrier = Arc::new(std::sync::Barrier::new(threads + 1));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let t = multi_traffic.clone();
        let b = barrier.clone();
        handles.push(std::thread::spawn(move || {
            let c = make_ctx();
            // Warm thread-local shard index before timed section.
            t.record(
                pingap_core::now_sec(),
                &Request::of(&c, Some("app.example.com"), 2048, None),
            );
            b.wait();
            for _ in 0..per_thread {
                let req = Request::of(
                    std::hint::black_box(&c),
                    std::hint::black_box(Some("app.example.com")),
                    2048,
                    None,
                );
                t.record(pingap_core::now_sec(), &req);
            }
        }));
    }
    barrier.wait();
    let start_mt = std::time::Instant::now();
    for h in handles {
        h.join().unwrap();
    }
    let elapsed_mt = start_mt.elapsed();
    let total_ops = threads as u64 * per_thread;
    let ns_wall = elapsed_mt.as_nanos() as f64 / total_ops as f64;
    let ns_per_thread = elapsed_mt.as_nanos() as f64 / per_thread as f64;
    println!(
        "8-thread record hot path: {total_ops} total ops in {:?} ({ns_wall:.2} ns/op overall, {ns_per_thread:.2} ns/op per thread)",
        elapsed_mt
    );
    let snap = multi_traffic
        .snapshot_for(pingap_core::now_sec(), TrafficWindow::FifteenMinutes);
    let expected = total_ops + (threads as u64) + 1;
    assert_eq!(expected, snap.requests.iter().sum::<u64>());
}

mod test_json {
    use serde::Deserialize;
    use serde::de::value::{
        Error as DeError, MapDeserializer, SeqDeserializer,
    };
    use serde::de::{Error as _, IntoDeserializer};

    #[derive(Clone)]
    enum JsonVal {
        Null,
        Bool(bool),
        U64(u64),
        F64(f64),
        Str(String),
        Arr(Vec<JsonVal>),
        Obj(Vec<(String, JsonVal)>),
    }

    impl<'de> IntoDeserializer<'de, DeError> for JsonVal {
        type Deserializer = Self;

        fn into_deserializer(self) -> Self::Deserializer {
            self
        }
    }

    impl<'de> serde::Deserializer<'de> for JsonVal {
        type Error = DeError;

        fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
        where
            V: serde::de::Visitor<'de>,
        {
            match self {
                Self::Null => visitor.visit_unit(),
                Self::Bool(v) => visitor.visit_bool(v),
                Self::U64(v) => visitor.visit_u64(v),
                Self::F64(v) => visitor.visit_f64(v),
                Self::Str(v) => visitor.visit_string(v),
                Self::Arr(v) => {
                    visitor.visit_seq(SeqDeserializer::new(v.into_iter()))
                },
                Self::Obj(v) => {
                    visitor.visit_map(MapDeserializer::new(v.into_iter()))
                },
            }
        }

        fn deserialize_option<V>(
            self,
            visitor: V,
        ) -> Result<V::Value, Self::Error>
        where
            V: serde::de::Visitor<'de>,
        {
            match self {
                Self::Null => visitor.visit_none(),
                other => visitor.visit_some(other),
            }
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string
            bytes byte_buf unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }
    }

    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> Parser<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len()
                && self.bytes[self.pos].is_ascii_whitespace()
            {
                self.pos += 1;
            }
        }

        fn next_byte(&mut self) -> Option<u8> {
            self.skip_ws();
            self.bytes.get(self.pos).copied()
        }

        fn parse_str(&mut self) -> Result<String, DeError> {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(DeError::custom("expected '\"'"));
            }
            self.pos += 1;
            let start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != b'"' {
                if self.bytes[self.pos] == b'\\' {
                    self.pos += 1;
                }
                self.pos += 1;
            }
            let s = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(DeError::custom)?;
            self.pos += 1;
            Ok(s.to_string())
        }

        fn parse_num(&mut self) -> Result<JsonVal, DeError> {
            let start = self.pos;
            while self.pos < self.bytes.len()
                && (self.bytes[self.pos].is_ascii_digit()
                    || self.bytes[self.pos] == b'.')
            {
                self.pos += 1;
            }
            let s = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(DeError::custom)?;
            if s.contains('.') {
                s.parse::<f64>().map(JsonVal::F64).map_err(DeError::custom)
            } else {
                s.parse::<u64>().map(JsonVal::U64).map_err(DeError::custom)
            }
        }

        fn parse_array(&mut self) -> Result<JsonVal, DeError> {
            self.pos += 1;
            let mut arr = Vec::new();
            while self.next_byte() != Some(b']') {
                arr.push(self.parse_value()?);
                if self.next_byte() == Some(b',') {
                    self.pos += 1;
                }
            }
            self.pos += 1;
            Ok(JsonVal::Arr(arr))
        }

        fn parse_object(&mut self) -> Result<JsonVal, DeError> {
            self.pos += 1;
            let mut obj = Vec::new();
            while self.next_byte() != Some(b'}') {
                let key = self.parse_str()?;
                if self.next_byte() != Some(b':') {
                    return Err(DeError::custom("expected ':'"));
                }
                self.pos += 1;
                let val = self.parse_value()?;
                obj.push((key, val));
                if self.next_byte() == Some(b',') {
                    self.pos += 1;
                }
            }
            self.pos += 1;
            Ok(JsonVal::Obj(obj))
        }

        fn parse_value(&mut self) -> Result<JsonVal, DeError> {
            match self.next_byte() {
                Some(b'"') => self.parse_str().map(JsonVal::Str),
                Some(b'[') => self.parse_array(),
                Some(b'{') => self.parse_object(),
                Some(b't') => {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                },
                Some(b'f') => {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                },
                Some(b'n') => {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                },
                Some(b) if b.is_ascii_digit() => self.parse_num(),
                _ => Err(DeError::custom("unexpected json token")),
            }
        }
    }

    pub fn from_str<'de, T: Deserialize<'de>>(raw: &str) -> Result<T, DeError> {
        let mut parser = Parser {
            bytes: raw.as_bytes(),
            pos: 0,
        };
        let val = parser.parse_value()?;
        T::deserialize(val)
    }
}

#[test]
fn test_top_n_meta_dimensions_sorting_and_bot_ratio() {
    let traffic = Traffic::new();
    let now = 9_000_000;

    // Empty snapshot yields 0.0 bot_ratio and empty Top-N lists.
    let empty = traffic.snapshot(now);
    assert_eq!(0, empty.bot_requests);
    assert_eq!(0.0, empty.bot_ratio);
    assert_eq!(true, empty.top_client_ips.is_empty());
    assert_eq!(true, empty.top_paths.is_empty());
    assert_eq!(true, empty.top_ua_categories.is_empty());
    // spellchecker:off
    assert_eq!(true, empty.top_referers.is_empty());
    // spellchecker:on
    assert_eq!(true, empty.top_countries.is_empty());

    let mut ok_ctx = Ctx::default();
    ok_ctx.state.status = Some(pingora::http::StatusCode::OK);
    ok_ctx.upstream.location = "web".into();

    let mut err_ctx = Ctx::default();
    err_ctx.state.status = Some(pingora::http::StatusCode::BAD_GATEWAY);
    err_ctx.upstream.location = "web".into();

    // Record 4 requests: 2 Browser, 1 Bot (error), 1 CLI.
    // Tie-breaking check on paths: `/alpha` and `/beta` both have 1 req,
    // `/home` has 2 reqs.
    let records = [
        (
            &ok_ctx,
            TrafficRequestMeta {
                host: "app.example.com",
                path: "/home?utm_source=x",
                client_ip: "203.0.113.10",
                user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/120.0.0.0 Safari/537.36",
                referer: "https://Google.COM:443/search?q=pingap",
                country: Some("US"),
                sent_bytes: 1_000,
            },
            None,
        ),
        (
            &ok_ctx,
            TrafficRequestMeta {
                host: "app.example.com",
                path: "/home?ref=nav",
                client_ip: "203.0.113.10",
                user_agent: "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0",
                referer: "",
                country: Some("  "),
                sent_bytes: 500,
            },
            None,
        ),
        (
            &err_ctx,
            TrafficRequestMeta {
                host: "app.example.com",
                path: "/beta?debug=1",
                client_ip: "198.51.100.2",
                user_agent: "Mozilla/5.0 (compatible; GPTBot/1.0)",
                referer: "http://Partner.Example.org:8080/docs",
                country: Some("DE"),
                sent_bytes: 200,
            },
            None,
        ),
        (
            &ok_ctx,
            TrafficRequestMeta {
                host: "app.example.com",
                path: "?only_query=1",
                client_ip: "198.51.100.1",
                user_agent: "curl/8.4.0",
                referer: "   ",
                country: None,
                sent_bytes: 300,
            },
            None,
        ),
    ];

    for (ctx, meta, err) in records {
        traffic.record(now, &Request::of_meta(ctx, &meta, err));
    }

    let snap = traffic.snapshot(now);
    assert_eq!(1, snap.bot_requests);
    assert!((snap.bot_ratio - 0.25).abs() < 1e-12);

    assert_eq!(
        vec![
            TopTrafficItem {
                key: "203.0.113.10".to_string(),
                requests: 2,
                errors: 0,
                bytes: 1_500,
            },
            TopTrafficItem {
                key: "198.51.100.1".to_string(),
                requests: 1,
                errors: 0,
                bytes: 300,
            },
            TopTrafficItem {
                key: "198.51.100.2".to_string(),
                requests: 1,
                errors: 1,
                bytes: 200,
            },
        ],
        snap.top_client_ips
    );
    assert_eq!(
        vec![
            TopTrafficItem {
                key: "/home".to_string(),
                requests: 2,
                errors: 0,
                bytes: 1_500,
            },
            TopTrafficItem {
                key: "/".to_string(),
                requests: 1,
                errors: 0,
                bytes: 300,
            },
            TopTrafficItem {
                key: "/beta".to_string(),
                requests: 1,
                errors: 1,
                bytes: 200,
            },
        ],
        snap.top_paths
    );
    assert_eq!(
        vec![
            TopTrafficItem {
                key: "Browser".to_string(),
                requests: 2,
                errors: 0,
                bytes: 1_500,
            },
            TopTrafficItem {
                key: "Bot".to_string(),
                requests: 1,
                errors: 1,
                bytes: 200,
            },
            TopTrafficItem {
                key: "CLI".to_string(),
                requests: 1,
                errors: 0,
                bytes: 300,
            },
        ],
        snap.top_ua_categories
    );
    // spellchecker:off
    assert_eq!(
        vec![
            TopTrafficItem {
                key: "(direct)".to_string(),
                requests: 2,
                errors: 0,
                bytes: 800,
            },
            TopTrafficItem {
                key: "google.com".to_string(),
                requests: 1,
                errors: 0,
                bytes: 1_000,
            },
            TopTrafficItem {
                key: "partner.example.org".to_string(),
                requests: 1,
                errors: 1,
                bytes: 200,
            },
        ],
        snap.top_referers
    );
    // spellchecker:on
    assert_eq!(
        vec![
            TopTrafficItem {
                key: "DE".to_string(),
                requests: 1,
                errors: 1,
                bytes: 200,
            },
            TopTrafficItem {
                key: "US".to_string(),
                requests: 1,
                errors: 0,
                bytes: 1_000,
            },
        ],
        snap.top_countries
    );
}

#[test]
fn test_top_n_bounded_capacity_and_multi_window_memory() {
    let traffic = Traffic::new();
    let baseline_mem = traffic.memory_bytes();
    let t0 = 3_600 * 3_000;

    let mut ctx = Ctx::default();
    ctx.state.status = Some(pingora::http::StatusCode::OK);
    ctx.upstream.location = "app".into();

    // Fill 64 cold keys first, then drive a heavy hitter + extra cold noise
    // in the same bucket to exercise eviction & top-10 truncation.
    for i in 0..80 {
        let ip = format!("10.0.0.{i}");
        let path = format!("/item/{i:03}");
        let ref_url = format!("https://ref-{i:03}.example.com/p");
        let country = format!("C{i:02}");
        let meta = TrafficRequestMeta {
            host: "app.example.com",
            path: &path,
            client_ip: &ip,
            user_agent: "Mozilla/5.0 Chrome/120.0.0.0",
            referer: &ref_url,
            country: Some(&country),
            sent_bytes: 100,
        };
        traffic.record(t0, &Request::of_meta(&ctx, &meta, None));
    }
    for _ in 0..40 {
        let hot = TrafficRequestMeta {
            host: "app.example.com",
            path: "/hot?token=secret",
            client_ip: "192.0.2.99",
            user_agent: "ClaudeBot/1.0",
            referer: "https://hot.example.org/landing",
            country: Some("JP"),
            sent_bytes: 256,
        };
        traffic.record(t0, &Request::of_meta(&ctx, &hot, None));
    }

    // Add another window point 30 minutes later (`t0 + 1800`): outside 15m,
    // inside 1h/24h/7d.
    let t1 = t0 + 1_800;
    let mobile_meta = TrafficRequestMeta {
        host: "app.example.com",
        path: "/mobile",
        client_ip: "198.51.100.77",
        user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/604.1",
        referer: "",
        country: Some("SG"),
        sent_bytes: 512,
    };
    traffic.record(t1, &Request::of_meta(&ctx, &mobile_meta, None));

    let snap_15m = traffic.snapshot_for(t1, TrafficWindow::FifteenMinutes);
    assert_eq!(1, snap_15m.top_paths.len());
    assert_eq!("/mobile", snap_15m.top_paths[0].key);
    assert_eq!(0, snap_15m.bot_requests);
    assert_eq!(0.0, snap_15m.bot_ratio);

    let snap_1h = traffic.snapshot_for(t1, TrafficWindow::OneHour);
    assert_eq!(MAX_TOP_N_ITEMS, snap_1h.top_client_ips.len());
    assert_eq!(MAX_TOP_N_ITEMS, snap_1h.top_paths.len());
    // spellchecker:off
    assert_eq!(MAX_TOP_N_ITEMS, snap_1h.top_referers.len());
    assert_eq!(MAX_TOP_N_ITEMS, snap_1h.top_countries.len());
    assert_eq!("192.0.2.99", snap_1h.top_client_ips[0].key);
    assert_eq!(40, snap_1h.top_client_ips[0].requests);
    assert_eq!("/hot", snap_1h.top_paths[0].key);
    assert_eq!("hot.example.org", snap_1h.top_referers[0].key);
    // spellchecker:on
    assert_eq!("JP", snap_1h.top_countries[0].key);
    assert_eq!(40, snap_1h.bot_requests);
    assert!((snap_1h.bot_ratio - (40.0 / 121.0)).abs() < 1e-12);

    let snap_7d = traffic.snapshot_for(t1, TrafficWindow::SevenDays);
    assert_eq!("/hot", snap_7d.top_paths[0].key);
    assert_eq!(40, snap_7d.bot_requests);

    let used_mem = traffic.memory_bytes();
    assert!(used_mem > baseline_mem);
    // Bounded memory: even across 4 tiers with 64-entry tables, footprint
    // stays strictly bounded.
    assert!(used_mem - baseline_mem < 512 * 1024);

    // Clearing wipes Top-N state and returns memory footprint to baseline.
    traffic.clear();
    let cleared = traffic.snapshot_for(t1, TrafficWindow::SevenDays);
    assert_eq!(true, cleared.top_client_ips.is_empty());
    assert_eq!(true, cleared.top_paths.is_empty());
    assert_eq!(true, cleared.top_ua_categories.is_empty());
    // spellchecker:off
    assert_eq!(true, cleared.top_referers.is_empty());
    // spellchecker:on
    assert_eq!(true, cleared.top_countries.is_empty());
    assert_eq!(0, cleared.bot_requests);
    assert_eq!(0.0, cleared.bot_ratio);
    assert_eq!(baseline_mem, traffic.memory_bytes());

    // Disabling releases all memory including Top-N.
    traffic.set_enabled(false);
    assert_eq!(0, traffic.memory_bytes());
}

#[test]
fn test_persisted_state_backward_compat_and_top_n_round_trip() {
    let now = 3_600 * 4_000;
    let epoch10 = now / TRAFFIC_INTERVAL;
    // Legacy `.traffic.json` payload lacking all Top-N fields.
    let legacy_json = format!(
        r#"{{
            "version": 1,
            "saved_at": {now},
            "global": [
                [{{"epoch": {epoch10}, "requests": 4, "status": [4, 0, 0, 0]}}],
                [],
                [],
                []
            ],
            "hosts": {{}},
            "locations": {{}},
            "upstreams": {{}}
        }}"#
    );
    let parsed: TrafficPersistedState =
        test_json::from_str(&legacy_json).unwrap();
    assert_eq!(1, parsed.version);
    assert_eq!(true, parsed.top_client_ips[0].is_empty());
    assert_eq!(true, parsed.top_paths[0].is_empty());
    assert_eq!(true, parsed.top_ua_categories[0].is_empty());
    // spellchecker:off
    assert_eq!(true, parsed.top_referers[0].is_empty());
    // spellchecker:on
    assert_eq!(true, parsed.top_countries[0].is_empty());

    let restored_legacy = Traffic::new();
    restored_legacy.import_persisted_state_at(&parsed, now);
    let snap = restored_legacy.snapshot(now);
    assert_eq!(4, snap.requests.iter().sum::<u64>());
    assert_eq!(0, snap.bot_requests);
    assert_eq!(0.0, snap.bot_ratio);
    assert_eq!(true, snap.top_client_ips.is_empty());

    // Legacy TrafficSnapshot payload lacking Top-N fields deserializes cleanly too.
    let legacy_snap_json = r#"{
        "enabled": true,
        "window": "15m",
        "control_panel": false,
        "persistence_enabled": false,
        "persisted_path": null,
        "memory_bytes": 100,
        "interval": 10,
        "time": [0],
        "requests": [1],
        "status_2xx": [1],
        "status_3xx": [0],
        "status_4xx": [0],
        "status_5xx": [0],
        "rx_bytes": [0],
        "tx_bytes": [0],
        "latency_count": [1],
        "latency_avg": [5],
        "latency_p95": [5],
        "latency_max": [5],
        "llm_prompt_tokens": [0],
        "llm_completion_tokens": [0],
        "hosts": {},
        "locations": {},
        "upstreams": {},
        "streams": {},
        "cache_memory_evictions": 0
    }"#;
    let parsed_snap: TrafficSnapshot =
        test_json::from_str(legacy_snap_json).unwrap();
    assert_eq!(true, parsed_snap.top_paths.is_empty());
    assert_eq!(0, parsed_snap.bot_requests);
    assert_eq!(0.0, parsed_snap.bot_ratio);

    // Full Top-N export -> import round-trip across windows.
    let src = Traffic::new();
    let mut ctx = Ctx::default();
    ctx.state.status = Some(pingora::http::StatusCode::OK);
    ctx.upstream.location = "web".into();
    let bot_meta = TrafficRequestMeta {
        host: "site.example.com",
        path: "/robots.txt?v=1",
        client_ip: "203.0.113.55",
        user_agent: "Googlebot/2.1",
        referer: "",
        country: Some("US"),
        sent_bytes: 128,
    };
    src.record(now, &Request::of_meta(&ctx, &bot_meta, None));
    let exported = src.export_persisted_state_at(now);
    assert_eq!(1, exported.top_client_ips[0].len());
    assert_eq!(1, exported.top_ua_categories[3].len());

    let dst = Traffic::new();
    // Import 30 minutes later: 15m expires, while 1h & 7d retain Top-N.
    dst.import_persisted_state_at(&exported, now + 1_800);
    let snap_15m = dst.snapshot_for(now + 1_800, TrafficWindow::FifteenMinutes);
    assert_eq!(0, snap_15m.bot_requests);
    assert_eq!(true, snap_15m.top_paths.is_empty());

    let snap_7d = dst.snapshot_for(now + 1_800, TrafficWindow::SevenDays);
    assert_eq!(1, snap_7d.bot_requests);
    assert_eq!(1.0, snap_7d.bot_ratio);
    assert_eq!("/robots.txt", snap_7d.top_paths[0].key);
    assert_eq!("203.0.113.55", snap_7d.top_client_ips[0].key);
    assert_eq!("Bot", snap_7d.top_ua_categories[0].key);
    // spellchecker:off
    assert_eq!("(direct)", snap_7d.top_referers[0].key);
    // spellchecker:on
    assert_eq!("US", snap_7d.top_countries[0].key);
}

#[test]
fn test_public_record_traffic_request_with_meta_and_wrapper() {
    set_traffic_enabled(true);
    let mut ctx = Ctx::default();
    ctx.state.status = Some(pingora::http::StatusCode::OK);
    ctx.upstream.location = "pub_meta".into();

    let unique_ip = format!("198.51.100.{}", std::process::id() % 250 + 1);
    let unique_path = format!("/meta-probe-{}", std::process::id());
    let unique_country = format!("X{}", std::process::id() % 90 + 10);

    let before_snap = traffic_snapshot();
    let burst = before_snap
        .top_paths
        .get(9)
        .map_or(0, |item| item.requests)
        .max(
            before_snap
                .top_client_ips
                .get(9)
                .map_or(0, |item| item.requests),
        )
        .max(
            before_snap
                .top_countries
                .get(9)
                .map_or(0, |item| item.requests),
        )
        + 16;

    let path_with_query = format!("{unique_path}?probe=1");
    for _ in 0..burst {
        record_traffic_request_with_meta(
            &ctx,
            TrafficRequestMeta {
                host: "meta.example.com",
                path: &path_with_query,
                client_ip: &unique_ip,
                user_agent: "PostmanRuntime/7.36.0",
                referer: "https://docs.example.com/start",
                country: Some(&unique_country),
                sent_bytes: 64,
            },
            None,
        );
    }
    record_traffic_request(&ctx, Some("meta.example.com"), 32, None);

    let snap = traffic_snapshot();
    assert_eq!(
        true,
        snap.top_paths
            .iter()
            .any(|item| item.key == unique_path && item.requests >= burst)
    );
    assert_eq!(
        true,
        snap.top_client_ips
            .iter()
            .any(|item| item.key == unique_ip && item.requests >= burst)
    );
    assert_eq!(
        true,
        snap.top_countries
            .iter()
            .any(|item| item.key == unique_country && item.requests >= burst)
    );
    assert_eq!(
        true,
        snap.top_ua_categories
            .iter()
            .any(|item| item.key == "CLI" && item.requests >= burst)
    );
}
