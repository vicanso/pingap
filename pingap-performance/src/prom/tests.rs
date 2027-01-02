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

use super::push::HOST_NAME_TAG;
use super::registry::{
    new_gauge_vec, new_histogram, new_histogram_vec, new_int_counter,
    new_int_counter_vec, new_int_gauge, new_int_gauge_vec,
};
use super::series::{
    CACHE_LABELS, CODE_LABELS, Mirrored, ShardedHistogram, cache_class,
    code_class,
};
use super::*;
use http::StatusCode;
use pingap_certificate::DynamicCertificates;
use pingap_core::{
    CompressionStat, ConnectionInfo, Ctx, Features, RequestState, Timing,
    get_hostname,
};
use pingora::cache::{CachePhase, NoCacheReason};
use pingora::proxy::Session;
use pretty_assertions::assert_eq;
use prometheus::{Encoder, IntCounter, TextEncoder};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio_test::io::Builder;

/// The value of the exported series whose name starts with `name` and
/// whose line carries every fragment of `labels`. Order-independent, so
/// it does not depend on how the encoder sorts label pairs.
fn metric_value(buf: &str, name: &str, labels: &[&str]) -> Option<String> {
    buf.lines()
        .filter(|line| line.starts_with(name))
        .find(|line| labels.iter().all(|label| line.contains(label)))
        .and_then(|line| line.split_whitespace().next_back())
        .map(str::to_string)
}

#[test]
fn test_code_class() {
    for (code, label) in [
        (100, "1xx"),
        (204, "2xx"),
        (302, "3xx"),
        (404, "4xx"),
        (502, "5xx"),
        (0, "unknown"),
        (999, "unknown"),
    ] {
        assert_eq!(label, CODE_LABELS[code_class(code)], "{code}");
    }
}

#[test]
fn test_upstream_pool_eviction_idle_time() {
    let p = new_prometheus("pingap").unwrap();
    p.observe_upstream_pool_eviction(Duration::from_secs(3));
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        true,
        buf.contains(
            "pingap_upstream_pool_eviction_idle_time_count{server=\"pingap\"} 1"
        ),
        "{buf}"
    );
    assert_eq!(
        true,
        buf.contains(
            "pingap_upstream_pool_eviction_idle_time_sum{server=\"pingap\"} 3"
        ),
        "{buf}"
    );
}

#[tokio::test]
async fn test_new_prometheus() {
    let headers = [
        "Host: github.com",
        "Referer: https://github.com/",
        "user-agent: pingap/0.1.1",
        "Cookie: deviceId=abc",
        "Accept: application/json",
        "X-Forwarded-For: 1.1.1.1, 2.2.2.2",
    ]
    .join("\r\n");
    let input_header =
        format!("GET /vicanso/pingap?size=1 HTTP/1.1\r\n{headers}\r\n\r\n");
    let mock_io = Builder::new().read(input_header.as_bytes()).build();

    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let p = new_prometheus("pingap").unwrap();
    p.on_request_start();
    p.on_location_matched("lo");

    p.after(
        &session,
        &Ctx {
            timing: Timing {
                created_at: Instant::now(),
                tls_handshake: Some(1),
                upstream_tcp_connect: Some(2),
                upstream_tls_handshake: Some(3),
                upstream_processing: Some(10),
                upstream_response: Some(5),
                upstream_first_body: Some(1200),
                cache_lookup: Some(11),
                cache_lock: Some(12),
                ..Default::default()
            },
            state: RequestState {
                status: Some(StatusCode::from_u16(200).unwrap()),
                payload_size: 1024,
                ..Default::default()
            },
            conn: ConnectionInfo {
                reused: true,
                ..Default::default()
            },
            features: Some(Box::new(Features {
                compression_stat: Some(CompressionStat {
                    in_bytes: 1024,
                    out_bytes: 512,
                    duration: Duration::from_millis(20),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            upstream: pingap_core::UpstreamInfo {
                name: "upstream".into(),
                location: "lo".into(),
                reused: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    // Counted once for the total and once for the matched location, and
    // the in-flight gauge is back to zero on both.
    for labels in ["location=\"\"", "location=\"lo\""] {
        assert_eq!(
            Some("1".to_string()),
            metric_value(&buf, "pingap_http_requests_total{", &[labels]),
            "{labels}: {buf}"
        );
        assert_eq!(
            Some("0".to_string()),
            metric_value(&buf, "pingap_http_requests_current{", &[labels]),
            "{labels}: {buf}"
        );
        assert_eq!(
            Some("1".to_string()),
            metric_value(
                &buf,
                "pingap_http_responses_codes{",
                &[labels, "code=\"2xx\""]
            ),
            "{labels}: {buf}"
        );
        assert_eq!(
            Some("1024".to_string()),
            metric_value(&buf, "pingap_http_received_bytes{", &[labels]),
            "{labels}: {buf}"
        );
    }
    // Upstream and cache timings reached their histograms.
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_upstream_response_time_count{",
            &["upstream=\"upstream\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("1.2".to_string()),
        metric_value(
            &buf,
            "pingap_upstream_first_body_time_sum{",
            &["upstream=\"upstream\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("1".to_string()),
        metric_value(&buf, "pingap_cache_lookup_time_count{", &[]),
        "{buf}"
    );
}

/// A request that matches no location still counts towards the totals;
/// it used to be invisible, so a flood of 404s showed up nowhere.
#[tokio::test]
async fn test_request_without_location_is_counted() {
    let input_header = "GET /nope HTTP/1.1\r\nHost: github.com\r\n\r\n";
    let mock_io = Builder::new().read(input_header.as_bytes()).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let p = new_prometheus("pingap").unwrap();
    p.on_request_start();
    p.on_location_matched("");
    p.after(&session, &Ctx::default());

    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        Some("1".to_string()),
        metric_value(&buf, "pingap_http_requests_total{", &[]),
        "{buf}"
    );
    assert_eq!(
        Some("0".to_string()),
        metric_value(&buf, "pingap_http_requests_current{", &[]),
        "{buf}"
    );
    // No status was set, so it lands in the unknown class.
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_http_responses_codes{",
            &["code=\"unknown\""]
        ),
        "{buf}"
    );
    // And no per-location series was created.
    assert_eq!(false, buf.contains("location=\"lo\""), "{buf}");
}

/// Regression: a phase that never finished still holds its start
/// marker, a negative number - a HEAD or a 204 has no body to end the
/// response phase, an upstream that never answers nothing to end the
/// processing one. The histograms took the marker for a duration: it
/// came off their sum and counted in the fastest bucket.
#[tokio::test]
async fn test_unfinished_upstream_phases_are_not_observed() {
    let mock_io = Builder::new()
        .read(b"HEAD / HTTP/1.1\r\nHost: github.com\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let p = new_prometheus("pingap").unwrap();
    let request = |processing: i32, response: i32| {
        p.on_request_start();
        p.on_location_matched("lo");
        p.after(
            &session,
            &Ctx {
                timing: Timing {
                    created_at: Instant::now(),
                    upstream_processing: Some(processing),
                    upstream_response: Some(response),
                    upstream_first_body: Some(response),
                    ..Default::default()
                },
                state: RequestState {
                    status: Some(StatusCode::OK),
                    ..Default::default()
                },
                upstream: pingap_core::UpstreamInfo {
                    name: "markers".into(),
                    location: "lo".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    };
    let value = |name: &str| {
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        metric_value(&buf, name, &["upstream=\"markers\""])
    };

    // Both phases finished: 20ms and 10ms.
    request(20, 10);
    assert_eq!(
        Some("1".to_string()),
        value("pingap_upstream_response_time_count{")
    );
    // Neither did: the markers of a start at 50ms and at 60ms.
    request(-51, -61);
    for name in [
        "pingap_upstream_processing_time",
        "pingap_upstream_response_time",
        "pingap_upstream_first_body_time",
    ] {
        assert_eq!(
            Some("1".to_string()),
            value(&format!("{name}_count{{")),
            "{name}"
        );
        let sum: f64 =
            value(&format!("{name}_sum{{")).unwrap().parse().unwrap();
        assert_eq!(true, sum > 0.0, "{name}: {sum}");
    }
}

/// The per-upstream series of an upstream that left the configuration
/// stop being exported instead of lingering with their last value.
#[test]
fn test_cache_class() {
    let label = |phase| cache_class(phase).map(|index| CACHE_LABELS[index]);
    assert_eq!(Some("hit"), label(CachePhase::Hit));
    assert_eq!(Some("miss"), label(CachePhase::Miss));
    assert_eq!(Some("expired"), label(CachePhase::Expired));
    assert_eq!(Some("stale"), label(CachePhase::Stale));
    assert_eq!(Some("stale"), label(CachePhase::StaleUpdating));
    assert_eq!(Some("revalidated"), label(CachePhase::Revalidated));
    assert_eq!(
        Some("revalidated"),
        label(CachePhase::RevalidatedNoCache(NoCacheReason::Custom("x")))
    );
    assert_eq!(Some("bypass"), label(CachePhase::Bypass));
    // Asked, and the response was not one to keep.
    assert_eq!(
        Some("uncacheable"),
        label(CachePhase::Disabled(NoCacheReason::OriginNotCache))
    );
    assert_eq!(
        Some("uncacheable"),
        label(CachePhase::Disabled(NoCacheReason::ResponseTooLarge))
    );
    // No cache was asked, or it never got to an answer.
    assert_eq!(None, label(CachePhase::Uninit));
    assert_eq!(None, label(CachePhase::CacheKey));
    assert_eq!(
        None,
        label(CachePhase::Disabled(NoCacheReason::NeverEnabled))
    );
}

/// A counter that follows a count of the process adds what the count
/// grew by, and nothing of what was there before it.
#[test]
fn test_mirrored_counter() {
    let mirrored = Mirrored::new(IntCounter::new("mirrored", "help").unwrap());
    mirrored.seen.store(40, Ordering::Relaxed);
    mirrored.follow(40);
    assert_eq!(0, mirrored.counter.get());
    mirrored.follow(43);
    assert_eq!(3, mirrored.counter.get());
    mirrored.follow(43);
    assert_eq!(3, mirrored.counter.get());
    mirrored.follow(50);
    assert_eq!(10, mirrored.counter.get());
    // A count never goes back; if it did, nothing is taken off.
    mirrored.follow(10);
    assert_eq!(10, mirrored.counter.get());
    mirrored.follow(12);
    assert_eq!(10, mirrored.counter.get());
    mirrored.follow(52);
    assert_eq!(12, mirrored.counter.get());
}

/// The exact status, the retries and the errors of an upstream, the
/// dropped access log lines, and what says which build this is.
#[tokio::test]
async fn test_status_upstream_and_process_metrics() {
    let mock_io = Builder::new()
        .read(b"GET / HTTP/1.1\r\nHost: github.com\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let p = new_prometheus("pingap").unwrap();
    let request = |status: u16, location: &str, retries: u8| {
        p.on_request_start();
        p.on_location_matched(location);
        p.after(
            &session,
            &Ctx {
                state: RequestState {
                    status: StatusCode::from_u16(status).ok(),
                    ..Default::default()
                },
                upstream: pingap_core::UpstreamInfo {
                    name: if location.is_empty() { "" } else { "up" }.into(),
                    location: location.into(),
                    retries,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    };
    request(200, "lo", 0);
    request(200, "lo", 2);
    request(404, "lo", 0);
    request(429, "other", 1);
    // Matched no location: counted for the total alone.
    request(404, "", 0);
    // Ended without a status: none to count.
    request(0, "lo", 0);
    p.on_upstream_error("up");
    p.on_upstream_error("up");
    p.on_upstream_error("");
    p.on_access_log_dropped();

    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    let value = |name: &str, labels: &[&str]| {
        metric_value(&buf, name, labels).unwrap_or_else(|| "-".to_string())
    };
    for (location, status, expected) in [
        ("lo", "200", "2"),
        ("lo", "404", "1"),
        ("other", "429", "1"),
        ("", "200", "2"),
        ("", "404", "2"),
        ("", "429", "1"),
        // Not answered there: no series, not one that reads 0.
        ("lo", "429", "-"),
        ("other", "200", "-"),
    ] {
        assert_eq!(
            expected,
            value(
                "pingap_http_responses_status{",
                &[
                    &format!("location=\"{location}\""),
                    &format!("status=\"{status}\"")
                ]
            ),
            "{location} {status}: {buf}"
        );
    }
    // The classes go on as before, the request without a status in
    // `unknown`.
    assert_eq!(
        "2",
        value(
            "pingap_http_responses_codes{",
            &["location=\"lo\"", "code=\"2xx\""]
        )
    );
    assert_eq!(
        "1",
        value(
            "pingap_http_responses_codes{",
            &["location=\"lo\"", "code=\"unknown\""]
        )
    );
    assert_eq!("3", value("pingap_upstream_retries{", &["upstream=\"up\""]));
    assert_eq!("2", value("pingap_upstream_errors{", &["upstream=\"up\""]));
    assert_eq!("1", value("pingap_access_log_dropped{", &[]));
    // No cache was asked about any of these.
    assert_eq!("-", value("pingap_cache_responses{", &[]));
    assert_eq!(
        "1",
        value(
            "pingap_build_info{",
            &[&format!("version=\"{}\"", pingap_util::get_pkg_version())]
        )
    );
    let started: u64 =
        value("pingap_start_time_seconds{", &[]).parse().unwrap();
    assert_eq!(true, started + 60 > pingap_core::now_sec());
    // There from the first scrape on, whatever the reloads were.
    for name in [
        "pingap_config_last_reload_successful{",
        "pingap_config_last_reload_success_timestamp_seconds{",
        "pingap_cache_memory_evictions{",
    ] {
        assert_eq!(false, "-" == value(name, &[]), "{name}: {buf}");
    }

    // An upstream that is gone takes its errors and retries with it.
    let stats =
        |names: &[&str]| -> HashMap<String, pingap_upstream::UpstreamStats> {
            names
                .iter()
                .map(|name| (name.to_string(), Default::default()))
                .collect()
        };
    p.forget_removed_upstreams(&stats(&["up"]));
    p.forget_removed_upstreams(&stats(&[]));
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    for name in ["pingap_upstream_retries{", "pingap_upstream_errors{"] {
        assert_eq!(None, metric_value(&buf, name, &[]), "{name}: {buf}");
    }
}

/// Regression: the series of a location were kept by name for as long
/// as the process ran, whatever became of the location.
#[test]
fn test_forget_removed_locations() {
    let p = new_prometheus("pingap").unwrap();
    let count = |p: &Prometheus, location: &str| {
        let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
        buf.lines()
            .filter(|line| line.contains(&format!("location=\"{location}\"")))
            .count()
    };
    for location in ["kept", "gone"] {
        p.on_location_matched(location);
        p.http_sent_bytes.with_label_values(&[location]).inc();
        p.http_responses_codes
            .with_label_values(&[location, "4xx"])
            .inc();
        p.http_responses_status
            .with_label_values(&[location, "404"])
            .inc();
        p.cache_responses
            .with_label_values(&[location, "hit"])
            .inc();
    }
    let kept = count(&p, "kept");
    assert_eq!(true, kept > 10, "{kept}");
    assert_eq!(kept, count(&p, "gone"));

    // A request of it is still on its way: counted when it ends, it
    // is to find the series it was counted in when it came.
    let is_configured = |name: &str| name == "kept";
    p.forget_removed_locations(is_configured, Duration::ZERO);
    assert_eq!(kept, count(&p, "gone"));
    p.with_location("gone", |series| series.requests_current.dec());
    p.forget_removed_locations(is_configured, Duration::ZERO);
    assert_eq!(0, count(&p, "gone"));
    assert_eq!(kept, count(&p, "kept"));
    assert_eq!(false, p.location_series.load().contains_key("gone"));
    // The requests of all locations are counted as before.
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_http_requests_total{",
            &["location=\"kept\""]
        )
    );

    // One of the name that comes back starts anew.
    p.on_location_matched("gone");
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_http_requests_total{",
            &["location=\"gone\""]
        )
    );
    // Nothing is gone while every location is configured.
    p.with_location("gone", |series| series.requests_current.dec());
    p.forget_removed_locations(|_| true, Duration::ZERO);
    assert_eq!(true, count(&p, "gone") > 0);

    // Not before it has been gone for a while: a request may still
    // be matched to it, by a route that is about to be replaced.
    let hour = Duration::from_secs(3600);
    p.forget_removed_locations(is_configured, hour);
    p.forget_removed_locations(is_configured, hour);
    assert_eq!(true, count(&p, "gone") > 0);
    assert_eq!(true, p.locations_gone_since.lock().contains_key("gone"));
    // Configured again meanwhile, it is not on its way out any more.
    p.forget_removed_locations(|_| true, hour);
    assert_eq!(true, p.locations_gone_since.lock().is_empty());

    // A request that was counted in series which were dropped before
    // it ended makes them anew, and leaves them below zero: dropped
    // as well.
    p.forget_removed_locations(is_configured, Duration::ZERO);
    assert_eq!(0, count(&p, "gone"));
    p.with_location("gone", |series| series.requests_current.dec());
    assert_eq!(true, count(&p, "gone") > 0);
    p.forget_removed_locations(is_configured, Duration::ZERO);
    assert_eq!(0, count(&p, "gone"));
}

#[test]
fn test_forget_removed_upstreams() {
    let p = new_prometheus("pingap").unwrap();
    p.upstream_connections.with_label_values(&["kept"]).set(1);
    p.upstream_connections.with_label_values(&["gone"]).set(2);
    p.upstream_reuses.with_label_values(&["gone"]).inc();

    let live: HashMap<String, pingap_upstream::UpstreamStats> =
        ["kept", "gone"]
            .into_iter()
            .map(|name| (name.to_string(), Default::default()))
            .collect();
    p.forget_removed_upstreams(&live);
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(true, buf.contains("upstream=\"gone\""), "{buf}");

    let live: HashMap<String, pingap_upstream::UpstreamStats> =
        HashMap::from([("kept".to_string(), Default::default())]);
    p.forget_removed_upstreams(&live);
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(false, buf.contains("upstream=\"gone\""), "{buf}");
    assert_eq!(true, buf.contains("upstream=\"kept\""), "{buf}");
}

/// The series of a location and of an upstream are found once and kept.
/// What is kept for an upstream goes when the upstream does: one that
/// comes back under its name is counted in its new series, not in ones
/// that are no longer exported. And a series still only appears once
/// it has a value.
#[tokio::test]
async fn test_series_are_kept_and_follow_removal() {
    let mock_io = Builder::new()
        .read(b"GET / HTTP/1.1\r\nHost: github.com\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();
    let p = new_prometheus("pingap").unwrap();
    let ctx = Ctx {
        state: RequestState {
            status: Some(StatusCode::OK),
            ..Default::default()
        },
        upstream: pingap_core::UpstreamInfo {
            name: "up".into(),
            location: "lo".into(),
            reused: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let request = || {
        p.on_request_start();
        p.on_location_matched("lo");
        p.after(&session, &ctx);
    };
    let metrics = || String::from_utf8(p.metrics().unwrap()).unwrap();
    let reuses = |buf: &str| {
        metric_value(buf, "pingap_upstream_reuses{", &["upstream=\"up\""])
    };

    request();
    request();
    let buf = metrics();
    assert_eq!(
        Some("2".to_string()),
        metric_value(&buf, "pingap_http_requests_total{", &["location=\"lo\""]),
        "{buf}"
    );
    assert_eq!(
        Some("2".to_string()),
        metric_value(
            &buf,
            "pingap_http_responses_codes{",
            &["location=\"lo\"", "code=\"2xx\""]
        ),
        "{buf}"
    );
    assert_eq!(Some("2".to_string()), reuses(&buf), "{buf}");
    // Nothing was sent and nothing failed: no series for either.
    assert_eq!(
        None,
        metric_value(&buf, "pingap_http_sent_bytes{", &["location=\"lo\""]),
        "{buf}"
    );
    assert_eq!(false, buf.contains("code=\"5xx\",location=\"lo\""));
    assert_eq!(
        false,
        buf.contains("pingap_upstream_tls_handshake_time"),
        "{buf}"
    );

    // The upstream leaves the configuration, and comes back.
    let live: HashMap<String, pingap_upstream::UpstreamStats> =
        HashMap::from([("up".to_string(), Default::default())]);
    p.forget_removed_upstreams(&live);
    p.forget_removed_upstreams(&HashMap::new());
    assert_eq!(None, reuses(&metrics()));
    assert_eq!(true, p.upstream_series.load().is_empty());
    request();
    assert_eq!(Some("1".to_string()), reuses(&metrics()));
}

#[test]
fn test_stream_prometheus_metrics() {
    let p = new_prometheus("pingap").unwrap();
    let name = format!("prom-stream-{}", std::process::id());
    super::super::stream_connection_open(&name);
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_stream_active_connections{",
            &[&format!("stream=\"{name}\"")]
        ),
        "{buf}"
    );

    super::super::stream_connection_close(&name, "tcp_up", "ok", 512, 1024);
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        Some("0".to_string()),
        metric_value(
            &buf,
            "pingap_stream_active_connections{",
            &[&format!("stream=\"{name}\"")]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &[
                "result=\"ok\"",
                &format!("stream=\"{name}\""),
                "upstream=\"tcp_up\"",
            ]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("512".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["direction=\"tx\"", &format!("stream=\"{name}\"")]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("1024".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["direction=\"rx\"", &format!("stream=\"{name}\"")]
        ),
        "{buf}"
    );
}

fn gather_text(p: &Prometheus) -> String {
    let encoder = TextEncoder::new();
    let mut out = Vec::new();
    encoder.encode(&p.r.gather(), &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn test_stream_prometheus_prunes_removed_streams() {
    let p = new_prometheus("pingap").unwrap();
    let metrics = crate::stream_metrics::StreamMetrics::new();

    metrics.open("kept");
    metrics.close("kept", "up_kept", "ok", 100, 200);
    metrics.open("gone");
    metrics.close("gone", "up_gone", "ok", 300, 400);

    p.refresh_stream_metrics_from(&metrics.snapshot());
    let buf = gather_text(&p);
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &["stream=\"gone\"", "upstream=\"up_gone\"", "result=\"ok\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("300".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["stream=\"gone\"", "direction=\"tx\""]
        ),
        "{buf}"
    );

    metrics.forget_removed(&["kept"]);
    p.refresh_stream_metrics_from(&metrics.snapshot());
    let buf = gather_text(&p);
    assert_eq!(false, buf.contains("stream=\"gone\""), "{buf}");
    assert_eq!(
        false,
        p.stream_connections_seen
            .lock()
            .keys()
            .any(|(s, _, _)| s == "gone")
    );
    assert_eq!(
        false,
        p.stream_bytes_seen.lock().keys().any(|(s, _)| s == "gone")
    );
    assert_eq!(false, p.stream_generations_seen.lock().contains_key("gone"));

    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &["stream=\"kept\"", "upstream=\"up_kept\"", "result=\"ok\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("100".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["stream=\"kept\"", "direction=\"tx\""]
        ),
        "{buf}"
    );
}

#[test]
fn test_stream_prometheus_recreate_same_name_across_and_between_scrapes() {
    let p = new_prometheus("pingap").unwrap();
    let metrics = crate::stream_metrics::StreamMetrics::new();

    // Part A: recreate across an intervening scrape.
    for _ in 0..3 {
        metrics.open("echo");
        metrics.close("echo", "up", "ok", 512, 1024);
    }
    p.refresh_stream_metrics_from(&metrics.snapshot());
    let buf = gather_text(&p);
    assert_eq!(
        Some("3".to_string()),
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &["stream=\"echo\"", "upstream=\"up\"", "result=\"ok\""]
        )
    );
    assert_eq!(
        Some("1536".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["stream=\"echo\"", "direction=\"tx\""]
        )
    );

    // Remove and scrape once while absent: series and seen maps are pruned.
    metrics.forget_removed(&[]);
    p.refresh_stream_metrics_from(&metrics.snapshot());
    let buf = gather_text(&p);
    assert_eq!(false, buf.contains("stream=\"echo\""), "{buf}");
    assert_eq!(true, p.stream_connections_seen.lock().is_empty());
    assert_eq!(true, p.stream_bytes_seen.lock().is_empty());

    // Recreate with the same name and record counts starting from 1.
    metrics.open("echo");
    metrics.close("echo", "up", "ok", 64, 128);
    p.refresh_stream_metrics_from(&metrics.snapshot());
    let buf = gather_text(&p);
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &["stream=\"echo\"", "upstream=\"up\"", "result=\"ok\""]
        )
    );
    assert_eq!(
        Some("64".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["stream=\"echo\"", "direction=\"tx\""]
        )
    );

    // Part B: delete and recreate between two scrapes (no intervening scrape).
    for _ in 0..4 {
        metrics.open("echo");
        metrics.close("echo", "up", "ok", 109, 218);
    }
    metrics.open("echo");
    metrics.close("echo", "old_up", "err", 0, 0);
    p.refresh_stream_metrics_from(&metrics.snapshot());
    let buf = gather_text(&p);
    assert_eq!(
        Some("5".to_string()),
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &["stream=\"echo\"", "upstream=\"up\"", "result=\"ok\""]
        )
    );
    assert_eq!(
        Some("500".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["stream=\"echo\"", "direction=\"tx\""]
        )
    );

    // Forget and recreate "echo" before the next scrape; new counts start at 1
    // and must increment immediately rather than stalling on `total > prev`.
    metrics.forget_removed(&[]);
    metrics.open("echo");
    metrics.close("echo", "up", "ok", 100, 200);
    p.refresh_stream_metrics_from(&metrics.snapshot());
    let buf = gather_text(&p);
    assert_eq!(
        Some("6".to_string()),
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &["stream=\"echo\"", "upstream=\"up\"", "result=\"ok\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("600".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["stream=\"echo\"", "direction=\"tx\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("1200".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["stream=\"echo\"", "direction=\"rx\""]
        ),
        "{buf}"
    );
    // Orphaned label from the previous generation is pruned too.
    assert_eq!(
        None,
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &["stream=\"echo\"", "upstream=\"old_up\""]
        ),
        "{buf}"
    );

    // Subsequent connections in the new generation continue incrementing.
    metrics.open("echo");
    metrics.close("echo", "up", "ok", 50, 50);
    p.refresh_stream_metrics_from(&metrics.snapshot());
    let buf = gather_text(&p);
    assert_eq!(
        Some("7".to_string()),
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &["stream=\"echo\"", "upstream=\"up\"", "result=\"ok\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("650".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["stream=\"echo\"", "direction=\"tx\""]
        ),
        "{buf}"
    );
}

#[test]
fn test_stream_prometheus_recreated_open_conn_and_stale_generation() {
    let p = new_prometheus("pingap").unwrap();

    // First connection is open before any closed-connection or byte counters arrive.
    p.refresh_stream_metrics_from(&crate::StreamMetricsSnapshot {
        active: vec![("edge".to_string(), 1)],
        connections: vec![],
        bytes: vec![],
        generations: vec![("edge".to_string(), 2)],
    });
    let buf = gather_text(&p);
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_stream_active_connections{",
            &["stream=\"edge\""]
        ),
        "{buf}"
    );
    assert_eq!(
        None,
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &["stream=\"edge\""]
        ),
        "{buf}"
    );
    assert_eq!(
        None,
        metric_value(&buf, "pingap_stream_bytes_total{", &["stream=\"edge\""]),
        "{buf}"
    );

    // Current generation 2 records traffic.
    p.refresh_stream_metrics_from(&crate::StreamMetricsSnapshot {
        active: vec![("edge".to_string(), 2)],
        connections: vec![(
            ("edge".to_string(), "up1".to_string(), "ok".to_string()),
            3,
        )],
        bytes: vec![(("edge".to_string(), "tx"), 42)],
        generations: vec![("edge".to_string(), 2)],
    });
    let buf = gather_text(&p);
    assert_eq!(
        Some("2".to_string()),
        metric_value(
            &buf,
            "pingap_stream_active_connections{",
            &["stream=\"edge\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("3".to_string()),
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &["stream=\"edge\"", "upstream=\"up1\"", "result=\"ok\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("42".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["stream=\"edge\"", "direction=\"tx\""]
        ),
        "{buf}"
    );

    // Stale snapshot (generation 1 < seen 2) is ignored for active, connections, and bytes.
    p.refresh_stream_metrics_from(&crate::StreamMetricsSnapshot {
        active: vec![("edge".to_string(), 99)],
        connections: vec![(
            ("edge".to_string(), "up1".to_string(), "ok".to_string()),
            500,
        )],
        bytes: vec![(("edge".to_string(), "tx"), 999)],
        generations: vec![("edge".to_string(), 1)],
    });
    let buf = gather_text(&p);
    assert_eq!(
        None,
        metric_value(
            &buf,
            "pingap_stream_active_connections{",
            &["stream=\"edge\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("3".to_string()),
        metric_value(
            &buf,
            "pingap_stream_connections_total{",
            &["stream=\"edge\"", "upstream=\"up1\"", "result=\"ok\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("42".to_string()),
        metric_value(
            &buf,
            "pingap_stream_bytes_total{",
            &["stream=\"edge\"", "direction=\"tx\""]
        ),
        "{buf}"
    );
}

#[test]
fn test_upstream_backend_healthy_metrics() {
    type UpstreamEntryList = Vec<(String, Arc<pingap_upstream::Upstream>)>;
    struct TestUpstreams(Arc<Mutex<UpstreamEntryList>>);
    impl UpstreamProvider for TestUpstreams {
        fn get(&self, name: &str) -> Option<Arc<pingap_upstream::Upstream>> {
            self.0
                .lock()
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }
        fn list(&self) -> Vec<(String, Arc<pingap_upstream::Upstream>)> {
            self.0.lock().clone()
        }
    }

    let conf = pingap_config::UpstreamConf {
        addrs: vec!["127.0.0.1:9001".to_string(), "127.0.0.1:9002".to_string()],
        ..Default::default()
    };
    let up =
        Arc::new(pingap_upstream::Upstream::new("api", &conf, None).unwrap());
    let backends = up.get_backends().unwrap();
    for backend in backends.get_backend().iter() {
        if backend.addr.to_string() == "127.0.0.1:9002" {
            backends.set_enable(backend, false);
        }
    }
    let provider =
        TestUpstreams(Arc::new(Mutex::new(vec![("api".to_string(), up)])));
    let p = new_prometheus("pingap").unwrap();
    p.refresh_upstream_backend_metrics_from(&provider);

    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_upstream_backend_healthy{",
            &["upstream=\"api\"", "backend=\"127.0.0.1:9001\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("0".to_string()),
        metric_value(
            &buf,
            "pingap_upstream_backend_healthy{",
            &["upstream=\"api\"", "backend=\"127.0.0.1:9002\""]
        ),
        "{buf}"
    );

    // Removing the upstream drops its backend health series.
    provider.0.lock().clear();
    p.refresh_upstream_backend_metrics_from(&provider);
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        None,
        metric_value(
            &buf,
            "pingap_upstream_backend_healthy{",
            &["upstream=\"api\""]
        ),
        "{buf}"
    );
}

#[test]
fn test_certificate_expiry_metrics() {
    struct TestCertProvider(Arc<ArcSwap<DynamicCertificates>>);
    impl CertificateProvider for TestCertProvider {
        fn get(
            &self,
            sni: &str,
        ) -> Option<Arc<pingap_certificate::TlsCertificate>> {
            self.0.load().get(sni).cloned()
        }
        fn list(&self) -> Arc<DynamicCertificates> {
            self.0.load().clone()
        }
        fn store(&self, data: DynamicCertificates) {
            self.0.store(Arc::new(data));
        }
    }

    let make_cert = |name: Option<&str>, not_after: i64| {
        Arc::new(pingap_certificate::TlsCertificate {
            name: name.map(str::to_string),
            info: Some(pingap_certificate::Certificate {
                not_after,
                ..Default::default()
            }),
            ..Default::default()
        })
    };

    let p = new_prometheus("pingap").unwrap();
    let now = 2_000_000_000_i64;
    let mut certs = DynamicCertificates::new();
    // Same certificate name serving two domains is deduplicated.
    let valid_cert = make_cert(Some("site"), now + 3600);
    certs.insert("a.example.com".to_string(), valid_cert.clone());
    certs.insert("b.example.com".to_string(), valid_cert);
    // Expired certificate yields negative remaining seconds.
    certs.insert(
        "expired.example.com".to_string(),
        make_cert(Some("old"), now - 120),
    );
    // Unparsed entry without `info` is skipped.
    certs.insert(
        "broken.example.com".to_string(),
        Arc::new(pingap_certificate::TlsCertificate::default()),
    );

    p.refresh_certificate_metrics_from(&certs, now);
    let encoder = TextEncoder::new();
    let mut out = Vec::new();
    encoder.encode(&p.r.gather(), &mut out).unwrap();
    let buf = String::from_utf8(out).unwrap();
    assert_eq!(
        Some((now + 3600).to_string()),
        metric_value(
            &buf,
            "pingap_certificate_not_after_seconds{",
            &["name=\"site\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("3600".to_string()),
        metric_value(
            &buf,
            "pingap_certificate_remaining_seconds{",
            &["name=\"site\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some((now - 120).to_string()),
        metric_value(
            &buf,
            "pingap_certificate_not_after_seconds{",
            &["name=\"old\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("-120".to_string()),
        metric_value(
            &buf,
            "pingap_certificate_remaining_seconds{",
            &["name=\"old\""]
        ),
        "{buf}"
    );
    assert_eq!(false, buf.contains("broken.example.com"), "{buf}");

    // Removed certificates are cleared on the next refresh, and provider registration works via gather().
    let provider_store =
        Arc::new(ArcSwap::from_pointee(DynamicCertificates::new()));
    let provider = Arc::new(TestCertProvider(provider_store.clone()));
    set_metrics_certificate_provider(provider.clone());
    let mut live = DynamicCertificates::new();
    live.insert(
        "live.example.com".to_string(),
        make_cert(Some("live"), pingap_core::now_sec() as i64 + 600),
    );
    provider.store(live);
    let scraped = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        None,
        metric_value(
            &scraped,
            "pingap_certificate_not_after_seconds{",
            &["name=\"old\""]
        ),
        "{scraped}"
    );
    assert_eq!(
        true,
        metric_value(
            &scraped,
            "pingap_certificate_not_after_seconds{",
            &["name=\"live\""]
        )
        .is_some(),
        "{scraped}"
    );
    provider.store(DynamicCertificates::new());
}

#[test]
fn test_sharded_histograms_flush_exact_counts() {
    let p = Arc::new(new_prometheus("pingap").unwrap());
    let threads = 8usize;
    let per_thread = 500usize;
    let barrier = Arc::new(std::sync::Barrier::new(threads));

    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let p = p.clone();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let session = rt.block_on(async {
                let mock_io = Builder::new()
                    .read(b"GET / HTTP/1.1\r\nHost: github.com\r\n\r\n")
                    .build();
                let mut session = Session::new_h1(Box::new(mock_io));
                session.read_request().await.unwrap();
                session
            });
            let ctx = Ctx {
                timing: Timing {
                    created_at: Instant::now(),
                    tls_handshake: Some(10),
                    upstream_tcp_connect: Some(20),
                    upstream_tls_handshake: Some(30),
                    upstream_processing: Some(40),
                    upstream_response: Some(50),
                    upstream_first_body: Some(60),
                    cache_lookup: Some(5),
                    cache_lock: Some(15),
                    ..Default::default()
                },
                state: RequestState {
                    status: Some(StatusCode::OK),
                    payload_size: 2048,
                    ..Default::default()
                },
                features: Some(Box::new(Features {
                    compression_stat: Some(CompressionStat {
                        in_bytes: 2048,
                        out_bytes: 1024,
                        duration: Duration::from_millis(1),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
                upstream: pingap_core::UpstreamInfo {
                    name: "up".into(),
                    location: "lo".into(),
                    ..Default::default()
                },
                ..Default::default()
            };
            barrier.wait();
            for _ in 0..per_thread {
                p.on_request_start();
                p.on_location_matched("lo");
                p.after(&session, &ctx);
                p.observe_upstream_pool_eviction(Duration::from_millis(100));
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let total = threads * per_thread;
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    let assert_hist = |name: &str, labels: &[&str], expected_sum: f64| {
        let count = metric_value(&buf, &format!("{name}_count{{"), labels)
            .unwrap_or_else(|| panic!("missing {name}_count {labels:?}: {buf}"))
            .parse::<usize>()
            .unwrap();
        assert_eq!(total, count, "{name} {labels:?}");
        let sum = metric_value(&buf, &format!("{name}_sum{{"), labels)
            .unwrap_or_else(|| panic!("missing {name}_sum {labels:?}: {buf}"))
            .parse::<f64>()
            .unwrap();
        assert!(
            (sum - expected_sum).abs() < 1e-6,
            "{name} {labels:?}: got {sum}, expected {expected_sum}"
        );
    };

    for loc in ["location=\"\"", "location=\"lo\""] {
        assert_hist("pingap_http_received", &[loc], total as f64 * 2.0);
        assert_eq!(
            Some(total.to_string()),
            metric_value(&buf, "pingap_http_sent_count{", &[loc]),
            "{loc}: {buf}"
        );
        assert_eq!(
            Some(total.to_string()),
            metric_value(&buf, "pingap_http_response_time_count{", &[loc]),
            "{loc}: {buf}"
        );
    }
    assert_hist(
        "pingap_upstream_tcp_connect_time",
        &["upstream=\"up\""],
        total as f64 * 0.02,
    );
    assert_hist(
        "pingap_upstream_tls_handshake_time",
        &["upstream=\"up\""],
        total as f64 * 0.03,
    );
    assert_hist(
        "pingap_upstream_processing_time",
        &["upstream=\"up\""],
        total as f64 * 0.04,
    );
    assert_hist(
        "pingap_upstream_response_time",
        &["upstream=\"up\""],
        total as f64 * 0.05,
    );
    assert_hist(
        "pingap_upstream_first_body_time",
        &["upstream=\"up\""],
        total as f64 * 0.06,
    );
    assert_hist("pingap_tls_handshake_time", &[], total as f64 * 0.01);
    assert_hist("pingap_cache_lookup_time", &[], total as f64 * 0.005);
    assert_hist("pingap_cache_lock_time", &[], total as f64 * 0.015);
    assert_hist("pingap_compression_ratio", &[], total as f64 * 2.0);
    assert_hist(
        "pingap_upstream_pool_eviction_idle_time",
        &[],
        total as f64 * 0.1,
    );

    // Dropping a `ShardedHistogram` flushes remaining observations too.
    let drop_hist =
        new_histogram("drop", "test_drop_flush", "help", &[1.0]).unwrap();
    let sharded = ShardedHistogram::new(drop_hist.clone());
    sharded.observe(0.5);
    assert_eq!(0, drop_hist.get_sample_count());
    drop(sharded);
    assert_eq!(1, drop_hist.get_sample_count());
}

#[tokio::test]
async fn test_prometheus_push_service_and_metric_error_paths() {
    use pingora::services::background::BackgroundService;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let p = Arc::new(new_prometheus("push-srv").unwrap());

    assert_eq!(
        true,
        new_prometheus_push_service("bad", "not a valid url", p.clone())
            .is_err()
    );
    assert_eq!(true, new_int_counter("s", "", "h").is_err());
    assert_eq!(true, new_int_gauge("s", "", "h").is_err());
    assert_eq!(true, new_int_counter_vec("s", "", "h", &["k"]).is_err());
    assert_eq!(true, new_int_gauge_vec("s", "", "h", &["k"]).is_err());
    assert_eq!(true, new_gauge_vec("s", "", "h", &["k"]).is_err());
    assert_eq!(true, new_histogram("s", "", "h", &[1.0]).is_err());
    assert_eq!(
        true,
        new_histogram_vec("s", "", "h", &["k"], &[1.0]).is_err()
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::<(String, usize)>::new()));
    let reqs_bg = requests.clone();

    let server = std::thread::spawn(move || {
        for (idx, stream) in listener.incoming().take(2).enumerate() {
            let mut stream = stream.unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) =
                        raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let head = String::from_utf8_lossy(&raw[..pos + 4]);
                    for line in head.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && raw.len() >= end + content_len
                {
                    break;
                }
            }
            let head = String::from_utf8_lossy(
                &raw[..header_end.unwrap_or(raw.len())],
            )
            .to_string();
            let body_len =
                raw.len().saturating_sub(header_end.unwrap_or(raw.len()));
            reqs_bg.lock().unwrap().push((head, body_len));
            let status = if idx == 0 {
                "200 OK"
            } else {
                "500 Internal Server Error"
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    let push_url = format!(
        "http://alice:s3cret@{addr}/metrics/job/{HOST_NAME_TAG}?interval=120s"
    );
    let task =
        new_prometheus_push_service("push-ok", &push_url, p.clone()).unwrap();
    // count=1 does not match offset=2: skipped without HTTP push.
    assert_eq!(true, task.execute(1).await.unwrap());
    assert_eq!(0, requests.lock().unwrap().len());
    // count=2 pushes 200 OK; count=4 pushes 500 Internal Server Error.
    assert_eq!(true, task.execute(2).await.unwrap());
    assert_eq!(true, task.execute(4).await.unwrap());
    server.join().unwrap();

    {
        let captured = requests.lock().unwrap();
        assert_eq!(2, captured.len());
        let expected_path = format!("/metrics/job/{}", get_hostname());
        assert_eq!(true, captured[0].0.contains(&expected_path));
        assert_eq!(
            true,
            captured[0]
                .0
                .to_ascii_lowercase()
                .contains("authorization: basic ")
        );
        assert_eq!(true, captured[0].1 > 0);
    }

    // Connection-refused error path is logged and still returns Ok(true).
    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let closed_task = new_prometheus_push_service(
        "push-err",
        &format!("http://{closed_addr}/metrics"),
        p,
    )
    .unwrap();
    assert_eq!(true, closed_task.execute(0).await.unwrap());

    assert!(parse_push_metrics_target("ftp://prom.test/metrics").is_err());

    // Dynamic PrometheusPushService: dormant -> push A -> retarget push B -> dormant.
    let spawn_capture_server = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let (stop_flag, stop_rx) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            loop {
                if stop_rx.try_recv().is_ok() {
                    break;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf);
                        hits_bg.fetch_add(1, Ordering::Relaxed);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        let _ = stream.flush();
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    },
                    Err(_) => break,
                }
            }
        });
        (addr, hits, stop_flag, handle)
    };

    let (addr_a, hits_a, stop_a, th_a) = spawn_capture_server();
    let (addr_b, hits_b, stop_b, th_b) = spawn_capture_server();

    let prom_cell = Arc::new(OnceLock::new());
    let handle = PrometheusPushHandle::new(None);
    let svc =
        PrometheusPushService::new("dyn", prom_cell.clone(), handle.clone());
    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let svc_task = tokio::spawn(async move {
        svc.start(sd_rx).await;
    });

    // Dormant: initialize metrics cell but keep target=None -> zero pushes.
    let _ = prom_cell.set(Arc::new(new_prometheus("dyn").unwrap()));
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(0, hits_a.load(Ordering::Relaxed));

    // Activate push target A with a long interval; Notify wakes and pushes right away.
    let target_a = parse_push_metrics_target(&format!(
        "http://{addr_a}/metrics/job/a?interval=30s"
    ))
    .unwrap();
    handle.update(Some(target_a));
    let deadline = Instant::now() + Duration::from_secs(2);
    while hits_a.load(Ordering::Relaxed) == 0 {
        assert!(Instant::now() < deadline, "timed out waiting push A");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Retarget to B while A was sleeping its 30s interval.
    let target_b = parse_push_metrics_target(&format!(
        "http://{addr_b}/metrics/job/b?interval=30s"
    ))
    .unwrap();
    handle.update(Some(target_b));
    let deadline = Instant::now() + Duration::from_secs(2);
    while hits_b.load(Ordering::Relaxed) == 0 {
        assert!(Instant::now() < deadline, "timed out waiting push B");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let a_before_pause = hits_a.load(Ordering::Relaxed);

    // Disable push again and confirm clean shutdown.
    handle.update(None);
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(a_before_pause, hits_a.load(Ordering::Relaxed));
    let _ = sd_tx.send(true);
    let _ = svc_task.await;
    let _ = stop_a.send(());
    let _ = stop_b.send(());
    let _ = th_a.join();
    let _ = th_b.join();
}

#[test]
fn test_parse_push_metrics_target_auth_hostname_and_handle_noop() {
    let target = parse_push_metrics_target(
        " https://prom_u:s3cr3t@127.0.0.1:9443/metrics/job/$HOSTNAME?interval=15s ",
    )
    .unwrap();
    assert_eq!("prom_u", target.username);
    assert_eq!(Some("s3cr3t".to_string()), target.password);
    assert_eq!(Duration::from_secs(15), target.interval);
    assert_eq!(
        true,
        target
            .url
            .starts_with("https://127.0.0.1:9443/metrics/job/")
    );
    assert_eq!(false, target.url.contains("prom_u"));
    assert_eq!(false, target.url.contains("s3cr3t"));
    assert_eq!(false, target.url.contains("$HOSTNAME"));
    assert_eq!(true, target.url.contains(pingap_core::get_hostname()));

    let handle = PrometheusPushHandle::new(None);
    handle.update(None);
    assert_eq!(0, handle.version.load(Ordering::Acquire));

    handle.update(Some(target.clone()));
    assert_eq!(1, handle.version.load(Ordering::Acquire));

    // Re-applying an equal PushMetricsTarget must be a no-op.
    handle.update(Some(target));
    assert_eq!(1, handle.version.load(Ordering::Acquire));

    let other = parse_push_metrics_target(
        "https://127.0.0.1:9444/metrics/job/other?interval=30s",
    )
    .unwrap();
    handle.update(Some(other));
    assert_eq!(2, handle.version.load(Ordering::Acquire));
}

#[tokio::test]
async fn test_llm_token_counters_and_cleanup() {
    let mock_io = Builder::new()
        .read(b"POST /v1/chat HTTP/1.1\r\nHost: api.example\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let p = new_prometheus("pingap").unwrap();
    let send_usage = |loc: &str, up: &str, prompt: u64, comp: u64| {
        p.on_request_start();
        p.on_location_matched(loc);
        p.after(
            &session,
            &Ctx {
                state: RequestState {
                    status: Some(StatusCode::OK),
                    ..Default::default()
                },
                upstream: pingap_core::UpstreamInfo {
                    name: up.into(),
                    location: loc.into(),
                    ..Default::default()
                },
                features: Some(Box::new(Features {
                    llm_usage: Some(pingap_core::LlmTokenUsage {
                        prompt_tokens: Some(prompt),
                        completion_tokens: Some(comp),
                        total_tokens: Some(prompt + comp),
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            },
        );
    };

    send_usage("chat_kept", "openai_kept", 120, 45);
    send_usage("chat_kept", "openai_kept", 30, 15);
    send_usage("chat_kept", "openai_gone", 10, 5);
    send_usage("chat_gone", "openai_kept", 70, 20);

    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        Some("150".to_string()),
        metric_value(
            &buf,
            "pingap_llm_tokens_total{",
            &[
                "location=\"chat_kept\"",
                "upstream=\"openai_kept\"",
                "kind=\"prompt\""
            ]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("60".to_string()),
        metric_value(
            &buf,
            "pingap_llm_tokens_total{",
            &[
                "location=\"chat_kept\"",
                "upstream=\"openai_kept\"",
                "kind=\"completion\""
            ]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("10".to_string()),
        metric_value(
            &buf,
            "pingap_llm_tokens_total{",
            &[
                "location=\"chat_kept\"",
                "upstream=\"openai_gone\"",
                "kind=\"prompt\""
            ]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("70".to_string()),
        metric_value(
            &buf,
            "pingap_llm_tokens_total{",
            &[
                "location=\"chat_gone\"",
                "upstream=\"openai_kept\"",
                "kind=\"prompt\""
            ]
        ),
        "{buf}"
    );

    // Removing a location drops its LLM token series.
    p.forget_removed_locations(|loc| loc == "chat_kept", Duration::ZERO);
    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        None,
        metric_value(
            &buf,
            "pingap_llm_tokens_total{",
            &["location=\"chat_gone\""]
        ),
        "{buf}"
    );
    assert_eq!(false, p.llm_tokens_series.load().contains_key("chat_gone"));

    // Removing an upstream drops its LLM token series across kept locations.
    let both: HashMap<String, pingap_upstream::UpstreamStats> = [
        ("openai_kept".to_string(), Default::default()),
        ("openai_gone".to_string(), Default::default()),
    ]
    .into_iter()
    .collect();
    p.forget_removed_upstreams(&both);
    let only_kept: HashMap<String, pingap_upstream::UpstreamStats> =
        [("openai_kept".to_string(), Default::default())]
            .into_iter()
            .collect();
    p.forget_removed_upstreams(&only_kept);

    let buf = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        None,
        metric_value(
            &buf,
            "pingap_llm_tokens_total{",
            &["upstream=\"openai_gone\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("150".to_string()),
        metric_value(
            &buf,
            "pingap_llm_tokens_total{",
            &[
                "location=\"chat_kept\"",
                "upstream=\"openai_kept\"",
                "kind=\"prompt\""
            ]
        ),
        "{buf}"
    );
}

#[tokio::test]
async fn test_record_llm_tokens_partial_and_zero_counts() {
    let input = b"GET / HTTP/1.1\r\nHost: ai.test\r\n\r\n";
    let mock_io = Builder::new().read(input).build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    let p = new_prometheus("pingap").unwrap();
    let send = |usage: pingap_core::LlmTokenUsage| {
        p.on_request_start();
        p.on_location_matched("loc");
        p.after(
            &session,
            &Ctx {
                state: RequestState {
                    status: Some(StatusCode::OK),
                    ..Default::default()
                },
                upstream: pingap_core::UpstreamInfo {
                    name: "up".into(),
                    location: "loc".into(),
                    ..Default::default()
                },
                features: Some(Box::new(Features {
                    llm_usage: Some(usage),
                    ..Default::default()
                })),
                ..Default::default()
            },
        );
    };

    send(pingap_core::LlmTokenUsage {
        prompt_tokens: None,
        completion_tokens: None,
        total_tokens: None,
    });
    send(pingap_core::LlmTokenUsage {
        prompt_tokens: Some(0),
        completion_tokens: Some(0),
        total_tokens: Some(0),
    });
    let empty = gather_text(&p);
    assert_eq!(
        None,
        metric_value(&empty, "pingap_llm_tokens_total{", &[]),
        "{empty}"
    );

    send(pingap_core::LlmTokenUsage {
        prompt_tokens: Some(40),
        completion_tokens: None,
        total_tokens: Some(40),
    });
    let prompt_only = gather_text(&p);
    assert_eq!(
        Some("40".to_string()),
        metric_value(
            &prompt_only,
            "pingap_llm_tokens_total{",
            &["location=\"loc\"", "upstream=\"up\"", "kind=\"prompt\""]
        ),
        "{prompt_only}"
    );
    assert_eq!(
        None,
        metric_value(
            &prompt_only,
            "pingap_llm_tokens_total{",
            &["location=\"loc\"", "upstream=\"up\"", "kind=\"completion\""]
        ),
        "{prompt_only}"
    );

    send(pingap_core::LlmTokenUsage {
        prompt_tokens: None,
        completion_tokens: Some(12),
        total_tokens: Some(12),
    });
    let both = gather_text(&p);
    assert_eq!(
        Some("40".to_string()),
        metric_value(
            &both,
            "pingap_llm_tokens_total{",
            &["location=\"loc\"", "upstream=\"up\"", "kind=\"prompt\""]
        ),
        "{both}"
    );
    assert_eq!(
        Some("12".to_string()),
        metric_value(
            &both,
            "pingap_llm_tokens_total{",
            &["location=\"loc\"", "upstream=\"up\"", "kind=\"completion\""]
        ),
        "{both}"
    );
}

#[test]
fn test_credential_pool_prometheus_keys_and_reset() {
    struct MockPool {
        healthy: AtomicU64,
        cooled: AtomicU64,
    }
    impl pingap_core::CredentialPoolMetricsSource for MockPool {
        fn snapshot(
            &self,
            _now_ms: u64,
        ) -> pingap_core::CredentialPoolHealthSnapshot {
            pingap_core::CredentialPoolHealthSnapshot {
                healthy: self.healthy.load(Ordering::Relaxed),
                cooled: self.cooled.load(Ordering::Relaxed),
            }
        }
    }

    let p = new_prometheus("pingap").unwrap();
    p.refresh_credential_pool_metrics_from(&[(
        "openai_pool".to_string(),
        pingap_core::CredentialPoolHealthSnapshot {
            healthy: 3,
            cooled: 1,
        },
    )]);
    let buf = gather_text(&p);
    assert_eq!(
        Some("3".to_string()),
        metric_value(
            &buf,
            "pingap_credential_pool_keys{",
            &["pool=\"openai_pool\"", "state=\"healthy\""]
        ),
        "{buf}"
    );
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &buf,
            "pingap_credential_pool_keys{",
            &["pool=\"openai_pool\"", "state=\"cooled\""]
        ),
        "{buf}"
    );

    // Scrape reset drops pools that disappear.
    p.refresh_credential_pool_metrics_from(&[]);
    let buf = gather_text(&p);
    assert_eq!(
        None,
        metric_value(
            &buf,
            "pingap_credential_pool_keys{",
            &["pool=\"openai_pool\""]
        ),
        "{buf}"
    );

    // Live global registry + Weak pruning path via gather() / metrics().
    let pool_id = format!("prom_live_pool_{}", std::process::id());
    let live_pool = Arc::new(MockPool {
        healthy: AtomicU64::new(2),
        cooled: AtomicU64::new(1),
    });
    pingap_core::register_credential_pool_metrics(
        pool_id.clone(),
        Arc::downgrade(&live_pool)
            as std::sync::Weak<dyn pingap_core::CredentialPoolMetricsSource>,
    );
    let scraped = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        Some("2".to_string()),
        metric_value(
            &scraped,
            "pingap_credential_pool_keys{",
            &[&format!("pool=\"{pool_id}\""), "state=\"healthy\""]
        ),
        "{scraped}"
    );
    assert_eq!(
        Some("1".to_string()),
        metric_value(
            &scraped,
            "pingap_credential_pool_keys{",
            &[&format!("pool=\"{pool_id}\""), "state=\"cooled\""]
        ),
        "{scraped}"
    );

    drop(live_pool);
    let scraped_after = String::from_utf8(p.metrics().unwrap()).unwrap();
    assert_eq!(
        None,
        metric_value(
            &scraped_after,
            "pingap_credential_pool_keys{",
            &[&format!("pool=\"{pool_id}\""), "state=\"healthy\""]
        ),
        "{scraped_after}"
    );
}
