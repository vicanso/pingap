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

use super::tests::{
    MapProvider, RecordingNotification, listening, peer_after, request_session,
    spawn_http_server, spawn_stalling_server,
};
use super::{PeerAttempt, Upstream, UpstreamConf};
use crate::slow_start::SLOW_START_FULL_BPS;
use http::StatusCode;
use pingap_core::{InflightGuard, UpstreamInstance};
use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
use pingora::proxy::Session;
use pingora::upstreams::peer::Peer;
use pretty_assertions::assert_eq;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio_test::io::Builder;

#[tokio::test]
async fn test_endpoint_refresh_preserves_state_slow_start_and_gates_dead_added()
{
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sender: Arc<pingap_core::NotificationSender> =
        Arc::new(Box::new(RecordingNotification {
            events: events.clone(),
        }));

    let alive1_ok = Arc::new(AtomicBool::new(true));
    let alive1_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let alive1 =
        spawn_http_server(alive1_ok.clone(), alive1_hits.clone()).await;

    let alive2_ok = Arc::new(AtomicBool::new(true));
    let alive2_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let alive2 =
        spawn_http_server(alive2_ok.clone(), alive2_hits.clone()).await;

    let slow_dead_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let slow_dead = spawn_stalling_server(slow_dead_hits.clone()).await;

    let added_ok = Arc::new(AtomicBool::new(true));
    let added_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let added_healthy =
        spawn_http_server(added_ok.clone(), added_hits.clone()).await;

    let added_dead_ok = Arc::new(AtomicBool::new(false));
    let added_dead_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let added_dead =
        spawn_http_server(added_dead_ok.clone(), added_dead_hits.clone()).await;

    let added_dead2_ok = Arc::new(AtomicBool::new(false));
    let added_dead2_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let added_dead2 =
        spawn_http_server(added_dead2_ok.clone(), added_dead2_hits.clone())
            .await;

    let hc_url = "http://127.0.0.1/?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2".to_string();
    let mut conf = UpstreamConf {
        addrs: vec![alive1.clone(), alive2.clone(), slow_dead.clone()],
        algo: Some("least_conn".to_string()),
        slow_start: Some(Duration::from_secs(30)),
        health_check: Some(hc_url.clone()),
        circuit_break_max_consecutive_failures: Some(2),
        circuit_break_open_duration: Some(Duration::from_secs(30)),
        enable_backend_stats: Some(true),
        enable_tracer: Some(true),
        ..Default::default()
    };

    let old_up =
        Arc::new(Upstream::new("api", &conf, Some(sender.clone())).unwrap());
    old_up.run_health_check().await.unwrap();
    assert_eq!(1, slow_dead_hits.load(Ordering::Relaxed));

    // Seed runtime state on surviving & departed backends.
    old_up.processing.store(7, Ordering::Relaxed);
    let backends_snapshot = old_up.get_backends().unwrap().get_backend();
    let b_alive1 = backends_snapshot
        .iter()
        .find(|b| b.addr.to_string() == alive1)
        .unwrap()
        .clone();
    let b_slow_dead = backends_snapshot
        .iter()
        .find(|b| b.addr.to_string() == slow_dead)
        .unwrap()
        .clone();
    assert!(old_up.get_backends().unwrap().ready(&b_alive1));
    assert!(!old_up.get_backends().unwrap().ready(&b_slow_dead));

    let inflight_guard = old_up
        .least_conn
        .as_ref()
        .unwrap()
        .of(&b_alive1, &backends_snapshot);
    inflight_guard.store(3, Ordering::Relaxed);
    let stats = old_up.backend_stats.as_ref().unwrap();
    let cb = old_up.circuit_breaker_states.as_ref().unwrap();
    stats.on_transport_failure(&alive1);
    cb.update_state_after_request(&alive1, true, stats);
    stats.on_transport_failure(&alive1);
    cb.update_state_after_request(&alive1, true, stats);
    stats.on_transport_failure(&alive2);
    cb.update_state_after_request(&alive2, true, stats);
    assert_eq!(1, cb.get_state_code(&alive1));
    {
        use pingora::upstreams::peer::Tracing;
        let tracer = old_up.peer_tracer.as_ref().unwrap();
        for _ in 0..4 {
            tracer.on_connected();
        }
    }

    let provider = Arc::new(MapProvider(HashMap::from([(
        "api".to_string(),
        old_up.clone(),
    )])));
    events.lock().unwrap().clear();

    conf.addrs = vec![
        alive1.clone(),
        slow_dead.clone(),
        added_healthy.clone(),
        added_dead.clone(),
        added_dead2.clone(),
    ];
    let prepared = crate::prepare_upstreams(
        &HashMap::from([("api".to_string(), conf)]),
        provider,
        Some(sender),
    )
    .unwrap();
    let (upstreams, updated) = prepared.activate().await;
    assert_eq!(vec!["api".to_string()], updated);
    let new_up = upstreams.get("api").unwrap().clone();

    // Same Arc<Upstream> instance mutated in place.
    assert!(Arc::ptr_eq(&old_up, &new_up));
    // Surviving slow/dead backend was NEVER re-probed.
    assert_eq!(1, slow_dead_hits.load(Ordering::Relaxed));

    // Departed `alive2` removed and pruned immediately.
    let lb_backends = new_up.get_backends().unwrap();
    let new_set = lb_backends.get_backend();
    assert!(!new_set.iter().any(|b| b.addr.to_string() == alive2));
    assert_eq!(0, stats.get_consecutive_failures(&alive2));
    assert_eq!(0, cb.get_state_code(&alive2));

    // Surviving `alive1` kept all state and stays warm at 100%.
    assert_eq!(7, new_up.processing.load(Ordering::Relaxed));
    assert_eq!(3, new_up.least_conn.as_ref().unwrap().load(&b_alive1));
    assert_eq!(2, stats.get_consecutive_failures(&alive1));
    assert_eq!(1, cb.get_state_code(&alive1));
    assert_eq!(4, new_up.connected().unwrap());
    let ss = new_up.slow_start.as_ref().unwrap();
    assert_eq!(SLOW_START_FULL_BPS, ss.ramp_bps(&b_alive1.addr));

    // Added healthy backend is ready and ramping via slow_start.
    let b_added_healthy = new_set
        .iter()
        .find(|b| b.addr.to_string() == added_healthy)
        .unwrap()
        .clone();
    assert!(lb_backends.ready(&b_added_healthy));
    assert!(ss.ramp_bps(&b_added_healthy.addr) < SLOW_START_FULL_BPS);

    // Added failing backends start unready and emitted one unhealthy notice each.
    let b_added_dead = new_set
        .iter()
        .find(|b| b.addr.to_string() == added_dead)
        .unwrap()
        .clone();
    let b_added_dead2 = new_set
        .iter()
        .find(|b| b.addr.to_string() == added_dead2)
        .unwrap()
        .clone();
    assert!(!lb_backends.ready(&b_added_dead));
    assert!(!lb_backends.ready(&b_added_dead2));
    let count_status_msgs = |addr: &str, needle: &str| -> usize {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, _, msg)| msg.contains(needle) && msg.contains(addr))
            .count()
    };
    assert_eq!(1, count_status_msgs(&added_dead, "becomes unhealthy"));
    assert_eq!(1, count_status_msgs(&added_dead2, "becomes unhealthy"));

    // `added_dead` recovers after 2 consecutive passes; `added_dead2` fails
    // twice so Pingora flips Health false WITHOUT a duplicate unhealthy notice.
    added_dead_ok.store(true, Ordering::Relaxed);
    new_up.check_backends().await;
    // Pass #1 of 2: still gated!
    assert!(!lb_backends.ready(&b_added_dead));
    assert!(!lb_backends.ready(&b_added_dead2));
    assert_eq!(0, count_status_msgs(&added_dead, "becomes healthy"));

    new_up.check_backends().await;
    // Pass #2 of 2: `added_dead` graduates and enters slow_start.
    assert!(lb_backends.ready(&b_added_dead));
    assert!(!new_up.gate.is_gated(&b_added_dead.addr));
    assert!(ss.ramp_bps(&b_added_dead.addr) < SLOW_START_FULL_BPS);
    assert_eq!(1, count_status_msgs(&added_dead, "becomes healthy"));
    // `added_dead2` failed twice -> handed off to Pingora Health, NO duplicate notice.
    assert!(!lb_backends.ready(&b_added_dead2));
    assert!(!new_up.gate.is_gated(&b_added_dead2.addr));
    assert_eq!(1, count_status_msgs(&added_dead2, "becomes unhealthy"));
}

#[tokio::test]
async fn test_endpoint_refresh_weight_change_preserves_health() {
    let (_listeners, addrs) = listening(1);
    let dead_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let alive = addrs[0].clone();

    let mut conf = UpstreamConf {
        addrs: vec![format!("{dead_port} 1"), format!("{alive} 1")],
        health_check: Some(
            "tcp://127.0.0.1?connection_timeout=200ms".to_string(),
        ),
        ..Default::default()
    };
    let up = Arc::new(Upstream::new("weights", &conf, None).unwrap());
    up.run_health_check().await.unwrap();

    let b_set = up.get_backends().unwrap().get_backend();
    let b_dead_w1 = b_set
        .iter()
        .find(|b| b.addr.to_string() == dead_port)
        .unwrap()
        .clone();
    let b_alive_w1 = b_set
        .iter()
        .find(|b| b.addr.to_string() == alive)
        .unwrap()
        .clone();
    assert!(!up.get_backends().unwrap().ready(&b_dead_w1));
    assert!(up.get_backends().unwrap().ready(&b_alive_w1));

    let provider = Arc::new(MapProvider(HashMap::from([(
        "weights".to_string(),
        up.clone(),
    )])));
    conf.addrs = vec![format!("{dead_port} 5"), format!("{alive} 2")];
    let prepared = crate::prepare_upstreams(
        &HashMap::from([("weights".to_string(), conf)]),
        provider,
        None,
    )
    .unwrap();
    let (upstreams, _) = prepared.activate().await;
    let same_up = upstreams.get("weights").unwrap();
    assert!(Arc::ptr_eq(&up, same_up));

    let backends = same_up.get_backends().unwrap();
    let updated_set = backends.get_backend();
    let b_dead_w5 = updated_set
        .iter()
        .find(|b| b.addr.to_string() == dead_port)
        .unwrap()
        .clone();
    let b_alive_w2 = updated_set
        .iter()
        .find(|b| b.addr.to_string() == alive)
        .unwrap()
        .clone();
    assert_eq!(5, b_dead_w5.weight);
    assert_eq!(2, b_alive_w2.weight);
    assert!(!backends.ready(&b_dead_w5));
    assert!(backends.ready(&b_alive_w2));
}

#[tokio::test]
async fn test_endpoint_refresh_rolling_replacement_avoids_503() {
    use tokio::io::AsyncWriteExt;
    let session = request_session().await;

    let listener_b =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap().to_string();
    let probe_started = Arc::new(tokio::sync::Notify::new());
    let allow_reply = Arc::new(tokio::sync::Notify::new());
    let probe_started_bg = probe_started.clone();
    let allow_reply_bg = allow_reply.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener_b.accept().await {
            probe_started_bg.notify_one();
            allow_reply_bg.notified().await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let _ = stream.shutdown().await;
        }
    });

    let a_ok = Arc::new(AtomicBool::new(true));
    let a_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let real_a = spawn_http_server(a_ok, a_hits).await;
    let hc_url =
        "http://127.0.0.1/?connection_timeout=1s&read_timeout=1s".to_string();
    let mut conf = UpstreamConf {
        addrs: vec![real_a.clone()],
        health_check: Some(hc_url),
        ..Default::default()
    };
    let up = Arc::new(Upstream::new("roll", &conf, None).unwrap());
    up.run_health_check().await.unwrap();
    assert_eq!(Some(real_a.clone()), peer_after(&up, &session, &[]).await);

    let provider = Arc::new(MapProvider(HashMap::from([(
        "roll".to_string(),
        up.clone(),
    )])));
    conf.addrs = vec![addr_b.clone()];
    let prepared = crate::prepare_upstreams(
        &HashMap::from([("roll".to_string(), conf)]),
        provider,
        None,
    )
    .unwrap();

    let activate_task = tokio::spawn(async move { prepared.activate().await });
    probe_started.notified().await;
    // While B is still being probed, A continues serving with zero 503 gap!
    assert_eq!(Some(real_a), peer_after(&up, &session, &[]).await);

    allow_reply.notify_waiters();
    let (upstreams, _) = activate_task.await.unwrap();
    let updated_up = upstreams.get("roll").unwrap();
    assert!(Arc::ptr_eq(&up, updated_up));
    assert_eq!(Some(addr_b), peer_after(updated_up, &session, &[]).await);
}

#[tokio::test]
async fn test_endpoint_refresh_no_health_check_enables_slow_start() {
    let (_listeners, addrs) = listening(2);
    let mut conf = UpstreamConf {
        addrs: vec![addrs[0].clone()],
        slow_start: Some(Duration::from_secs(30)),
        ..Default::default()
    };
    let up = Arc::new(Upstream::new("nohc", &conf, None).unwrap());
    up.run_health_check().await.unwrap();

    let provider = Arc::new(MapProvider(HashMap::from([(
        "nohc".to_string(),
        up.clone(),
    )])));
    conf.addrs = vec![addrs[0].clone(), addrs[1].clone()];
    let prepared = crate::prepare_upstreams(
        &HashMap::from([("nohc".to_string(), conf)]),
        provider,
        None,
    )
    .unwrap();
    let (upstreams, _) = prepared.activate().await;
    let same_up = upstreams.get("nohc").unwrap();
    assert!(Arc::ptr_eq(&up, same_up));

    let set = same_up.get_backends().unwrap().get_backend();
    let b0 = set.iter().find(|b| b.addr.to_string() == addrs[0]).unwrap();
    let b1 = set.iter().find(|b| b.addr.to_string() == addrs[1]).unwrap();
    assert!(same_up.get_backends().unwrap().ready(b0));
    assert!(same_up.get_backends().unwrap().ready(b1));

    let ss = same_up.slow_start.as_ref().unwrap();
    assert_eq!(SLOW_START_FULL_BPS, ss.ramp_bps(&b0.addr));
    assert!(ss.ramp_bps(&b1.addr) < SLOW_START_FULL_BPS);
}

#[tokio::test]
async fn test_upstream_rebuild_migrates_state_and_skips_dead_surviving_probes()
{
    let alive_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let alive =
        spawn_http_server(Arc::new(AtomicBool::new(true)), alive_hits).await;
    let slow_dead_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let slow_dead = spawn_stalling_server(slow_dead_hits.clone()).await;
    let added_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let added_healthy =
        spawn_http_server(Arc::new(AtomicBool::new(true)), added_hits).await;

    let hc_url = "http://127.0.0.1/?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2".to_string();
    let mut conf = UpstreamConf {
        addrs: vec![alive.clone(), slow_dead.clone()],
        algo: Some("least_conn".to_string()),
        slow_start: Some(Duration::from_secs(30)),
        health_check: Some(hc_url),
        circuit_break_max_consecutive_failures: Some(2),
        circuit_break_open_duration: Some(Duration::from_secs(60)),
        enable_backend_stats: Some(true),
        enable_tracer: Some(true),
        read_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };

    let old_up = Arc::new(Upstream::new("rebuild", &conf, None).unwrap());
    old_up.run_health_check().await.unwrap();
    assert_eq!(1, slow_dead_hits.load(Ordering::Relaxed));

    let b_set = old_up.get_backends().unwrap().get_backend();
    let b_alive = b_set
        .iter()
        .find(|b| b.addr.to_string() == alive)
        .unwrap()
        .clone();
    let inflight = old_up.least_conn.as_ref().unwrap().of(&b_alive, &b_set);
    inflight.store(5, Ordering::Relaxed);
    let old_stats = old_up.backend_stats.as_ref().unwrap();
    let old_cb = old_up.circuit_breaker_states.as_ref().unwrap();
    old_stats.on_transport_failure(&alive);
    old_cb.update_state_after_request(&alive, true, old_stats);
    old_stats.on_transport_failure(&alive);
    old_cb.update_state_after_request(&alive, true, old_stats);
    assert_eq!(1, old_cb.get_state_code(&alive));
    {
        use pingora::upstreams::peer::Tracing;
        let tracer = old_up.peer_tracer.as_ref().unwrap();
        for _ in 0..9 {
            tracer.on_connected();
        }
    }

    let provider = Arc::new(MapProvider(HashMap::from([(
        "rebuild".to_string(),
        old_up.clone(),
    )])));
    conf.read_timeout = Some(Duration::from_secs(12));
    conf.circuit_break_open_duration = Some(Duration::from_millis(50));
    conf.addrs = vec![alive.clone(), slow_dead.clone(), added_healthy.clone()];

    let prepared = crate::prepare_upstreams(
        &HashMap::from([("rebuild".to_string(), conf.clone())]),
        provider,
        None,
    )
    .unwrap();
    let (upstreams, updated) = prepared.activate().await;
    assert_eq!(vec!["rebuild".to_string()], updated);
    let rebuilt = upstreams.get("rebuild").unwrap().clone();
    assert!(!Arc::ptr_eq(&old_up, &rebuilt));
    // Unchanged health probe spec must NOT re-probe dead surviving backends.
    assert_eq!(1, slow_dead_hits.load(Ordering::Relaxed));
    assert!(!rebuilt.first_round.is_active());

    // Migrated stats, inflight, peer tracer, and clamped circuit breaker.
    assert_eq!(
        2,
        rebuilt
            .backend_stats
            .as_ref()
            .unwrap()
            .get_consecutive_failures(&alive)
    );
    assert_eq!(5, rebuilt.least_conn.as_ref().unwrap().load(&b_alive));
    assert_eq!(9, rebuilt.connected().unwrap());
    let new_cb = rebuilt.circuit_breaker_states.as_ref().unwrap();
    assert_eq!(1, new_cb.get_state_code(&alive));
    tokio::time::sleep(Duration::from_millis(65)).await;
    assert!(new_cb.is_backend_acceptable(&alive));

    // Ready surviving stays warm; dead surviving stays unready; added starts warming.
    let new_backends = rebuilt.get_backends().unwrap();
    let new_set = new_backends.get_backend();
    let new_added = new_set
        .iter()
        .find(|b| b.addr.to_string() == added_healthy)
        .unwrap();
    let new_slow_dead = new_set
        .iter()
        .find(|b| b.addr.to_string() == slow_dead)
        .unwrap();
    assert!(new_backends.ready(&b_alive));
    assert!(!new_backends.ready(new_slow_dead));
    assert!(new_backends.ready(new_added));
    let ss = rebuilt.slow_start.as_ref().unwrap();
    assert_eq!(SLOW_START_FULL_BPS, ss.ramp_bps(&b_alive.addr));
    assert!(ss.ramp_bps(&new_added.addr) < SLOW_START_FULL_BPS);

    // Implicit switch from IP literal (`static`) to hostname (`dns`) triggers Rebuild.
    let (_, port) = alive.rsplit_once(':').unwrap();
    let dns_provider = Arc::new(MapProvider(HashMap::from([(
        "rebuild".to_string(),
        rebuilt.clone(),
    )])));
    conf.discovery = None;
    conf.addrs = vec![format!("localhost:{port}")];
    let prepared_dns = crate::prepare_upstreams(
        &HashMap::from([("rebuild".to_string(), conf)]),
        dns_provider,
        None,
    )
    .unwrap();
    let (upstreams_dns, _) = prepared_dns.activate().await;
    let dns_rebuilt = upstreams_dns.get("rebuild").unwrap();
    assert!(!Arc::ptr_eq(&rebuilt, dns_rebuilt));
    assert!(!dns_rebuilt.is_static_discovery);
    assert_eq!(
        2,
        dns_rebuilt
            .backend_stats
            .as_ref()
            .unwrap()
            .get_consecutive_failures(&alive)
    );
}

#[tokio::test]
async fn test_prepare_upstreams_atomic_on_error() {
    let conf_ok = UpstreamConf {
        addrs: vec!["127.0.0.1:8101".to_string()],
        ..Default::default()
    };
    let conf_bad_initial = UpstreamConf {
        addrs: vec!["127.0.0.1:8102".to_string()],
        ..Default::default()
    };
    let up_ok = Arc::new(Upstream::new("ok", &conf_ok, None).unwrap());
    let up_bad =
        Arc::new(Upstream::new("bad", &conf_bad_initial, None).unwrap());
    let initial_key = up_ok.current_key();

    let provider = Arc::new(MapProvider(HashMap::from([
        ("ok".to_string(), up_ok.clone()),
        ("bad".to_string(), up_bad.clone()),
    ])));

    let err = crate::prepare_upstreams(
        &HashMap::from([
            (
                "ok".to_string(),
                UpstreamConf {
                    addrs: vec!["127.0.0.1:8999".to_string()],
                    ..Default::default()
                },
            ),
            (
                "bad".to_string(),
                UpstreamConf {
                    addrs: vec!["127.0.0.1:8102".to_string()],
                    algo: Some("invalid_algo".to_string()),
                    ..Default::default()
                },
            ),
        ]),
        provider,
        None,
    )
    .err()
    .unwrap();
    assert!(err.to_string().contains("invalid"));

    // `up_ok` has zero mutations after atomic Phase 1 abort.
    assert_eq!(initial_key, up_ok.current_key());
    let set = up_ok.get_backends().unwrap().get_backend();
    assert_eq!(1, set.len());
    assert_eq!(
        "127.0.0.1:8101",
        set.iter().next().unwrap().addr.to_string()
    );
}

#[tokio::test]
async fn test_slow_outlier_circuit_breaker_and_rebuild_migration() {
    let addr_slow = "127.0.0.1:8201";
    let addr_fast = "127.0.0.1:8202";
    let mut conf = UpstreamConf {
        addrs: vec![addr_slow.to_string(), addr_fast.to_string()],
        backend_slow_threshold: Some(Duration::from_millis(100)),
        circuit_break_max_consecutive_failures: Some(2),
        circuit_break_open_duration: Some(Duration::from_millis(60)),
        circuit_break_half_open_consecutive_success_threshold: Some(2),
        slow_start: Some(Duration::from_secs(5)),
        ..Default::default()
    };
    let up = Arc::new(Upstream::new("slow_cb", &conf, None).unwrap());
    assert!(up.has_slow_threshold());
    assert!(up.backend_stats.is_some());

    // Response within threshold does not trip consecutive failures.
    up.on_response_with_latency(
        addr_slow,
        StatusCode::OK,
        Some(Duration::from_millis(100)),
    );
    assert_eq!(
        0,
        up.backend_stats
            .as_ref()
            .unwrap()
            .get_consecutive_failures(addr_slow)
    );

    // Two slow 200 OK headers trip consecutive-failure breaker -> Open.
    up.on_response_with_latency(
        addr_slow,
        StatusCode::OK,
        Some(Duration::from_millis(150)),
    );
    up.on_response_with_latency(
        addr_slow,
        StatusCode::OK,
        Some(Duration::from_millis(150)),
    );
    let cb = up.circuit_breaker_states.as_ref().unwrap();
    assert_eq!(1, cb.get_state_code(addr_slow));

    // After open duration, HalfOpen lets probes through; a slow probe reopens.
    tokio::time::sleep(Duration::from_millis(70)).await;
    assert!(cb.is_backend_acceptable_str(addr_slow));
    assert_eq!(2, cb.get_state_code(addr_slow));
    up.on_response_with_latency(
        addr_slow,
        StatusCode::OK,
        Some(Duration::from_millis(150)),
    );
    assert_eq!(1, cb.get_state_code(addr_slow));

    // After another open duration, fast probes close the breaker and trigger slow_start.
    tokio::time::sleep(Duration::from_millis(70)).await;
    assert!(cb.is_backend_acceptable_str(addr_slow));
    up.on_response_with_latency(
        addr_slow,
        StatusCode::OK,
        Some(Duration::from_millis(20)),
    );
    assert!(cb.is_backend_acceptable_str(addr_slow));
    up.on_response_with_latency(
        addr_slow,
        StatusCode::OK,
        Some(Duration::from_millis(20)),
    );
    assert_eq!(0, cb.get_state_code(addr_slow));
    let slow_addr: BackendAddr =
        addr_slow.parse::<std::net::SocketAddr>().unwrap().into();
    assert!(
        up.slow_start.as_ref().unwrap().ramp_bps(&slow_addr)
            < SLOW_START_FULL_BPS
    );

    // Failure-rate circuit breaking also triggers on Slow Outliers.
    let rate_up = Upstream::new(
        "slow_rate",
        &UpstreamConf {
            addrs: vec![addr_slow.to_string()],
            backend_slow_threshold: Some(Duration::from_millis(100)),
            circuit_break_max_consecutive_failures: Some(100),
            circuit_break_max_failure_percent: Some(50),
            circuit_break_min_requests_threshold: Some(4),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    rate_up.on_response_with_latency(
        addr_slow,
        StatusCode::OK,
        Some(Duration::from_millis(20)),
    );
    rate_up.on_response_with_latency(
        addr_slow,
        StatusCode::OK,
        Some(Duration::from_millis(20)),
    );
    rate_up.on_response_with_latency(
        addr_slow,
        StatusCode::OK,
        Some(Duration::from_millis(150)),
    );
    rate_up.on_response_with_latency(
        addr_slow,
        StatusCode::OK,
        Some(Duration::from_millis(150)),
    );
    assert_eq!(
        1,
        rate_up
            .circuit_breaker_states
            .as_ref()
            .unwrap()
            .get_state_code(addr_slow)
    );

    // Rebuild migration: changing `h2_ping_interval` (same `backend_slow_threshold`)
    // reuses the exact `Arc<BackendStats>`.
    up.on_response_with_latency(
        addr_fast,
        StatusCode::OK,
        Some(Duration::from_millis(200)),
    );
    let stats_before = Arc::clone(up.backend_stats.as_ref().unwrap());
    conf.h2_ping_interval = Some(Duration::from_secs(15));
    let provider =
        Arc::new(MapProvider(HashMap::from([("slow_cb".to_string(), up)])));
    let prepared = crate::prepare_upstreams(
        &HashMap::from([("slow_cb".to_string(), conf.clone())]),
        provider,
        None,
    )
    .unwrap();
    let (rebuilt_map, _) = prepared.activate().await;
    let rebuilt_same_slow = rebuilt_map.get("slow_cb").unwrap();
    assert!(Arc::ptr_eq(
        &stats_before,
        rebuilt_same_slow.backend_stats.as_ref().unwrap()
    ));

    // Rebuild migration: changing `backend_slow_threshold` constructs fresh
    // `BackendStats` while preserving consecutive failure counters.
    conf.backend_slow_threshold = Some(Duration::from_millis(250));
    let provider2 = Arc::new(MapProvider(HashMap::from([(
        "slow_cb".to_string(),
        rebuilt_same_slow.clone(),
    )])));
    let prepared2 = crate::prepare_upstreams(
        &HashMap::from([("slow_cb".to_string(), conf)]),
        provider2,
        None,
    )
    .unwrap();
    let (rebuilt_map2, _) = prepared2.activate().await;
    let rebuilt_changed_slow = rebuilt_map2.get("slow_cb").unwrap();
    let stats_after = rebuilt_changed_slow.backend_stats.as_ref().unwrap();
    assert!(!Arc::ptr_eq(&stats_before, stats_after));
    assert_eq!(
        Some(Duration::from_millis(250)),
        stats_after.slow_threshold()
    );
    assert_eq!(1, stats_after.get_consecutive_failures(addr_fast));
}

#[tokio::test]
async fn test_least_conn_inflight_guard_lifecycle_across_refresh_and_rebuild() {
    let session = request_session().await;
    let (_listeners, addrs) = listening(2);
    let mut conf = UpstreamConf {
        addrs: vec![addrs[0].clone(), addrs[1].clone()],
        algo: Some("least_conn".to_string()),
        read_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };
    let up = Arc::new(Upstream::new("lc-guard", &conf, None).unwrap());
    up.run_health_check().await.unwrap();

    let mut slot: Option<InflightGuard> = None;
    let first_peer = up
        .new_http_peer_for(
            &session,
            PeerAttempt {
                client_ip: &mut None,
                count_processing: false,
                failed: &[],
                inflight: Some(&mut slot),
                sticky_cookie: None,
                location: None,
            },
        )
        .await
        .unwrap();
    let held_addr = first_peer.address().to_string();
    let idle_addr = if held_addr == addrs[0] {
        addrs[1].clone()
    } else {
        addrs[0].clone()
    };
    let held_guard = slot.expect("least_conn must yield InflightGuard");
    let held_backend = pingora::lb::Backend::new(&held_addr).unwrap();
    assert_eq!(1, up.least_conn.as_ref().unwrap().load(&held_backend));

    let pick_without_holding = async |target: &Upstream| -> String {
        let mut tmp = None;
        target
            .new_http_peer_for(
                &session,
                PeerAttempt {
                    client_ip: &mut None,
                    count_processing: false,
                    failed: &[],
                    inflight: Some(&mut tmp),
                    sticky_cookie: None,
                    location: None,
                },
            )
            .await
            .unwrap()
            .address()
            .to_string()
    };

    // (a) Static weight change preserves live InflightGuard and keeps
    // routing new requests to the idle peer even with higher weight on held.
    conf.addrs = vec![format!("{held_addr} 10"), format!("{idle_addr} 1")];
    let provider_a = Arc::new(MapProvider(HashMap::from([(
        "lc-guard".to_string(),
        up.clone(),
    )])));
    let (map_a, _) = crate::prepare_upstreams(
        &HashMap::from([("lc-guard".to_string(), conf.clone())]),
        provider_a,
        None,
    )
    .unwrap()
    .activate()
    .await;
    let after_weight = map_a.get("lc-guard").unwrap().clone();
    assert!(Arc::ptr_eq(&up, &after_weight));
    assert_eq!(
        1,
        after_weight
            .least_conn
            .as_ref()
            .unwrap()
            .load(&held_backend)
    );
    for _ in 0..5 {
        assert_eq!(idle_addr, pick_without_holding(&after_weight).await);
    }

    // (b) Remove `held_addr` while guard lives (`retain_live` retains non-zero
    // counters), then re-add it and verify it still routes to `idle_addr`.
    conf.addrs = vec![idle_addr.clone()];
    let provider_b1 = Arc::new(MapProvider(HashMap::from([(
        "lc-guard".to_string(),
        after_weight.clone(),
    )])));
    let (map_b1, _) = crate::prepare_upstreams(
        &HashMap::from([("lc-guard".to_string(), conf.clone())]),
        provider_b1,
        None,
    )
    .unwrap()
    .activate()
    .await;
    let after_remove = map_b1.get("lc-guard").unwrap().clone();
    assert!(Arc::ptr_eq(&after_weight, &after_remove));
    assert_eq!(
        1,
        after_remove
            .least_conn
            .as_ref()
            .unwrap()
            .load(&held_backend)
    );

    conf.addrs = vec![held_addr.clone(), idle_addr.clone()];
    let provider_b2 = Arc::new(MapProvider(HashMap::from([(
        "lc-guard".to_string(),
        after_remove.clone(),
    )])));
    let (map_b2, _) = crate::prepare_upstreams(
        &HashMap::from([("lc-guard".to_string(), conf.clone())]),
        provider_b2,
        None,
    )
    .unwrap()
    .activate()
    .await;
    let after_readd = map_b2.get("lc-guard").unwrap().clone();
    assert!(Arc::ptr_eq(&after_remove, &after_readd));
    assert_eq!(
        1,
        after_readd.least_conn.as_ref().unwrap().load(&held_backend)
    );
    for _ in 0..5 {
        assert_eq!(idle_addr, pick_without_holding(&after_readd).await);
    }

    // (c) Upstream rebuild (`read_timeout` change) migrates the shared
    // counter Arc so dropping the pre-reload guard returns it to 0.
    conf.read_timeout = Some(Duration::from_secs(12));
    let provider_c = Arc::new(MapProvider(HashMap::from([(
        "lc-guard".to_string(),
        after_readd.clone(),
    )])));
    let (map_c, _) = crate::prepare_upstreams(
        &HashMap::from([("lc-guard".to_string(), conf)]),
        provider_c,
        None,
    )
    .unwrap()
    .activate()
    .await;
    let rebuilt = map_c.get("lc-guard").unwrap().clone();
    assert!(!Arc::ptr_eq(&after_readd, &rebuilt));
    assert_eq!(1, rebuilt.least_conn.as_ref().unwrap().load(&held_backend));
    for _ in 0..5 {
        assert_eq!(idle_addr, pick_without_holding(&rebuilt).await);
    }

    drop(held_guard);
    assert_eq!(0, rebuilt.least_conn.as_ref().unwrap().load(&held_backend));
    let mut seen_held = false;
    for _ in 0..6 {
        if pick_without_holding(&rebuilt).await == held_addr {
            seen_held = true;
        }
    }
    assert!(seen_held, "released backend should be selectable again");
}

#[tokio::test]
async fn test_static_weight_change_preserves_breaker_stats_and_slow_start() {
    let session = request_session().await;
    let (_listeners, live_addrs) = listening(3);
    let b_open = live_addrs[0].clone();
    let b_w1 = live_addrs[1].clone();
    let b_w2 = live_addrs[2].clone();

    let warming_dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let b_warming = warming_dead.local_addr().unwrap().to_string();
    drop(warming_dead);

    let mut conf = UpstreamConf {
        addrs: vec![
            format!("{b_open} 1"),
            format!("{b_warming} 1"),
            format!("{b_w1} 1"),
            format!("{b_w2} 1"),
        ],
        slow_start: Some(Duration::from_secs(30)),
        health_check: Some(
            "tcp://127.0.0.1?connection_timeout=500ms".to_string(),
        ),
        circuit_break_max_consecutive_failures: Some(3),
        circuit_break_max_failure_percent: Some(50),
        circuit_break_min_requests_threshold: Some(4),
        circuit_break_open_duration: Some(Duration::from_secs(30)),
        ..Default::default()
    };

    let up = Arc::new(Upstream::new("weight-keep", &conf, None).unwrap());
    up.run_health_check().await.unwrap();
    let _warming_listener = std::net::TcpListener::bind(&b_warming).unwrap();
    up.run_health_check().await.unwrap();

    let warming_addr: BackendAddr =
        b_warming.parse::<std::net::SocketAddr>().unwrap().into();
    assert!(
        up.slow_start.as_ref().unwrap().ramp_bps(&warming_addr)
            < SLOW_START_FULL_BPS
    );

    // Trip `b_open` to Open; seed `b_w1` with 2 OK + 1 failure (below min_requests_threshold=4).
    for _ in 0..3 {
        up.on_transport_failure(&b_open);
    }
    assert_eq!(
        1,
        up.circuit_breaker_states
            .as_ref()
            .unwrap()
            .get_state_code(&b_open)
    );
    up.on_response(&b_w1, StatusCode::OK);
    up.on_response(&b_w1, StatusCode::OK);
    up.on_response(&b_w1, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        0,
        up.circuit_breaker_states
            .as_ref()
            .unwrap()
            .get_state_code(&b_w1)
    );
    assert_eq!(
        3,
        up.backend_stats
            .as_ref()
            .unwrap()
            .get_window_stats(&b_w1)
            .total_requests
    );

    // Change static weights in place.
    conf.addrs = vec![
        format!("{b_open} 2"),
        format!("{b_warming} 2"),
        format!("{b_w1} 1"),
        format!("{b_w2} 16"),
    ];
    let provider = Arc::new(MapProvider(HashMap::from([(
        "weight-keep".to_string(),
        up.clone(),
    )])));
    let (updated_map, _) = crate::prepare_upstreams(
        &HashMap::from([("weight-keep".to_string(), conf)]),
        provider,
        None,
    )
    .unwrap()
    .activate()
    .await;
    let updated = updated_map.get("weight-keep").unwrap().clone();
    assert!(Arc::ptr_eq(&up, &updated));

    assert_eq!(
        1,
        updated
            .circuit_breaker_states
            .as_ref()
            .unwrap()
            .get_state_code(&b_open)
    );
    assert!(
        updated.slow_start.as_ref().unwrap().ramp_bps(&warming_addr)
            < SLOW_START_FULL_BPS
    );
    assert_eq!(
        3,
        updated
            .backend_stats
            .as_ref()
            .unwrap()
            .get_window_stats(&b_w1)
            .total_requests
    );

    let set = updated.get_backends().unwrap().get_backend();
    let weight_of = |addr: &str| {
        set.iter()
            .find(|b| b.addr.to_string() == addr)
            .unwrap()
            .weight
    };
    assert_eq!(2, weight_of(&b_open));
    assert_eq!(2, weight_of(&b_warming));
    assert_eq!(1, weight_of(&b_w1));
    assert_eq!(16, weight_of(&b_w2));

    let mut hits_open = 0usize;
    let mut hits_w1 = 0usize;
    let mut hits_w2 = 0usize;
    for _ in 0..100 {
        let chosen = peer_after(&updated, &session, &[]).await.unwrap();
        if chosen == b_open {
            hits_open += 1;
        } else if chosen == b_w1 {
            hits_w1 += 1;
        } else if chosen == b_w2 {
            hits_w2 += 1;
        }
    }
    assert_eq!(0, hits_open);
    assert!(
        hits_w2 >= 65 && hits_w2 >= hits_w1 * 2,
        "weighted selection did not update: w1={hits_w1}, w2={hits_w2}"
    );

    // A 4th request that fails brings `b_w1` to 50% over 4 requests -> Open.
    updated.on_response(&b_w1, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        1,
        updated
            .circuit_breaker_states
            .as_ref()
            .unwrap()
            .get_state_code(&b_w1)
    );
}

#[tokio::test]
async fn test_rebuild_surviving_dead_backend_graduation() {
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sender: Arc<pingap_core::NotificationSender> =
        Arc::new(Box::new(RecordingNotification {
            events: events.clone(),
        }));

    let alive_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let alive =
        spawn_http_server(Arc::new(AtomicBool::new(true)), alive_hits).await;

    let early_ok = Arc::new(AtomicBool::new(false));
    let early_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let flaky_early = spawn_http_server(early_ok.clone(), early_hits).await;

    let late_ok = Arc::new(AtomicBool::new(false));
    let late_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let flaky_late = spawn_http_server(late_ok.clone(), late_hits).await;

    let hc_url = "http://127.0.0.1/?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2".to_string();
    let mut conf = UpstreamConf {
        addrs: vec![alive.clone(), flaky_early.clone(), flaky_late.clone()],
        slow_start: Some(Duration::from_secs(30)),
        health_check: Some(hc_url),
        read_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };

    let old_up = Arc::new(
        Upstream::new("rebuild-grad", &conf, Some(sender.clone())).unwrap(),
    );
    old_up.run_health_check().await.unwrap();
    events.lock().unwrap().clear();

    // Rebuild with `same_static_probe_spec == true`.
    conf.read_timeout = Some(Duration::from_secs(12));
    let provider = Arc::new(MapProvider(HashMap::from([(
        "rebuild-grad".to_string(),
        old_up.clone(),
    )])));
    let (map, _) = crate::prepare_upstreams(
        &HashMap::from([("rebuild-grad".to_string(), conf)]),
        provider,
        Some(sender),
    )
    .unwrap()
    .activate()
    .await;
    let rebuilt = map.get("rebuild-grad").unwrap().clone();
    assert!(!Arc::ptr_eq(&old_up, &rebuilt));

    let lb_backends = rebuilt.get_backends().unwrap();
    let set = lb_backends.get_backend();
    let b_early = set
        .iter()
        .find(|b| b.addr.to_string() == flaky_early)
        .unwrap()
        .clone();
    let b_late = set
        .iter()
        .find(|b| b.addr.to_string() == flaky_late)
        .unwrap()
        .clone();
    assert!(!lb_backends.ready(&b_early));
    assert!(!lb_backends.ready(&b_late));
    assert!(rebuilt.gate.is_gated(&b_early.addr));
    assert!(rebuilt.gate.is_gated(&b_late.addr));

    let count_status_msgs = |addr: &str, needle: &str| -> usize {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, _, msg)| msg.contains(needle) && msg.contains(addr))
            .count()
    };
    assert_eq!(0, count_status_msgs(&flaky_early, "becomes unhealthy"));
    assert_eq!(0, count_status_msgs(&flaky_late, "becomes unhealthy"));

    // Check #1 while both are dead: no duplicate unhealthy notice.
    rebuilt.check_backends().await;
    assert!(!lb_backends.ready(&b_early));
    assert!(!lb_backends.ready(&b_late));
    assert_eq!(0, count_status_msgs(&flaky_early, "becomes unhealthy"));
    assert_eq!(0, count_status_msgs(&flaky_late, "becomes unhealthy"));

    // Recover `flaky_early` before failure=2 flips Pingora Health; keep
    // `flaky_late` dead through failure=2 so Pingora flips it without
    // emitting a duplicate unhealthy notice.
    early_ok.store(true, Ordering::Relaxed);
    rebuilt.check_backends().await;
    assert!(!lb_backends.ready(&b_early));
    assert_eq!(0, count_status_msgs(&flaky_early, "becomes healthy"));
    assert!(!lb_backends.ready(&b_late));
    assert!(!rebuilt.gate.is_gated(&b_late.addr));
    assert_eq!(0, count_status_msgs(&flaky_late, "becomes unhealthy"));

    // Pass #2 of 2: `flaky_early` graduates via BackendEnabler, emits healthy
    // notice, and engages slow_start.
    rebuilt.check_backends().await;
    assert!(lb_backends.ready(&b_early));
    assert!(!rebuilt.gate.is_gated(&b_early.addr));
    assert_eq!(1, count_status_msgs(&flaky_early, "becomes healthy"));
    let ss = rebuilt.slow_start.as_ref().unwrap();
    assert!(ss.ramp_bps(&b_early.addr) < SLOW_START_FULL_BPS);

    // `flaky_late` recovers after `consecutive_success = 2` passes and also
    // engages slow_start.
    late_ok.store(true, Ordering::Relaxed);
    rebuilt.check_backends().await;
    assert!(!lb_backends.ready(&b_late));
    rebuilt.check_backends().await;
    assert!(lb_backends.ready(&b_late));
    assert_eq!(1, count_status_msgs(&flaky_late, "becomes healthy"));
    assert!(ss.ramp_bps(&b_late.addr) < SLOW_START_FULL_BPS);
}

#[tokio::test]
async fn test_rebuild_changed_health_check_url_runs_full_probes_and_migrates() {
    let session = request_session().await;
    let alive_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let alive =
        spawn_http_server(Arc::new(AtomicBool::new(true)), alive_hits.clone())
            .await;
    let dead_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dead =
        spawn_http_server(Arc::new(AtomicBool::new(false)), dead_hits.clone())
            .await;

    let mut conf = UpstreamConf {
        addrs: vec![alive.clone(), dead.clone()],
        algo: Some("least_conn".to_string()),
        health_check: Some(
            "http://127.0.0.1/healthz?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2"
                .to_string(),
        ),
        circuit_break_max_consecutive_failures: Some(2),
        circuit_break_open_duration: Some(Duration::from_secs(60)),
        enable_backend_stats: Some(true),
        ..Default::default()
    };
    let old_up = Arc::new(Upstream::new("hc-change", &conf, None).unwrap());
    old_up.run_health_check().await.unwrap();
    assert_eq!(1, alive_hits.load(Ordering::Relaxed));
    assert_eq!(1, dead_hits.load(Ordering::Relaxed));

    // Hold an InflightGuard on `alive` and trip its circuit breaker Open.
    let mut inflight_guard: Option<InflightGuard> = None;
    let peer = old_up
        .new_http_peer_for(
            &session,
            PeerAttempt {
                client_ip: &mut None,
                count_processing: false,
                failed: &[],
                inflight: Some(&mut inflight_guard),
                sticky_cookie: None,
                location: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(alive, peer.address().to_string());
    let held_guard = inflight_guard.expect("expected InflightGuard");
    old_up.on_transport_failure(&alive);
    old_up.on_transport_failure(&alive);
    assert_eq!(
        1,
        old_up
            .circuit_breaker_states
            .as_ref()
            .unwrap()
            .get_state_code(&alive)
    );

    // Change `health_check` URL (`same_static_probe_spec == false`) and clamp
    // circuit breaker open duration.
    conf.health_check = Some(
        "http://127.0.0.1/readyz?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2"
            .to_string(),
    );
    conf.circuit_break_open_duration = Some(Duration::from_millis(50));
    let provider = Arc::new(MapProvider(HashMap::from([(
        "hc-change".to_string(),
        old_up.clone(),
    )])));
    let (rebuilt_map, _) = crate::prepare_upstreams(
        &HashMap::from([("hc-change".to_string(), conf)]),
        provider,
        None,
    )
    .unwrap()
    .activate()
    .await;
    let rebuilt = rebuilt_map.get("hc-change").unwrap().clone();
    assert!(!Arc::ptr_eq(&old_up, &rebuilt));

    // Full initial health checks ran against BOTH surviving backends.
    assert_eq!(2, alive_hits.load(Ordering::Relaxed));
    assert_eq!(2, dead_hits.load(Ordering::Relaxed));
    assert!(!rebuilt.first_round.is_active());
    let backends = rebuilt.get_backends().unwrap();
    let set = backends.get_backend();
    let b_alive = set.iter().find(|b| b.addr.to_string() == alive).unwrap();
    let b_dead = set.iter().find(|b| b.addr.to_string() == dead).unwrap();
    assert!(backends.ready(b_alive));
    assert!(!backends.ready(b_dead));

    // Stats, clamped circuit breaker state, and least_conn inflight all migrated.
    assert_eq!(
        2,
        rebuilt
            .backend_stats
            .as_ref()
            .unwrap()
            .get_consecutive_failures(&alive)
    );
    let new_cb = rebuilt.circuit_breaker_states.as_ref().unwrap();
    assert_eq!(1, new_cb.get_state_code(&alive));
    tokio::time::sleep(Duration::from_millis(65)).await;
    assert!(new_cb.is_backend_acceptable(&alive));

    assert_eq!(1, rebuilt.least_conn.as_ref().unwrap().load(b_alive));
    drop(held_guard);
    assert_eq!(0, rebuilt.least_conn.as_ref().unwrap().load(b_alive));
}

#[tokio::test]
async fn test_consistent_hash_endpoint_refresh_gates_dead_added_until_recovery()
{
    let b1_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let b1 = spawn_http_server(Arc::new(AtomicBool::new(true)), b1_hits).await;
    let b2_ok = Arc::new(AtomicBool::new(false));
    let b2_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let b2 = spawn_http_server(b2_ok.clone(), b2_hits).await;

    let peer_with_key =
        async |target: &Upstream, key: &str| -> Option<String> {
            let input = format!(
                "GET / HTTP/1.1\r\nHost: github.com\r\nx-key: {key}\r\n\r\n"
            );
            let mock_io = Builder::new().read(input.as_bytes()).build();
            let mut s = Session::new_h1(Box::new(mock_io));
            s.read_request().await.unwrap();
            target
                .new_http_peer(&s, &mut None, false)
                .await
                .map(|p| p.address().to_string())
        };

    // Determine a header key that hashes onto `b2` on the 2-node Ketama ring.
    let probe_ring = Upstream::new(
        "ch-probe",
        &UpstreamConf {
            addrs: vec![b1.clone(), b2.clone()],
            algo: Some("hash:header:x-key".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let mut key_for_b2 = None;
    for i in 0..500 {
        let candidate = format!("tenant-ring-{i}");
        if peer_with_key(&probe_ring, &candidate).await.as_deref()
            == Some(b2.as_str())
        {
            key_for_b2 = Some(candidate);
            break;
        }
    }
    let target_key =
        key_for_b2.expect("failed to find key hashing to b2 on Ketama ring");

    let hc_url = "http://127.0.0.1/?connection_timeout=150ms&read_timeout=150ms&success=2&failure=2".to_string();
    let mut conf = UpstreamConf {
        addrs: vec![b1.clone()],
        algo: Some("hash:header:x-key".to_string()),
        health_check: Some(hc_url),
        ..Default::default()
    };
    let up = Arc::new(Upstream::new("ch-refresh", &conf, None).unwrap());
    up.run_health_check().await.unwrap();

    // Add initially dead `b2`: it stays gated off the Ketama ring.
    conf.addrs = vec![b1.clone(), b2.clone()];
    let provider = Arc::new(MapProvider(HashMap::from([(
        "ch-refresh".to_string(),
        up.clone(),
    )])));
    let (updated_map, _) = crate::prepare_upstreams(
        &HashMap::from([("ch-refresh".to_string(), conf)]),
        provider,
        None,
    )
    .unwrap()
    .activate()
    .await;
    let updated = updated_map.get("ch-refresh").unwrap().clone();
    assert!(Arc::ptr_eq(&up, &updated));

    let backends = updated.get_backends().unwrap();
    let set = backends.get_backend();
    let backend_1 = set.iter().find(|b| b.addr.to_string() == b1).unwrap();
    let backend_2 = set.iter().find(|b| b.addr.to_string() == b2).unwrap();
    assert!(backends.ready(backend_1));
    assert!(!backends.ready(backend_2));
    assert!(updated.gate.is_gated(&backend_2.addr));
    assert_eq!(Some(b1.clone()), peer_with_key(&updated, &target_key).await);

    // Check while dead: still gated off the ring.
    updated.check_backends().await;
    assert!(updated.gate.is_gated(&backend_2.addr));
    assert_eq!(Some(b1.clone()), peer_with_key(&updated, &target_key).await);

    // Bring `b2` online: pass #1 still gated, pass #2 lifts gate via
    // `BackendEnabler::Consistent` and routes `target_key` to `b2`.
    b2_ok.store(true, Ordering::Relaxed);
    updated.check_backends().await;
    assert!(updated.gate.is_gated(&backend_2.addr));
    assert!(!backends.ready(backend_2));
    assert_eq!(Some(b1), peer_with_key(&updated, &target_key).await);

    updated.check_backends().await;
    assert!(!updated.gate.is_gated(&backend_2.addr));
    assert!(backends.ready(backend_2));
    assert_eq!(Some(b2), peer_with_key(&updated, &target_key).await);
}
