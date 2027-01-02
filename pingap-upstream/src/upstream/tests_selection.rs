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

use super::selection::{P2C_BACKEND_THRESHOLD, SelectionLb, backend_id};
use super::tests::{listening, peer_after, request_session};
use super::{
    LoadBalancerBuildParams, PeerAttempt, Upstream, UpstreamConf,
    new_load_balancer,
};
use crate::first_round::FirstRound;
use crate::slow_start::SLOW_START_FULL_BPS;
use pingap_core::{InflightGuard, ProxyProtocolVersion, UpstreamInstance};
use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
use pingora::proxy::Session;
use pingora::upstreams::peer::Peer;
use pretty_assertions::assert_eq;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio_test::io::Builder;

/// Whether the upstream's only backend is currently ready.
fn only_backend_ready(up: &Upstream) -> bool {
    let backends = up.get_backends().unwrap();
    let set = backends.get_backend();
    assert_eq!(1, set.len());
    backends.ready(set.iter().next().unwrap())
}

#[test]
fn test_selection_load_balancer() {
    let round_robin = new_load_balancer(
        "test",
        &UpstreamConf {
            discovery: Some("dns".to_string()),
            addrs: vec!["127.0.0.1:3000".to_string()],
            update_frequency: Some(Duration::from_secs(5)),
            health_check: Some(
                "http://127.0.0.1:3000/?check_frequency=3s".to_string(),
            ),
            ..Default::default()
        },
        None,
        LoadBalancerBuildParams {
            first_round: &Arc::new(FirstRound::new()),
            slow_start: None,
            seed_initial_warm: true,
            client_cert_key: None,
            gate: Arc::default(),
            initial_enablement: None,
        },
    )
    .unwrap();
    let (update_frequency, health_check_frequency) =
        round_robin.lb.get_health_frequency();
    assert_eq!(Duration::from_secs(5), update_frequency);
    assert_eq!(Duration::from_secs(3), health_check_frequency);

    let consistent = new_load_balancer(
        "test",
        &UpstreamConf {
            discovery: Some("dns".to_string()),
            algo: Some("hash:ip".to_string()),
            addrs: vec!["127.0.0.1:3000".to_string()],
            update_frequency: Some(Duration::from_secs(10)),
            health_check: Some(
                "http://127.0.0.1:3000/?check_frequency=2s".to_string(),
            ),
            ..Default::default()
        },
        None,
        LoadBalancerBuildParams {
            first_round: &Arc::new(FirstRound::new()),
            slow_start: None,
            seed_initial_warm: true,
            client_cert_key: None,
            gate: Arc::default(),
            initial_enablement: None,
        },
    )
    .unwrap();
    let (update_frequency, health_check_frequency) =
        consistent.lb.get_health_frequency();
    assert_eq!(Duration::from_secs(10), update_frequency);
    assert_eq!(Duration::from_secs(2), health_check_frequency);
}

/// Regression: with one healthy backend out of five, nearly every
/// request got a 503. A selection stopped after four candidates, and a
/// refused round-robin selection moved the counter on by five, so each
/// request skipped the same backend.
#[tokio::test]
async fn test_select_reaches_the_only_healthy_backend() {
    let mock_io = Builder::new()
        .read(b"GET /vicanso/pingap HTTP/1.1\r\nHost: github.com\r\n\r\n")
        .build();
    let mut session = Session::new_h1(Box::new(mock_io));
    session.read_request().await.unwrap();

    // Ports with nothing listening on them, and one that answers.
    let dead: Vec<String> = (0..4)
        .map(|_| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().to_string()
        })
        .collect();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let alive = listener.local_addr().unwrap().to_string();

    for algo in [None, Some("hash:url".to_string())] {
        // The healthy backend at every position of the list.
        for position in 0..=dead.len() {
            let mut addrs = dead.clone();
            addrs.insert(position, alive.clone());
            let up = Upstream::new(
                "one-healthy",
                &UpstreamConf {
                    addrs,
                    algo: algo.clone(),
                    health_check: Some(
                        "tcp://127.0.0.1?connection_timeout=1s".to_string(),
                    ),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            up.run_health_check().await.unwrap();

            let mut client_ip = None;
            for _ in 0..20 {
                let peer = up
                    .new_http_peer(&session, &mut client_ip, false)
                    .await
                    .unwrap_or_else(|| {
                        panic!("no backend, algo {algo:?} at {position}")
                    });
                assert_eq!(alive, peer.address().to_string());
            }
        }
    }
}

/// Regression: a retry was chosen like a first attempt. By a hash
/// that is the backend that has just failed, every time; by round
/// robin it is whenever the count comes round to it.
#[tokio::test]
async fn test_retry_goes_to_another_backend() {
    let session = request_session().await;
    let (_listeners, addrs) = listening(3);
    for algo in ["round_robin", "hash:url", "least_conn"] {
        let up = Upstream::new(
            "retry",
            &UpstreamConf {
                addrs: addrs.clone(),
                algo: Some(algo.to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        up.run_health_check().await.unwrap();
        let first = peer_after(&up, &session, &[]).await.unwrap();
        let mut failed = vec![first.clone()];
        for _ in 0..20 {
            let second = peer_after(&up, &session, &failed).await.unwrap();
            assert_eq!(true, second != first, "{algo}: {second}");
        }
        // And to the one that is left when two have failed.
        let second = peer_after(&up, &session, &failed).await.unwrap();
        failed.push(second);
        let third = peer_after(&up, &session, &failed).await.unwrap();
        assert_eq!(false, failed.contains(&third), "{algo}");
        // With none left it is one of them again, not no backend:
        // an upstream of one backend is retried on that backend.
        failed.push(third);
        let again = peer_after(&up, &session, &failed).await;
        assert_eq!(true, again.is_some(), "{algo}");
    }
}

/// `least_conn`: the backend with the fewest requests in flight for
/// its weight, and each in turn while they are level.
#[tokio::test]
async fn test_least_conn() {
    let session = request_session().await;
    let (_listeners, addrs) = listening(3);
    let up = Upstream::new(
        "least",
        &UpstreamConf {
            addrs: vec![
                addrs[0].clone(),
                addrs[1].clone(),
                format!("{} 2", addrs[2]),
            ],
            algo: Some("least_conn".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    up.run_health_check().await.unwrap();
    let attempt = async |slot: &mut Option<InflightGuard>| {
        up.new_http_peer_for(
            &session,
            PeerAttempt {
                client_ip: &mut None,
                count_processing: false,
                failed: &[],
                inflight: Some(slot),
                sticky_cookie: None,
                location: None,
            },
        )
        .await
        .map(|peer| peer.address().to_string())
        .unwrap()
    };

    // Nothing in flight, one request after another: round robin by
    // the weights. Regression: each in turn, one each, whatever its
    // weight - a third of the requests for half of the capacity.
    let mut seen = vec![];
    for _ in 0..8 {
        let mut slot = None;
        seen.push(attempt(&mut slot).await);
    }
    let idle =
        |addr: &str| seen.iter().filter(|item| item.as_str() == addr).count();
    assert_eq!(
        (2, 2, 4),
        (idle(&addrs[0]), idle(&addrs[1]), idle(&addrs[2])),
        "{seen:?}"
    );

    // Requests that stay: eight of them are two each on the backends
    // of weight one and four on the one of weight two.
    let mut held = vec![];
    let mut chosen = vec![];
    for _ in 0..8 {
        let mut slot = None;
        chosen.push(attempt(&mut slot).await);
        held.push(slot);
    }
    let count =
        |addr: &str| chosen.iter().filter(|item| item.as_str() == addr).count();
    assert_eq!(
        (2, 2, 4),
        (count(&addrs[0]), count(&addrs[1]), count(&addrs[2])),
        "{chosen:?}"
    );
    // One of them ends: the next request takes its place.
    let ended = chosen.swap_remove(0);
    drop(held.swap_remove(0));
    let mut slot = None;
    assert_eq!(ended, attempt(&mut slot).await);
    // A request that is tried again is counted on its new backend
    // and no longer on the one before.
    let before = attempt(&mut slot).await;
    let counts = up.least_conn.as_ref().unwrap();
    let total = || -> u32 {
        counts
            .counts
            .iter()
            .map(|item| item.value().load(Ordering::Relaxed))
            .sum()
    };
    assert_eq!(8, total(), "{before}");
    drop(slot);
    drop(held);
    assert_eq!(0, total());
}

#[tokio::test]
async fn test_least_conn_large_cluster_p2c() {
    let session = request_session().await;
    let (_listeners, addrs) = listening(P2C_BACKEND_THRESHOLD + 8);
    let up = Upstream::new(
        "least-p2c",
        &UpstreamConf {
            addrs: addrs.clone(),
            algo: Some("least_conn".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    up.run_health_check().await.unwrap();

    let mut held = Vec::new();
    for _ in 0..64 {
        let mut slot = None;
        let peer = up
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
        assert_eq!(true, addrs.contains(&peer.address().to_string()));
        held.push(slot);
    }
    let counts = up.least_conn.as_ref().unwrap();
    let total: u32 = counts
        .counts
        .iter()
        .map(|item| item.value().load(Ordering::Relaxed))
        .sum();
    assert_eq!(64, total);
    drop(held);
    let after: u32 = counts
        .counts
        .iter()
        .map(|item| item.value().load(Ordering::Relaxed))
        .sum();
    assert_eq!(0, after);
}

/// `sticky:<cookie>`: a client stays on the backend it was given
/// first, by a cookie the upstream hands out itself.
#[tokio::test]
async fn test_sticky() {
    let (_listeners, addrs) = listening(3);
    let new = || {
        let up = Upstream::new(
            "sticky",
            &UpstreamConf {
                addrs: addrs.clone(),
                algo: Some("sticky:route".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(Some("route".to_string()), up.sticky);
        up
    };
    let up = new();
    up.run_health_check().await.unwrap();
    // The backend of a request with these cookies that `failed` have
    // failed already, and the cookie to give the client.
    let attempt = async |up: &Upstream, cookie: &str, failed: &[String]| {
        let header = if cookie.is_empty() {
            String::new()
        } else {
            format!("Cookie: {cookie}\r\n")
        };
        let input =
            format!("GET / HTTP/1.1\r\nHost: github.com\r\n{header}\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut set_cookie = None;
        let peer = up
            .new_http_peer_for(
                &session,
                PeerAttempt {
                    client_ip: &mut None,
                    count_processing: false,
                    failed,
                    inflight: None,
                    sticky_cookie: Some(&mut set_cookie),
                    location: None,
                },
            )
            .await
            .unwrap();
        (peer.address().to_string(), set_cookie)
    };

    // No cookie yet: a backend by round robin, and its cookie.
    let (first, cookie) = attempt(&up, "", &[]).await;
    let cookie = cookie.unwrap();
    let (name, id) = cookie.split_once('=').unwrap();
    assert_eq!("route", name);
    assert_eq!(16, id.len(), "{cookie}");
    assert_eq!(true, id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    // With it: that backend, every time, and nothing to set.
    for _ in 0..10 {
        assert_eq!(
            (first.clone(), None),
            attempt(&up, &format!("theme=dark; {cookie}"), &[]).await
        );
    }
    // Without it the others get their turn: it is round robin.
    let mut seen = vec![];
    for _ in 0..6 {
        seen.push(attempt(&up, "", &[]).await.0);
    }
    for addr in addrs.iter() {
        assert_eq!(
            2,
            seen.iter().filter(|item| *item == addr).count(),
            "{seen:?}"
        );
    }
    // The cookie says the same of a backend in every process that
    // serves the upstream.
    let other = new();
    other.run_health_check().await.unwrap();
    assert_eq!((first.clone(), None), attempt(&other, &cookie, &[]).await);

    // A cookie that names no backend of this upstream - one that is
    // gone, or nothing at all - is a client without one.
    for stale in ["route=0000000000000001", "route=not-a-number", "route="] {
        let (_, set_cookie) = attempt(&up, stale, &[]).await;
        assert_eq!(true, set_cookie.is_some(), "{stale}");
    }
    // The backend it names has just failed this request: another one,
    // and the cookie that goes with it.
    let (second, moved) =
        attempt(&up, &cookie, std::slice::from_ref(&first)).await;
    assert_eq!(true, second != first);
    let moved = moved.unwrap();
    assert_eq!(true, moved != cookie);
    assert_eq!((second, None), attempt(&up, &moved, &[]).await);

    // The name is all that follows the first colon, here as where
    // the cookie is read: `sticky:route:a;b` used to pass for its
    // `route` and then look for a cookie `route:a;b`.
    for algo in [
        "sticky",
        "sticky:",
        "sticky: ",
        "sticky:a b",
        "sticky:a;b",
        "sticky:route:a;b",
        "sticky:route:x",
    ] {
        let error = Upstream::new(
            "sticky",
            &UpstreamConf {
                addrs: addrs.clone(),
                algo: Some(algo.to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            true,
            error.contains("expected sticky:<cookie name>"),
            "{algo}: {error}"
        );
    }
}

/// `fail_open`: with no backend that is healthy, one of them is taken
/// all the same.
#[tokio::test]
async fn test_fail_open() {
    let session = request_session().await;
    // Ports with nothing listening on them.
    let dead: Vec<String> = (0..2)
        .map(|_| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().to_string()
        })
        .collect();
    for algo in ["round_robin", "hash:url", "least_conn"] {
        for fail_open in [None, Some(true)] {
            let up = Upstream::new(
                "fail-open",
                &UpstreamConf {
                    addrs: dead.clone(),
                    algo: Some(algo.to_string()),
                    fail_open,
                    health_check: Some(
                        "tcp://127.0.0.1?connection_timeout=1s".to_string(),
                    ),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            up.run_health_check().await.unwrap();
            let peer = peer_after(&up, &session, &[]).await;
            assert_eq!(
                fail_open.is_some(),
                peer.is_some(),
                "{algo} {fail_open:?}"
            );
            // And another one for the retry.
            if let Some(first) = peer {
                let second =
                    peer_after(&up, &session, std::slice::from_ref(&first))
                        .await;
                assert_eq!(true, second.is_some_and(|addr| addr != first));
            }
            // Regression: without a key they take turns. Chosen by
            // the round robin that the refused selections had moved
            // on, every request went to the same backend.
            if fail_open.is_some() && algo == "round_robin" {
                let mut seen = vec![];
                for _ in 0..10 {
                    seen.push(peer_after(&up, &session, &[]).await.unwrap());
                }
                for addr in dead.iter() {
                    assert_eq!(
                        5,
                        seen.iter().filter(|item| *item == addr).count(),
                        "{algo}: {seen:?}"
                    );
                }
            }
        }
    }
}

/// `sticky` with `fail_open` and no backend that is healthy: a
/// client stays on the backend of its cookie. Taken in turn like a
/// client without one, it was moved with every request and given a
/// new cookie each time.
#[tokio::test]
async fn test_sticky_fail_open_keeps_the_backend() {
    // Ports with nothing listening on them.
    let dead: Vec<String> = (0..3)
        .map(|_| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().to_string()
        })
        .collect();
    let up = Upstream::new(
        "sticky-fail-open",
        &UpstreamConf {
            addrs: dead.clone(),
            algo: Some("sticky:route".to_string()),
            fail_open: Some(true),
            health_check: Some(
                "tcp://127.0.0.1?connection_timeout=1s".to_string(),
            ),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    up.run_health_check().await.unwrap();
    let attempt = async |cookie: &str, failed: &[String]| {
        let header = if cookie.is_empty() {
            String::new()
        } else {
            format!("Cookie: {cookie}\r\n")
        };
        let input =
            format!("GET / HTTP/1.1\r\nHost: github.com\r\n{header}\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut set_cookie = None;
        let peer = up
            .new_http_peer_for(
                &session,
                PeerAttempt {
                    client_ip: &mut None,
                    count_processing: false,
                    failed,
                    inflight: None,
                    sticky_cookie: Some(&mut set_cookie),
                    location: None,
                },
            )
            .await
            .unwrap();
        (peer.address().to_string(), set_cookie)
    };
    // Without a cookie: one of them, in turn, and its cookie.
    let (first, cookie) = attempt("", &[]).await;
    let cookie = cookie.unwrap();
    let mut seen = vec![];
    for _ in 0..6 {
        seen.push(attempt("", &[]).await.0);
    }
    for addr in dead.iter() {
        assert_eq!(
            2,
            seen.iter().filter(|item| *item == addr).count(),
            "{seen:?}"
        );
    }
    // With it: that backend, every time, and nothing to set.
    for _ in 0..6 {
        assert_eq!((first.clone(), None), attempt(&cookie, &[]).await);
    }
    // Unless it has just failed this request: another, with its
    // cookie.
    let (second, moved) = attempt(&cookie, std::slice::from_ref(&first)).await;
    assert_eq!(true, second != first);
    assert_eq!(true, moved.is_some_and(|moved| moved != cookie));
}

/// The round run before a new upstream is switched in keeps a dead
/// backend out even with `failure` above 1; after that first round the
/// configured threshold applies again.
#[tokio::test]
async fn test_first_health_check_round_is_decisive() {
    // A port with nothing listening on it.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let up = Upstream::new(
        "first-round",
        &UpstreamConf {
            addrs: vec![addr.to_string()],
            health_check: Some(format!(
                "tcp://{addr}?connection_timeout=1s&failure=3"
            )),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    // pingora starts every backend healthy.
    assert_eq!(true, only_backend_ready(&up));

    // One failed check in the first round is enough.
    up.run_health_check().await.unwrap();
    assert_eq!(false, only_backend_ready(&up));

    // The backend comes up and recovers on the next round.
    let listener = std::net::TcpListener::bind(addr).unwrap();
    up.run_health_check().await.unwrap();
    assert_eq!(true, only_backend_ready(&up));

    // It goes away again: now `failure = 3` applies, so one failed
    // round does not flip it.
    drop(listener);
    up.run_health_check().await.unwrap();
    assert_eq!(true, only_backend_ready(&up));
}

#[tokio::test]
async fn test_select_tcp_peer_round_robin_failover_least_conn_and_hash() {
    // 1. Round robin + failover skip list + PROXY protocol version
    let rr = Upstream::new(
        "tcp_rr",
        &UpstreamConf {
            addrs: vec![
                "127.0.0.1:7001".to_string(),
                "127.0.0.1:7002".to_string(),
            ],
            send_proxy_protocol: Some("v2".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let p1 = rr.select_tcp_peer(None, &[], true).unwrap();
    assert_eq!(Some(ProxyProtocolVersion::V2), p1.send_proxy_protocol);
    assert_eq!(1, rr.stats().processing);
    let p2 = rr
        .select_tcp_peer(None, &[p1.addr_str.to_string()], false)
        .unwrap();
    assert_ne!(p1.addr_str, p2.addr_str);
    assert_eq!(0, rr.completed());

    // 2. Least conn tracks in-flight guard and skips failed backend
    let lc = Upstream::new(
        "tcp_lc",
        &UpstreamConf {
            addrs: vec![
                "127.0.0.1:7011".to_string(),
                "127.0.0.1:7012".to_string(),
            ],
            algo: Some("least_conn".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let held = lc.select_tcp_peer(None, &[], false).unwrap();
    assert_eq!(true, held.inflight.is_some());
    let next = lc.select_tcp_peer(None, &[], false).unwrap();
    assert_ne!(held.addr_str, next.addr_str);
    drop(held);
    drop(next);

    // 3. Consistent hash distributes stably by client_ip
    let hashed = Upstream::new(
        "tcp_hash",
        &UpstreamConf {
            addrs: vec![
                "127.0.0.1:7021".to_string(),
                "127.0.0.1:7022".to_string(),
            ],
            algo: Some("hash:ip".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let a = hashed
        .select_tcp_peer(Some("10.1.2.3"), &[], false)
        .unwrap();
    let b = hashed
        .select_tcp_peer(Some("10.1.2.3"), &[], false)
        .unwrap();
    assert_eq!(a.addr_str, b.addr_str);
}

#[tokio::test]
async fn test_circuit_breaker_auto_enables_backend_stats() {
    let session = request_session().await;
    let (_listeners, addrs) = listening(1);
    let addr = addrs[0].clone();

    // When enable_backend_stats is unset (None), configuring a circuit
    // breaker enables backend_stats automatically so failures trip it.
    let up = Upstream::new(
        "circuit-auto-stats",
        &UpstreamConf {
            addrs: vec![addr.clone()],
            circuit_break_max_consecutive_failures: Some(2),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(true, up.backend_stats.is_some());
    assert_eq!(true, up.circuit_breaker_states.is_some());

    up.on_response(&addr, http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(Some(&0), up.stats().circuit_states.get(&addr));
    assert_eq!(
        true,
        up.new_http_peer(&session, &mut None, false).await.is_some()
    );

    up.on_response(&addr, http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(Some(&1), up.stats().circuit_states.get(&addr));
    assert_eq!(
        true,
        up.new_http_peer(&session, &mut None, false).await.is_none()
    );

    // An explicit enable_backend_stats = false is still respected.
    let disabled = Upstream::new(
        "circuit-disabled-stats",
        &UpstreamConf {
            addrs: vec![addr.clone()],
            enable_backend_stats: Some(false),
            circuit_break_max_consecutive_failures: Some(2),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(false, disabled.backend_stats.is_some());
    disabled.on_response(&addr, http::StatusCode::INTERNAL_SERVER_ERROR);
    disabled.on_response(&addr, http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(Some(&0), disabled.stats().circuit_states.get(&addr));
    assert_eq!(
        true,
        disabled
            .new_http_peer(&session, &mut None, false)
            .await
            .is_some()
    );
}

#[tokio::test]
async fn test_slow_start_startup_backends_warm() {
    let session = request_session().await;
    let (_listeners, addrs) = listening(2);
    let up = Upstream::new(
        "ss-startup",
        &UpstreamConf {
            addrs: addrs.clone(),
            slow_start: Some(Duration::from_secs(30)),
            health_check: Some(
                "tcp://127.0.0.1?connection_timeout=1s".to_string(),
            ),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    up.run_health_check().await.unwrap();

    let ss = up.slow_start.as_ref().unwrap();
    for addr in &addrs {
        let parsed: BackendAddr =
            addr.parse::<std::net::SocketAddr>().unwrap().into();
        assert_eq!(SLOW_START_FULL_BPS, ss.ramp_bps(&parsed));
    }

    let mut counts = HashMap::new();
    for _ in 0..20 {
        let peer = peer_after(&up, &session, &[]).await.unwrap();
        *counts.entry(peer).or_insert(0usize) += 1;
    }
    assert_eq!(Some(&10), counts.get(&addrs[0]), "{counts:?}");
    assert_eq!(Some(&10), counts.get(&addrs[1]), "{counts:?}");
}

#[tokio::test]
async fn test_slow_start_recovered_and_new_backend_round_robin_and_sticky() {
    use crate::slow_start::SlowStart;

    let session = request_session().await;
    let alive = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_warm = alive.local_addr().unwrap().to_string();
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_recover = dead_listener.local_addr().unwrap().to_string();
    drop(dead_listener);

    let up = Upstream::new(
        "ss-rr",
        &UpstreamConf {
            addrs: vec![addr_warm.clone(), addr_recover.clone()],
            slow_start: Some(Duration::from_secs(30)),
            health_check: Some(
                "tcp://127.0.0.1?connection_timeout=1s".to_string(),
            ),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    // Round 1: addr_warm is healthy & warm, addr_recover is down.
    up.run_health_check().await.unwrap();
    assert_eq!(addr_warm, peer_after(&up, &session, &[]).await.unwrap());

    // Bring addr_recover online and run Round 2.
    let _recovered_listener =
        std::net::TcpListener::bind(&addr_recover).unwrap();
    up.run_health_check().await.unwrap();

    let ss = up.slow_start.as_ref().unwrap();
    let warm_key: BackendAddr =
        addr_warm.parse::<std::net::SocketAddr>().unwrap().into();
    let rec_key: BackendAddr =
        addr_recover.parse::<std::net::SocketAddr>().unwrap().into();
    assert_eq!(SLOW_START_FULL_BPS, ss.ramp_bps(&warm_key));
    assert!(ss.ramp_bps(&rec_key) < 2_000);

    let mut warm_hits = 0usize;
    let mut rec_hits = 0usize;
    for _ in 0..40 {
        let chosen = peer_after(&up, &session, &[]).await.unwrap();
        if chosen == addr_warm {
            warm_hits += 1;
        } else if chosen == addr_recover {
            rec_hits += 1;
        }
    }
    assert!(
        warm_hits >= 30 && (1..=10).contains(&rec_hits),
        "expected ~10% on recovered backend, got warm={warm_hits}, rec={rec_hits}"
    );

    // L4 TCP RoundRobin also throttles the warming backend.
    let mut tcp_warm = 0usize;
    let mut tcp_rec = 0usize;
    for _ in 0..40 {
        let peer = up.select_tcp_peer(None, &[], false).unwrap();
        if peer.addr_str.as_ref() == addr_warm {
            tcp_warm += 1;
        } else {
            tcp_rec += 1;
        }
    }
    assert!(
        tcp_warm >= 30 && (1..=10).contains(&tcp_rec),
        "expected ~10% TCP on recovered backend, got warm={tcp_warm}, rec={tcp_rec}"
    );

    // Brand-new backend seen after first_round starts warming automatically.
    let new_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_new = new_listener.local_addr().unwrap().to_string();
    let new_key: BackendAddr =
        addr_new.parse::<std::net::SocketAddr>().unwrap().into();
    let mut dyn_backends = std::collections::BTreeSet::new();
    dyn_backends.insert(pingora::lb::Backend::new(&addr_warm).unwrap());
    dyn_backends.insert(pingora::lb::Backend::new(&addr_new).unwrap());
    let first_round = Arc::new(FirstRound::new());
    let dyn_ss = Arc::new(SlowStart::new(Duration::from_secs(30)));
    // Round 1 only checks addr_warm.
    dyn_ss.record_initial_healthy(&warm_key);
    first_round.finish();
    // Round 2 checks addr_new for the first time after first_round.
    dyn_ss.on_check_pass(&new_key);
    assert_eq!(SLOW_START_FULL_BPS, dyn_ss.ramp_bps(&warm_key));
    assert!(dyn_ss.ramp_bps(&new_key) < 2_000);

    // Sticky: existing valid cookie stays pinned to warming backend; new
    // clients without cookie mostly go to warm backend.
    let sticky_up = Upstream::new(
        "ss-sticky",
        &UpstreamConf {
            addrs: vec![addr_warm.clone(), addr_recover.clone()],
            algo: Some("sticky:route".to_string()),
            slow_start: Some(Duration::from_secs(30)),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    sticky_up.run_health_check().await.unwrap();
    sticky_up
        .slow_start
        .as_ref()
        .unwrap()
        .note_recovered(&rec_key);

    let rec_backend = pingora::lb::Backend::new(&addr_recover).unwrap();
    let rec_cookie = format!("route={:016x}", backend_id(&rec_backend));
    let sticky_req = format!(
        "GET / HTTP/1.1\r\nHost: github.com\r\nCookie: {rec_cookie}\r\n\r\n"
    );
    for _ in 0..10 {
        let mock_io = Builder::new().read(sticky_req.as_bytes()).build();
        let mut s = Session::new_h1(Box::new(mock_io));
        s.read_request().await.unwrap();
        let mut set_cookie = None;
        let peer = sticky_up
            .new_http_peer_for(
                &s,
                PeerAttempt {
                    client_ip: &mut None,
                    count_processing: false,
                    failed: &[],
                    inflight: None,
                    sticky_cookie: Some(&mut set_cookie),
                    location: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(addr_recover, peer.address().to_string());
        assert_eq!(None, set_cookie);
    }

    let mut new_warm = 0usize;
    let mut new_rec = 0usize;
    for _ in 0..40 {
        let mut set_cookie = None;
        let peer = sticky_up
            .new_http_peer_for(
                &session,
                PeerAttempt {
                    client_ip: &mut None,
                    count_processing: false,
                    failed: &[],
                    inflight: None,
                    sticky_cookie: Some(&mut set_cookie),
                    location: None,
                },
            )
            .await
            .unwrap();
        assert!(set_cookie.is_some());
        if peer.address().to_string() == addr_warm {
            new_warm += 1;
        } else {
            new_rec += 1;
        }
    }
    assert!(
        new_warm >= 30 && new_rec <= 10,
        "sticky new clients should favor warm backend: warm={new_warm}, rec={new_rec}"
    );
}

#[tokio::test]
async fn test_slow_start_least_conn_weight_one() {
    let session = request_session().await;
    let alive = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_warm = alive.local_addr().unwrap().to_string();
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_recover = dead_listener.local_addr().unwrap().to_string();
    drop(dead_listener);

    let up = Upstream::new(
        "ss-lc",
        &UpstreamConf {
            addrs: vec![addr_warm.clone(), addr_recover.clone()],
            algo: Some("least_conn".to_string()),
            slow_start: Some(Duration::from_secs(30)),
            health_check: Some(
                "tcp://127.0.0.1?connection_timeout=1s".to_string(),
            ),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    up.run_health_check().await.unwrap();
    let _recovered_listener =
        std::net::TcpListener::bind(&addr_recover).unwrap();
    up.run_health_check().await.unwrap();

    // Concurrent held requests: weight=1 warming backend scales at ~10% capacity.
    let mut held = Vec::new();
    let mut warm_held = 0usize;
    let mut rec_held = 0usize;
    for _ in 0..22 {
        let mut slot = None;
        let peer = up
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
        if peer.address().to_string() == addr_warm {
            warm_held += 1;
        } else {
            rec_held += 1;
        }
        held.push(slot);
    }
    assert!(
        warm_held >= 18 && (1..=4).contains(&rec_held),
        "held least_conn should scale weight=1 by 10x: warm={warm_held}, rec={rec_held}"
    );
    drop(held);

    // Serial requests (inflight == 0): level tie-breaker also ramps smoothly.
    let mut warm_serial = 0usize;
    let mut rec_serial = 0usize;
    for _ in 0..40 {
        let mut slot = None;
        let peer = up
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
        if peer.address().to_string() == addr_warm {
            warm_serial += 1;
        } else {
            rec_serial += 1;
        }
    }
    assert!(
        warm_serial >= 30 && rec_serial <= 10,
        "serial least_conn should throttle warming backend: warm={warm_serial}, rec={rec_serial}"
    );
}

#[tokio::test]
async fn test_slow_start_single_healthy_warming_backend_never_503s() {
    let session = request_session().await;
    for algo in ["round_robin", "least_conn"] {
        for fail_open in [None, Some(true)] {
            let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr_dead = l1.local_addr().unwrap().to_string();
            let second_dead =
                std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr_warming = second_dead.local_addr().unwrap().to_string();
            drop(second_dead);
            let up = Upstream::new(
                "ss-single-healthy",
                &UpstreamConf {
                    addrs: vec![addr_dead.clone(), addr_warming.clone()],
                    algo: Some(algo.to_string()),
                    fail_open,
                    slow_start: Some(Duration::from_secs(30)),
                    health_check: Some(
                        "tcp://127.0.0.1?connection_timeout=1s&failure=1"
                            .to_string(),
                    ),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            // Round 1: addr_dead is up, addr_warming is down.
            up.run_health_check().await.unwrap();

            // Flip: addr_dead goes down, addr_warming comes up (warming!).
            drop(l1);
            let _l2 = std::net::TcpListener::bind(&addr_warming).unwrap();
            up.run_health_check().await.unwrap();

            for i in 0..30 {
                let chosen =
                    peer_after(&up, &session, &[]).await.unwrap_or_else(|| {
                        panic!(
                            "slow_start must never 503 on single healthy backend ({algo}, fail_open={fail_open:?}, req={i})"
                        )
                    });
                assert_eq!(
                    addr_warming, chosen,
                    "must not fail_open onto unhealthy backend ({algo}, fail_open={fail_open:?})"
                );
                let tcp = up.select_tcp_peer(None, &[], false).unwrap();
                assert_eq!(addr_warming, tcp.addr_str.as_ref());
            }
        }
    }
}

#[tokio::test]
async fn test_slow_start_circuit_breaker_and_consistent_hash() {
    let session = request_session().await;
    let (_listeners, addrs) = listening(2);

    // Circuit breaker transition OPEN -> HALF_OPEN -> CLOSED triggers slow start.
    let up = Upstream::new(
        "ss-cb",
        &UpstreamConf {
            addrs: addrs.clone(),
            slow_start: Some(Duration::from_secs(30)),
            circuit_break_max_consecutive_failures: Some(2),
            circuit_break_open_duration: Some(Duration::from_millis(20)),
            circuit_break_half_open_consecutive_success_threshold: Some(1),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    up.on_response(&addrs[1], http::StatusCode::INTERNAL_SERVER_ERROR);
    up.on_response(&addrs[1], http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(Some(&1), up.stats().circuit_states.get(&addrs[1]));

    tokio::time::sleep(Duration::from_millis(30)).await;
    let cb_states = up.circuit_breaker_states.as_ref().unwrap();
    let backend_1 = pingora::lb::Backend::new(&addrs[1]).unwrap();
    assert!(up.accept_backend(&backend_1, true));
    assert_eq!(Some(&2), up.stats().circuit_states.get(&addrs[1]));

    up.on_response(&addrs[1], http::StatusCode::OK);
    assert_eq!(0, cb_states.get_state_code(&addrs[1]));
    let bps_1 = up.slow_start.as_ref().unwrap().ramp_bps(&backend_1.addr);
    assert!(
        bps_1 < 2_000,
        "expected slow start after CB close, got {bps_1}"
    );

    let mut hits_0 = 0usize;
    let mut hits_1 = 0usize;
    for _ in 0..40 {
        let chosen = peer_after(&up, &session, &[]).await.unwrap();
        if chosen == addrs[0] {
            hits_0 += 1;
        } else {
            hits_1 += 1;
        }
    }
    assert!(
        hits_0 >= 30 && hits_1 <= 10,
        "CB recovery should throttle backend 1: b0={hits_0}, b1={hits_1}"
    );

    // Consistent hash must NOT be throttled by slow_start.
    let hashed = Upstream::new(
        "ss-hash",
        &UpstreamConf {
            addrs: addrs.clone(),
            algo: Some("hash:ip".to_string()),
            slow_start: Some(Duration::from_secs(30)),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let first = hashed
        .select_tcp_peer(Some("192.0.2.42"), &[], false)
        .unwrap();
    hashed
        .slow_start
        .as_ref()
        .unwrap()
        .note_recovered(&first.addr);
    for _ in 0..10 {
        let next = hashed
            .select_tcp_peer(Some("192.0.2.42"), &[], false)
            .unwrap();
        assert_eq!(first.addr_str, next.addr_str);
    }
}

#[tokio::test]
async fn test_least_conn_p2c_skew_weights_and_slow_start() {
    let session = request_session().await;
    let count = P2C_BACKEND_THRESHOLD + 8;
    let (mut listeners, addrs) = listening(count);

    // 32 weight=1 backends (0..32) + 8 weight=3 backends (32..40).
    let weighted_addrs: Vec<String> = addrs
        .iter()
        .enumerate()
        .map(|(idx, addr)| {
            if idx >= P2C_BACKEND_THRESHOLD {
                format!("{addr} 3")
            } else {
                addr.clone()
            }
        })
        .collect();
    let up = Upstream::new(
        "least-p2c-skew-weight",
        &UpstreamConf {
            addrs: weighted_addrs,
            algo: Some("least_conn".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    up.run_health_check().await.unwrap();

    // Skew 0..32 (weight=1) with inflight=12 and half of weight=3 (32..36)
    // with inflight=36 (weighted load = 12), while keeping 36..40 (weight=3)
    // lightly loaded (inflight=1 => weighted load = 1/3). Every backend has
    // inflight >= 1 so P2C always draws two candidates and compares load.
    let SelectionLb::RoundRobin(lb) = &up.lb else {
        panic!("expected RoundRobin load balancer");
    };
    let set = lb.backends().get_backend();
    let counts = up.least_conn.as_ref().unwrap();
    let skewed_w1: std::collections::HashSet<&str> = addrs
        [..P2C_BACKEND_THRESHOLD]
        .iter()
        .map(String::as_str)
        .collect();
    let skewed_w3: std::collections::HashSet<&str> = addrs
        [P2C_BACKEND_THRESHOLD..P2C_BACKEND_THRESHOLD + 4]
        .iter()
        .map(String::as_str)
        .collect();
    let light_w3: std::collections::HashSet<&str> = addrs
        [P2C_BACKEND_THRESHOLD + 4..]
        .iter()
        .map(String::as_str)
        .collect();

    for backend in set.iter() {
        let addr = backend.addr.to_string();
        let initial = if skewed_w1.contains(addr.as_str()) {
            12
        } else if skewed_w3.contains(addr.as_str()) {
            36
        } else {
            1
        };
        counts.of(backend, &set).store(initial, Ordering::Relaxed);
    }

    let mut light_w3_hits = 0usize;
    let mut skewed_w3_hits = 0usize;
    let mut skewed_w1_hits = 0usize;
    for _ in 0..2_000 {
        let mut slot = None;
        let peer = up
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
        let addr = peer.address().to_string();
        if light_w3.contains(addr.as_str()) {
            light_w3_hits += 1;
        } else if skewed_w3.contains(addr.as_str()) {
            skewed_w3_hits += 1;
        } else if skewed_w1.contains(addr.as_str()) {
            skewed_w1_hits += 1;
        }
        drop(slot);
    }
    // Under WRR alone light_w3 and skewed_w3 have identical weights (4 * 3 = 12 each,
    // 21.4% share). With 44/56 weight overloaded at load=12, two-choice P2C yields
    // P(light_w3)=38.75% (~775/2000) vs P(skewed_w3)=16.58% (~332/2000, 2.34x ratio).
    assert!(
        light_w3_hits * 2 > skewed_w3_hits * 3 && light_w3_hits >= 600,
        "P2C should avoid skewed weight=3 backends: light_w3={light_w3_hits}, skewed_w3={skewed_w3_hits}, skewed_w1={skewed_w1_hits}"
    );

    // Reset to uniform equal inflight=1 across all 40 backends: weight=3
    // backends (8 of 40) carry 24/56 (~43%) of WRR weight AND lower
    // weighted_load (1/3 vs 1/1), so they dominate weight=1 backends per node.
    for backend in set.iter() {
        counts.of(backend, &set).store(1, Ordering::Relaxed);
    }
    let mut w3_total = 0usize;
    let mut w1_total = 0usize;
    for _ in 0..320 {
        let mut slot = None;
        let peer = up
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
        let addr = peer.address().to_string();
        if skewed_w1.contains(addr.as_str()) {
            w1_total += 1;
        } else {
            w3_total += 1;
        }
        drop(slot);
    }
    // Per-backend average: w3_total/8 vs w1_total/32 must be strongly > 3x.
    assert!(
        w3_total * 32 > w1_total * 8 * 4,
        "weight=3 backends should win significantly more per backend under P2C: w3={w3_total}, w1={w1_total}"
    );

    // P2C + slow_start: 8 recovered backends warming at 10% must be throttled
    // relative to 32 already-warm backends.
    let ss_up = Upstream::new(
        "least-p2c-slow-start",
        &UpstreamConf {
            addrs: addrs.clone(),
            algo: Some("least_conn".to_string()),
            slow_start: Some(Duration::from_secs(30)),
            health_check: Some(
                "tcp://127.0.0.1?connection_timeout=1s".to_string(),
            ),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    ss_up.run_health_check().await.unwrap();
    // Drop last 8 listeners so they fail health check, then bring them back up.
    let down_addrs: Vec<String> = addrs[P2C_BACKEND_THRESHOLD..].to_vec();
    listeners.truncate(P2C_BACKEND_THRESHOLD);
    ss_up.run_health_check().await.unwrap();
    let _rebound: Vec<_> = down_addrs
        .iter()
        .map(|a| std::net::TcpListener::bind(a).unwrap())
        .collect();
    ss_up.run_health_check().await.unwrap();

    let warming_set: std::collections::HashSet<&str> =
        down_addrs.iter().map(String::as_str).collect();
    let mut warm_hits = 0usize;
    let mut warming_hits = 0usize;
    for _ in 0..400 {
        let mut slot = None;
        let peer = ss_up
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
        let addr = peer.address().to_string();
        if warming_set.contains(addr.as_str()) {
            warming_hits += 1;
        } else {
            warm_hits += 1;
        }
        drop(slot);
    }
    assert!(
        warm_hits >= 350 && warming_hits <= 50,
        "P2C + slow_start should throttle warming backends: warm={warm_hits}, warming={warming_hits}"
    );
}

#[tokio::test]
async fn test_udp_health_check_none_and_select_udp_peer_behavior() {
    let udp_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_sock.local_addr().unwrap().to_string();

    // 1. `health_check = "none"` disables background check frequency.
    let none_up = Upstream::new(
        "udp_none",
        &UpstreamConf {
            addrs: vec![udp_addr.clone()],
            health_check: Some("none".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(Duration::ZERO, none_up.lb.get_health_frequency().1);
    assert_eq!(false, none_up.explicit_health_check);

    // 2. Omitted health check: TCP check fails on UDP-only backend, yet
    //    `select_udp_peer` still returns the backend while `select_tcp_peer` does not.
    let implicit_up = Upstream::new(
        "udp_implicit",
        &UpstreamConf {
            addrs: vec![udp_addr.clone()],
            ..Default::default()
        },
        None,
    )
    .unwrap();
    implicit_up.run_health_check().await.unwrap();
    assert!(implicit_up.select_tcp_peer(None, &[], false).is_none());
    assert!(implicit_up.select_udp_peer(None, &[], false).is_some());

    // 3. Explicit `udp://` check expecting unmatched response marks backend
    //    unhealthy and `select_udp_peer` obeys `fail_open = false`.
    let explicit_up = Upstream::new(
        "udp_explicit",
        &UpstreamConf {
            addrs: vec![udp_addr],
            health_check: Some(
                "udp://udp_explicit?send=ping&expect=pong&read_timeout=60ms&failure=1"
                    .to_string(),
            ),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(true, explicit_up.explicit_health_check);
    explicit_up.run_health_check().await.unwrap();
    assert!(explicit_up.select_udp_peer(None, &[], false).is_none());
}
