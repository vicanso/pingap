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

use crate::{LOG_TARGET, UpstreamProvider};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use dashmap::DashSet;
use pingap_core::{
    BackgroundTask, BackgroundTaskService, Error as ServiceError,
    NotificationData, NotificationLevel, NotificationSender,
};
use pingora::lb::Backend;
use pingora::lb::health_check::HealthObserve;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, error};

pub struct BackendObserveNotification {
    name: String,
    sender: Arc<NotificationSender>,
}

impl BackendObserveNotification {
    pub fn new(name: String, sender: Arc<NotificationSender>) -> Self {
        Self { name, sender }
    }
}

#[async_trait]
impl HealthObserve for BackendObserveNotification {
    async fn observe(&self, backend: &Backend, healthy: bool) {
        let addr = backend.addr.to_string();
        let template = format!("upstream {}({addr}) becomes ", self.name);
        let info = if healthy {
            (NotificationLevel::Info, format!("{template}healthy"))
        } else {
            (NotificationLevel::Error, format!("{template}unhealthy"))
        };

        self.sender
            .notify(NotificationData {
                category: "backend_status".to_string(),
                level: info.0,
                title: "Upstream backend status changed".to_string(),
                message: info.1,
            })
            .await;
    }
}

#[async_trait]
impl BackgroundTask for HealthCheckTask {
    async fn execute(&self, check_count: u32) -> Result<bool, ServiceError> {
        // get upstream names
        let mut upstreams = self.upstream_provider.list();
        upstreams.retain(|(_, up)| !up.is_transparent());
        let interval = self.interval;
        // Run the health check of each upstream, each as a task of its
        // own, and do not wait for them. The round used to end when the
        // slowest was done: an upstream whose backends all ran into the
        // check timeout held up the next round of every other upstream,
        // their service discovery included, for as long as it took.
        // What a slow upstream holds up now is itself: while its round is
        // still going on it is not given another.
        for (name, up) in upstreams {
            if !self.running.insert(name.clone()) {
                debug!(
                    target: LOG_TARGET,
                    name,
                    "health check of the last round is still running, skip"
                );
                continue;
            }
            let done = RoundDone {
                running: self.running.clone(),
                name: name.clone(),
            };
            let runtime = pingora_runtime::current_handle();
            runtime.spawn(async move {
                // On every way out of the task, a panic included.
                let _done = done;
                let check_frequency_matched = |frequency: Duration| -> bool {
                    is_due(check_count, frequency, interval)
                };

                // get update frequency(update service)
                // and health check frequency
                let (update_frequency, health_check_frequency) =
                    up.lb.get_health_frequency();

                // the first time should match update check (static discovery
                // already loaded synchronously at construction / reload)
                if !up.is_static_discovery
                    && (check_count == 0
                        || (!update_frequency.is_zero()
                            && check_frequency_matched(update_frequency)))
                {
                    let update_backend_start_time = Instant::now();
                    let result = up.lb.update().await;
                    if let Err(e) = result {
                        error!(
                            target: LOG_TARGET,
                            error = %e,
                            name,
                            "update backends fail"
                        )
                    } else {
                        up.prune_to_current_backends();
                        debug!(
                            target: LOG_TARGET,
                            name,
                            elapsed = format!(
                                "{}ms",
                                update_backend_start_time.elapsed().as_millis()
                            ),
                            "update backend success"
                        );
                    }
                }

                // health check
                if health_check_frequency.is_zero()
                    || !check_frequency_matched(health_check_frequency)
                {
                    return;
                }
                let health_check_start_time = Instant::now();
                up.check_backends().await;
                debug!(
                    target: LOG_TARGET,
                    name,
                    elapsed = format!(
                        "{}ms",
                        health_check_start_time.elapsed().as_millis()
                    ),
                    "health check is done"
                );
            });
        }

        // each 10 times, check unhealthy upstreams
        if check_count % 10 == 1 {
            let current_unhealthy_upstreams =
                self.unhealthy_upstreams.load().clone();
            let mut notify_healthy_upstreams = vec![];
            let mut unhealthy_upstreams = vec![];
            for (name, status) in self.upstream_provider.healthy_status().iter()
            {
                if self
                    .upstream_provider
                    .get(name)
                    .is_some_and(|up| up.is_transparent())
                {
                    continue;
                }
                if status.healthy == 0 {
                    unhealthy_upstreams.push(name.to_string());
                } else if current_unhealthy_upstreams.contains(name) {
                    notify_healthy_upstreams.push(name.to_string());
                }
            }
            let mut notify_unhealthy_upstreams = vec![];
            for name in unhealthy_upstreams.iter() {
                if !current_unhealthy_upstreams.contains(name) {
                    notify_unhealthy_upstreams.push(name.to_string());
                }
            }
            self.unhealthy_upstreams
                .store(Arc::new(unhealthy_upstreams));
            if let Some(sender) = &self.sender {
                if !notify_unhealthy_upstreams.is_empty() {
                    let data = NotificationData {
                        category: "upstream_status".to_string(),
                        title: "Upstream unhealthy".to_string(),
                        message: notify_unhealthy_upstreams.join(", "),
                        level: NotificationLevel::Error,
                    };
                    sender.notify(data).await;
                }
                if !notify_healthy_upstreams.is_empty() {
                    let data = NotificationData {
                        category: "upstream_status".to_string(),
                        title: "Upstream healthy".to_string(),
                        message: notify_healthy_upstreams.join(", "),
                        ..Default::default()
                    };
                    sender.notify(data).await;
                }
            }
        }
        Ok(true)
    }
}

/// Whether something with a period of `frequency` is due on tick
/// `check_count` of a task that ticks every `interval`.
///
/// The period is rounded up to whole ticks, and is never less than one. It
/// used to be cut down to whole seconds first, which made anything under a
/// second a period of zero ticks: a `check_frequency` of `500ms` ran the
/// health check on the first tick and never again.
fn is_due(check_count: u32, frequency: Duration, interval: Duration) -> bool {
    let ticks = frequency
        .as_millis()
        .div_ceil(interval.as_millis().max(1))
        .clamp(1, u32::MAX as u128) as u32;
    check_count.is_multiple_of(ticks)
}

struct HealthCheckTask {
    interval: Duration,
    sender: Option<Arc<NotificationSender>>,
    unhealthy_upstreams: ArcSwap<Vec<String>>,
    upstream_provider: Arc<dyn UpstreamProvider>,
    /// The upstreams whose round is still going on.
    running: Arc<DashSet<String>>,
}

/// Takes an upstream out of the running set when its round ends.
struct RoundDone {
    running: Arc<DashSet<String>>,
    name: String,
}

impl Drop for RoundDone {
    fn drop(&mut self) {
        self.running.remove(&self.name);
    }
}

pub fn new_upstream_health_check_task(
    upstream_provider: Arc<dyn UpstreamProvider>,
    interval: Duration,
    sender: Option<Arc<NotificationSender>>,
) -> BackgroundTaskService {
    let task = Box::new(HealthCheckTask {
        interval,
        sender,
        unhealthy_upstreams: ArcSwap::new(Arc::new(vec![])),
        upstream_provider,
        running: Arc::new(DashSet::new()),
    });
    let name = "upstream_health_check";
    let mut service =
        BackgroundTaskService::new_single(name, interval, name, task);
    service.set_immediately(true);
    service
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slow_start::SLOW_START_FULL_BPS;
    use crate::upstream::Upstream;
    use pingap_config::UpstreamConf;
    use pingap_discovery::TRANSPARENT_DISCOVERY;
    use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct MapProvider(HashMap<String, Arc<Upstream>>);

    impl UpstreamProvider for MapProvider {
        fn get(&self, name: &str) -> Option<Arc<Upstream>> {
            self.0.get(name).cloned()
        }

        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }

    struct RecordingNotification {
        events: Arc<std::sync::Mutex<Vec<(NotificationLevel, String, String)>>>,
    }

    #[async_trait]
    impl pingap_core::Notification for RecordingNotification {
        async fn notify(&self, data: NotificationData) {
            self.events.lock().unwrap().push((
                data.level,
                data.title,
                data.message,
            ));
        }
    }

    async fn spawn_http_server(respond_ok: Arc<AtomicBool>) -> String {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let ok = respond_ok.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    let body = if ok {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                            .as_slice()
                    } else {
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
                            .as_slice()
                    };
                    let _ = stream.write_all(body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        addr
    }

    async fn wait_task_idle(task: &HealthCheckTask) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !task.running.is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(true, task.running.is_empty());
    }

    /// Regression: a round of the health check task ended when the slowest
    /// upstream was done, so one whose backends ran into the timeout held
    /// up the checks and the service discovery of all the others.
    #[tokio::test]
    async fn test_slow_upstream_does_not_hold_up_the_round() {
        struct Provider(Vec<Arc<Upstream>>);
        impl UpstreamProvider for Provider {
            fn get(&self, name: &str) -> Option<Arc<Upstream>> {
                self.0.iter().find(|up| up.name.as_ref() == name).cloned()
            }
            fn list(&self) -> Vec<(String, Arc<Upstream>)> {
                self.0
                    .iter()
                    .map(|up| (up.name.to_string(), up.clone()))
                    .collect()
            }
        }

        // Takes the connection and never answers: the http check of this
        // upstream runs until its read timeout.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let silent_addr = silent.local_addr().unwrap().to_string();
        // Nobody listens there: its tcp check fails at once.
        let closed_addr = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().to_string()
        };
        let new_upstream = |name: &str, addr: &str, health_check: String| {
            Arc::new(
                Upstream::new(
                    name,
                    &UpstreamConf {
                        addrs: vec![addr.to_string()],
                        health_check: Some(health_check),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap(),
            )
        };
        let task = HealthCheckTask {
            interval: Duration::from_secs(10),
            sender: None,
            unhealthy_upstreams: Default::default(),
            upstream_provider: Arc::new(Provider(vec![
                new_upstream(
                    "slow",
                    &silent_addr,
                    format!(
                        "http://{silent_addr}/ping?connection_timeout=1s&read_timeout=2s"
                    ),
                ),
                new_upstream(
                    "fast",
                    &closed_addr,
                    format!("tcp://{closed_addr}?connection_timeout=1s"),
                ),
            ])),
            running: Default::default(),
        };

        let start = Instant::now();
        task.execute(0).await.unwrap();
        assert_eq!(true, start.elapsed() < Duration::from_secs(1));
        let deadline = Instant::now() + Duration::from_millis(1500);
        while task.running.contains("fast") && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The fast one is done, the slow one still at it.
        assert_eq!(false, task.running.contains("fast"));
        assert_eq!(true, task.running.contains("slow"));

        // The next round leaves the slow one alone and checks the other.
        let start = Instant::now();
        task.execute(1).await.unwrap();
        assert_eq!(true, start.elapsed() < Duration::from_secs(1));
        assert_eq!(1, task.running.iter().filter(|n| **n == "slow").count());

        // Its round ends with the timeout, and it is free for the next.
        let deadline = Instant::now() + Duration::from_secs(8);
        while !task.running.is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(true, task.running.is_empty());
        drop(silent);
    }

    /// Regression: a period under one second was a period of zero ticks,
    /// due on the first tick only.
    #[test]
    fn test_is_due() {
        let tick = Duration::from_secs(10);
        let due = |frequency: Duration| -> Vec<u32> {
            (0..7)
                .filter(|count| is_due(*count, frequency, tick))
                .collect()
        };
        let every_tick: Vec<u32> = (0..7).collect();
        // Shorter than a tick: every tick, which is as often as it gets.
        assert_eq!(every_tick, due(Duration::from_millis(500)));
        assert_eq!(every_tick, due(Duration::ZERO));
        assert_eq!(every_tick, due(Duration::from_secs(3)));
        assert_eq!(every_tick, due(Duration::from_secs(10)));
        // Rounded up to whole ticks.
        assert_eq!(vec![0, 2, 4, 6], due(Duration::from_secs(11)));
        assert_eq!(vec![0, 2, 4, 6], due(Duration::from_secs(20)));
        assert_eq!(vec![0, 3, 6], due(Duration::from_millis(20_001)));
        assert_eq!(vec![0, 6], due(Duration::from_secs(60)));
    }

    #[tokio::test]
    async fn test_health_check_task_excludes_transparent_and_prunes_dynamic() {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sender: Arc<NotificationSender> =
            Arc::new(Box::new(RecordingNotification {
                events: events.clone(),
            }));

        // HTTP discovery server whose response we swap dynamically.
        let disc_body = Arc::new(parking_lot::Mutex::new(String::new()));
        let disc_fail = Arc::new(AtomicBool::new(false));
        let disc_listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let disc_addr = disc_listener.local_addr().unwrap();
        let disc_body_bg = disc_body.clone();
        let disc_fail_bg = disc_fail.clone();
        let disc_srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = disc_listener.accept().await {
                let body = disc_body_bg.lock().clone();
                let fail = disc_fail_bg.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let resp = if fail {
                        concat!(
                            "HTTP/1.1 500 Err\r\n",
                            "Content-Length: 0\r\n",
                            "Connection: close\r\n\r\n",
                        )
                        .to_string()
                    } else {
                        format!(
                            concat!(
                                "HTTP/1.1 200 OK\r\n",
                                "Content-Type: application/json\r\n",
                                "Content-Length: {}\r\n",
                                "Connection: close\r\n\r\n{}",
                            ),
                            body.len(),
                            body
                        )
                    };
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let b1 = spawn_http_server(Arc::new(AtomicBool::new(true))).await;
        let b2 = spawn_http_server(Arc::new(AtomicBool::new(true))).await;
        let b1_addr: BackendAddr = b1.parse().unwrap();
        let b2_addr: BackendAddr = b2.parse().unwrap();

        *disc_body.lock() = format!(r#"["{b1}"]"#);

        let transparent_up = Arc::new(
            Upstream::new(
                "transparent_svc",
                &UpstreamConf {
                    discovery: Some(TRANSPARENT_DISCOVERY.to_string()),
                    ..Default::default()
                },
                Some(sender.clone()),
            )
            .unwrap(),
        );
        let dead_addr = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };
        let unhealthy_up = Arc::new(
            Upstream::new(
                "down_svc",
                &UpstreamConf {
                    addrs: vec![dead_addr.clone()],
                    health_check: Some(
                        "tcp://down?connection_timeout=100ms&failure=1"
                            .to_string(),
                    ),
                    ..Default::default()
                },
                Some(sender.clone()),
            )
            .unwrap(),
        );
        unhealthy_up.run_health_check().await.unwrap();

        let dynamic_up = Arc::new(
            Upstream::new(
                "dyn_svc",
                &UpstreamConf {
                    addrs: vec![format!("http://{disc_addr}/endpoints")],
                    discovery: Some("http".to_string()),
                    algo: Some("least_conn".to_string()),
                    slow_start: Some(Duration::from_secs(30)),
                    health_check: Some(
                        concat!(
                            "http://127.0.0.1/?connection_timeout=150ms",
                            "&read_timeout=150ms",
                        )
                        .to_string(),
                    ),
                    circuit_break_max_consecutive_failures: Some(2),
                    circuit_break_open_duration: Some(Duration::from_secs(30)),
                    enable_backend_stats: Some(true),
                    update_frequency: Some(Duration::from_secs(10)),
                    ..Default::default()
                },
                Some(sender.clone()),
            )
            .unwrap(),
        );

        let provider = Arc::new(MapProvider(HashMap::from([
            ("transparent_svc".to_string(), transparent_up.clone()),
            ("down_svc".to_string(), unhealthy_up.clone()),
            ("dyn_svc".to_string(), dynamic_up.clone()),
        ])));
        let task = HealthCheckTask {
            interval: Duration::from_secs(10),
            sender: Some(sender),
            unhealthy_upstreams: Default::default(),
            upstream_provider: provider,
            running: Default::default(),
        };

        // Tick 0: runs dynamic discovery (`b1`) and health checks (`b1` warm).
        task.execute(0).await.unwrap();
        wait_task_idle(&task).await;

        // Populate all 5 per-backend state stores on `b1`.
        dynamic_up.address_of(&b1_addr);
        if let Some(stats) = &dynamic_up.backend_stats {
            stats.on_transport_failure(&b1);
            stats.on_transport_failure(&b1);
            if let Some(cb) = &dynamic_up.circuit_breaker_states {
                cb.update_state_after_request(&b1, true, stats);
                assert_eq!(1, cb.get_state_code(&b1));
            }
            assert_eq!(2, stats.get_consecutive_failures(&b1));
        }
        if let Some(counts) = &dynamic_up.least_conn {
            let b = dynamic_up
                .get_backends()
                .unwrap()
                .get_backend()
                .iter()
                .next()
                .unwrap()
                .clone();
            let guard = counts
                .of(&b, &dynamic_up.get_backends().unwrap().get_backend());
            drop(guard);
            assert_eq!(1, counts.counts.len());
        }
        assert_eq!(1, dynamic_up.address_cache.addrs.len());
        assert_eq!(
            SLOW_START_FULL_BPS,
            dynamic_up.slow_start.as_ref().unwrap().ramp_bps(&b1_addr)
        );

        // Discovery error keeps last-known-good backends and does NOT prune.
        disc_fail.store(true, Ordering::Relaxed);
        task.execute(1).await.unwrap();
        wait_task_idle(&task).await;
        assert_eq!(
            1,
            dynamic_up
                .circuit_breaker_states
                .as_ref()
                .unwrap()
                .get_state_code(&b1)
        );
        assert_eq!(1, dynamic_up.address_cache.addrs.len());

        // Verify tick 1 (`check_count % 10 == 1`) alerted `down_svc` ONLY,
        // excluding `transparent_svc` despite its 0/0 healthy_status.
        let unhealthy_msgs: Vec<String> = events
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, title, _)| title == "Upstream unhealthy")
            .map(|(_, _, msg)| msg.clone())
            .collect();
        assert_eq!(vec!["down_svc".to_string()], unhealthy_msgs);
        let _ = NotificationData::default();

        // Now discovery drops `b1` and adds `b2`: tick 2 prunes `b1` from all
        // 5 stores (CircuitStates, SlowStart, BackendStats, InflightCounts,
        // BackendAddressCache).
        disc_fail.store(false, Ordering::Relaxed);
        *disc_body.lock() = format!(r#"["{b2}"]"#);
        task.execute(2).await.unwrap();
        wait_task_idle(&task).await;

        let cb = dynamic_up.circuit_breaker_states.as_ref().unwrap();
        assert_eq!(0, cb.get_state_code(&b1));
        assert_eq!(true, cb.get_all_state_codes().is_empty());
        assert_eq!(
            0,
            dynamic_up
                .backend_stats
                .as_ref()
                .unwrap()
                .get_consecutive_failures(&b1)
        );
        assert_eq!(
            false,
            dynamic_up
                .least_conn
                .as_ref()
                .unwrap()
                .counts
                .contains_key(&b1_addr)
        );
        assert_eq!(
            false,
            dynamic_up.address_cache.addrs.contains_key(&b1_addr)
        );
        assert_eq!(
            false,
            dynamic_up
                .slow_start
                .as_ref()
                .unwrap()
                .states
                .contains_key(&b1_addr)
        );
        assert_eq!(
            true,
            dynamic_up
                .slow_start
                .as_ref()
                .unwrap()
                .states
                .contains_key(&b2_addr)
        );

        // Recycled IP (`b1` re-discovered later) must enter SlowStart warming
        // (`< SLOW_START_FULL_BPS`) rather than bypassing as stale-warm.
        *disc_body.lock() = format!(r#"["{b1}", "{b2}"]"#);
        task.execute(3).await.unwrap();
        wait_task_idle(&task).await;
        assert_eq!(
            true,
            dynamic_up.slow_start.as_ref().unwrap().ramp_bps(&b1_addr)
                < SLOW_START_FULL_BPS
        );

        disc_srv.abort();
    }

    #[tokio::test]
    async fn test_health_check_task_unhealthy_recovery_notifications() {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sender: Arc<NotificationSender> =
            Arc::new(Box::new(RecordingNotification {
                events: events.clone(),
            }));

        let svc_ok = Arc::new(AtomicBool::new(false));
        let svc_addr = spawn_http_server(svc_ok.clone()).await;

        let transparent_up = Arc::new(
            Upstream::new(
                "transparent_svc",
                &UpstreamConf {
                    discovery: Some(TRANSPARENT_DISCOVERY.to_string()),
                    ..Default::default()
                },
                Some(sender.clone()),
            )
            .unwrap(),
        );
        let svc_up = Arc::new(
            Upstream::new(
                "api_svc",
                &UpstreamConf {
                    addrs: vec![svc_addr],
                    health_check: Some(
                        concat!(
                            "http://127.0.0.1/?connection_timeout=150ms",
                            "&read_timeout=150ms&failure=1&success=1",
                        )
                        .to_string(),
                    ),
                    ..Default::default()
                },
                Some(sender.clone()),
            )
            .unwrap(),
        );

        let provider = Arc::new(MapProvider(HashMap::from([
            ("transparent_svc".to_string(), transparent_up),
            ("api_svc".to_string(), svc_up),
        ])));
        let task = HealthCheckTask {
            interval: Duration::from_secs(10),
            sender: Some(sender),
            unhealthy_upstreams: Default::default(),
            upstream_provider: provider,
            running: Default::default(),
        };

        // Tick 0: initial check marks `api_svc` unhealthy; `0 % 10 != 1`, so no alert yet.
        task.execute(0).await.unwrap();
        wait_task_idle(&task).await;
        events.lock().unwrap().clear();

        // Tick 1 (`check_count % 10 == 1`): notifies `"Upstream unhealthy"` for `api_svc`,
        // excluding `transparent_svc` despite its 0 healthy backends.
        task.execute(1).await.unwrap();
        wait_task_idle(&task).await;
        {
            let recorded = events.lock().unwrap();
            let status_events: Vec<_> = recorded
                .iter()
                .filter(|(_, title, _)| {
                    title == "Upstream unhealthy" || title == "Upstream healthy"
                })
                .cloned()
                .collect();
            assert_eq!(
                vec![(
                    NotificationLevel::Error,
                    "Upstream unhealthy".to_string(),
                    "api_svc".to_string(),
                )],
                status_events
            );
        }

        // Tick 11 (`check_count % 10 == 1`): still unhealthy -> must NOT duplicate alert.
        task.execute(11).await.unwrap();
        wait_task_idle(&task).await;
        {
            let recorded = events.lock().unwrap();
            let unhealthy_count = recorded
                .iter()
                .filter(|(_, title, _)| title == "Upstream unhealthy")
                .count();
            let healthy_count = recorded
                .iter()
                .filter(|(_, title, _)| title == "Upstream healthy")
                .count();
            assert_eq!(1, unhealthy_count);
            assert_eq!(0, healthy_count);
        }

        // Recover backend and complete a health check round before tick 21.
        svc_ok.store(true, Ordering::Relaxed);
        task.execute(12).await.unwrap();
        wait_task_idle(&task).await;

        // Tick 21 (`check_count % 10 == 1`): notifies `"Upstream healthy"` upon recovery.
        task.execute(21).await.unwrap();
        wait_task_idle(&task).await;
        let recorded = events.lock().unwrap();
        let status_events: Vec<_> = recorded
            .iter()
            .filter(|(_, title, _)| {
                title == "Upstream unhealthy" || title == "Upstream healthy"
            })
            .cloned()
            .collect();
        assert_eq!(
            vec![
                (
                    NotificationLevel::Error,
                    "Upstream unhealthy".to_string(),
                    "api_svc".to_string(),
                ),
                (
                    NotificationLevel::Info,
                    "Upstream healthy".to_string(),
                    "api_svc".to_string(),
                ),
            ],
            status_events
        );
    }
}
