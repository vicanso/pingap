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

use async_trait::async_trait;
use pingap_config::{ConfigManager, EventObserver};
use pingap_core::{
    ClusterQuotaEvent, ClusterQuotaRegistry, global_cluster_quota_registry,
};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

static LOG_TARGET: &str = "main::cluster_quota";
const CLUSTER_QUOTA_CHANNEL: &str = "cluster_quota";
const MAX_DELTAS_PER_EVENT: usize = 2_000;
const IDLE_FLUSH_SLEEP: Duration = Duration::from_secs(60);
const MIN_BACKOFF_MS: u64 = 500;
const MAX_BACKOFF_MS: u64 = 60_000;
const PUBLISH_MAX_BACKOFF_MS: u64 = 30_000;
const WATCH_HELD: Duration = Duration::from_secs(60);

/// Synchronizes `ExactRate` usage deltas across instances backed by an event
/// bus (`etcd://`) in the background without adding network I/O to requests.
pub struct ClusterQuotaService {
    config_manager: Arc<ConfigManager>,
    registry: Arc<ClusterQuotaRegistry>,
}

/// Creates a new [`ClusterQuotaService`] bound to `config_manager` and the
/// process-wide quota registry.
pub fn new_cluster_quota_service(
    config_manager: Arc<ConfigManager>,
) -> ClusterQuotaService {
    ClusterQuotaService::with_registry(
        config_manager,
        global_cluster_quota_registry(),
    )
}

impl ClusterQuotaService {
    /// Creates a [`ClusterQuotaService`] backed by an explicit registry.
    pub(crate) fn with_registry(
        config_manager: Arc<ConfigManager>,
        registry: Arc<ClusterQuotaRegistry>,
    ) -> Self {
        Self {
            config_manager,
            registry,
        }
    }
}

fn event_ttl_for(interval_ms: u64) -> Duration {
    Duration::from_secs(((interval_ms / 1000).saturating_mul(2)).clamp(15, 60))
}

struct OutboundPublishState {
    backoff_ms: u64,
    next_attempt_after: Option<Instant>,
}

impl OutboundPublishState {
    fn new() -> Self {
        Self {
            backoff_ms: 0,
            next_attempt_after: None,
        }
    }

    fn is_cooling_down(&self) -> bool {
        self.next_attempt_after
            .is_some_and(|deadline| Instant::now() < deadline)
    }

    fn record_success(&mut self) {
        self.backoff_ms = 0;
        self.next_attempt_after = None;
    }

    fn record_failure(&mut self) {
        self.backoff_ms = if self.backoff_ms == 0 {
            MIN_BACKOFF_MS
        } else {
            (self.backoff_ms * 2).min(PUBLISH_MAX_BACKOFF_MS)
        };
        self.next_attempt_after =
            Some(Instant::now() + Duration::from_millis(self.backoff_ms));
    }
}

async fn flush_due_quotas(
    config_manager: &ConfigManager,
    registry: &ClusterQuotaRegistry,
    origin: &str,
    publish_state: &mut OutboundPublishState,
) -> Duration {
    let (events, next_wait) = registry.drain_due(origin, MAX_DELTAS_PER_EVENT);
    let sleep_for = next_wait.unwrap_or(IDLE_FLUSH_SLEEP);
    if events.is_empty() || publish_state.is_cooling_down() {
        return sleep_for;
    }

    for event in events {
        let ttl = event_ttl_for(event.interval_ms);
        let payload = match serde_json::to_string(&event) {
            Ok(payload) => payload,
            Err(err) => {
                warn!(
                    target: LOG_TARGET,
                    error = %err,
                    bucket = event.bucket,
                    "serialize cluster quota event fail"
                );
                continue;
            },
        };
        if let Err(err) = config_manager
            .publish_event(CLUSTER_QUOTA_CHANNEL, &payload, ttl)
            .await
        {
            publish_state.record_failure();
            warn!(
                target: LOG_TARGET,
                error = %err,
                bucket = event.bucket,
                backoff_ms = publish_state.backoff_ms,
                "publish cluster quota delta fail"
            );
            return sleep_for;
        }
        publish_state.record_success();
    }
    sleep_for
}

fn handle_incoming_payload(
    registry: &ClusterQuotaRegistry,
    payload: &str,
    local_origin: &str,
) {
    let event: ClusterQuotaEvent = match serde_json::from_str(payload) {
        Ok(event) => event,
        Err(err) => {
            warn!(
                target: LOG_TARGET,
                error = %err,
                "decode cluster quota event fail"
            );
            return;
        },
    };
    if event.origin == local_origin {
        return;
    }
    let applied = registry.apply_event(&event);
    debug!(
        target: LOG_TARGET,
        from_origin = event.origin,
        bucket = event.bucket,
        applied,
        "applied cluster quota delta"
    );
}

enum EventPoll {
    Connected,
    Batch(Vec<String>),
}

async fn poll_event_batch(
    config_manager: &ConfigManager,
    observer: Option<EventObserver>,
    backoff_ms: u64,
) -> (
    Option<EventObserver>,
    Result<EventPoll, pingap_config::Error>,
) {
    let Some(mut current) = observer else {
        if backoff_ms > 0 {
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
        return match config_manager
            .subscribe_events(CLUSTER_QUOTA_CHANNEL)
            .await
        {
            Ok(obs) => (obs, Ok(EventPoll::Connected)),
            Err(err) => (None, Err(err)),
        };
    };
    match current.next_events().await {
        Ok(batch) => (Some(current), Ok(EventPoll::Batch(batch))),
        Err(err) => (None, Err(err)),
    }
}

fn handle_watch_outcome(
    registry: &ClusterQuotaRegistry,
    origin: &str,
    observer_present: bool,
    result: Result<EventPoll, pingap_config::Error>,
    backoff_ms: &mut u64,
    watching_since: &mut Option<Instant>,
) -> bool {
    match result {
        Ok(EventPoll::Connected) => {
            if !observer_present {
                return false;
            }
            *watching_since = Some(Instant::now());
        },
        Ok(EventPoll::Batch(payloads)) => {
            if !payloads.is_empty() {
                *backoff_ms = MIN_BACKOFF_MS;
            }
            for payload in payloads {
                handle_incoming_payload(registry, &payload, origin);
            }
        },
        Err(err) => {
            warn!(
                target: LOG_TARGET,
                error = %err,
                "cluster quota watch fail"
            );
            let held = watching_since
                .take()
                .is_some_and(|since| since.elapsed() >= WATCH_HELD);
            if held || *backoff_ms == 0 {
                *backoff_ms = MIN_BACKOFF_MS;
            } else {
                *backoff_ms = (*backoff_ms * 2).min(MAX_BACKOFF_MS);
            }
        },
    }
    true
}

#[async_trait]
impl BackgroundService for ClusterQuotaService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        if !self.config_manager.support_events() {
            return;
        }
        let origin = format!("{}-{}", std::process::id(), nanoid::nanoid!(8));
        info!(target: LOG_TARGET, origin, "cluster quota sync service started");

        let mut backoff_ms = 0_u64;
        let mut watching_since: Option<Instant> = None;
        let mut publish_state = OutboundPublishState::new();
        let initial_wait = self
            .registry
            .drain_due(&origin, MAX_DELTAS_PER_EVENT)
            .1
            .unwrap_or(IDLE_FLUSH_SLEEP);
        let flush_sleep = tokio::time::sleep(initial_wait);
        tokio::pin!(flush_sleep);
        let next = poll_event_batch(&self.config_manager, None, 0);
        tokio::pin!(next);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    break;
                }
                () = &mut flush_sleep => {
                    let wait = flush_due_quotas(
                        &self.config_manager,
                        &self.registry,
                        &origin,
                        &mut publish_state,
                    )
                    .await;
                    flush_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + wait);
                }
                () = self.registry.wakeup().notified() => {
                    let wait = flush_due_quotas(
                        &self.config_manager,
                        &self.registry,
                        &origin,
                        &mut publish_state,
                    )
                    .await;
                    flush_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + wait);
                }
                (observer, result) = &mut next => {
                    if !handle_watch_outcome(
                        &self.registry,
                        &origin,
                        observer.is_some(),
                        result,
                        &mut backoff_ms,
                        &mut watching_since,
                    ) {
                        break;
                    }
                    let wait = if observer.is_none() { backoff_ms } else { 0 };
                    next.set(poll_event_batch(&self.config_manager, observer, wait));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_config::new_etcd_config_manager;
    use pingap_core::ExactRate;
    use pretty_assertions::assert_eq;
    use tokio::sync::watch;

    #[test]
    fn test_handle_incoming_payload_filters_origin_and_merges_remote() {
        let reg = ClusterQuotaRegistry::new();
        let rate = Arc::new(ExactRate::new_clustered(
            64,
            Duration::from_secs(60),
            "limit:api",
        ));
        reg.register("limit:api", Duration::from_secs(1), &rate);

        // Drain key hash from a matching peer instance.
        let peer =
            ExactRate::new_clustered(64, Duration::from_secs(60), "limit:api");
        peer.add_tokens("tenant-1", 4);
        let deltas = peer.drain_local_deltas();

        // Self-origin event is ignored cleanly.
        let self_payload = serde_json::to_string(&ClusterQuotaEvent {
            origin: "node-self".to_string(),
            bucket: "limit:api".to_string(),
            interval_ms: 60_000,
            deltas: deltas.clone(),
        })
        .unwrap();
        handle_incoming_payload(&reg, &self_payload, "node-self");
        assert_eq!(0.0, rate.current_rate("tenant-1").0);

        // Mismatched interval_ms is ignored cleanly.
        let bad_interval = serde_json::to_string(&ClusterQuotaEvent {
            origin: "node-peer".to_string(),
            bucket: "limit:api".to_string(),
            interval_ms: 10_000,
            deltas: deltas.clone(),
        })
        .unwrap();
        handle_incoming_payload(&reg, &bad_interval, "node-self");
        assert_eq!(0.0, rate.current_rate("tenant-1").0);

        // Peer event applies deltas without re-enqueuing outbound local deltas.
        let peer_payload = serde_json::to_string(&ClusterQuotaEvent {
            origin: "node-peer".to_string(),
            bucket: "limit:api".to_string(),
            interval_ms: 60_000,
            deltas,
        })
        .unwrap();
        handle_incoming_payload(&reg, &peer_payload, "node-self");
        assert_eq!(4.0, rate.current_rate("tenant-1").0);
        assert!(rate.drain_local_deltas().is_empty());
    }

    #[tokio::test]
    async fn test_two_node_etcd_cluster_quota_sync_for_limit_and_token_quota() {
        let prefix = format!("quota-sync-{}", nanoid::nanoid!(12));
        let url = format!("etcd://127.0.0.1:2379/{prefix}?timeout=2s");
        let manager_a = Arc::new(new_etcd_config_manager(&url).unwrap());
        let manager_b = Arc::new(new_etcd_config_manager(&url).unwrap());
        assert_eq!(true, manager_a.support_events());

        let reg_a = Arc::new(ClusterQuotaRegistry::new());
        let reg_b = Arc::new(ClusterQuotaRegistry::new());

        let limit_a = Arc::new(ExactRate::new_clustered(
            128,
            Duration::from_secs(60),
            "limit:api",
        ));
        let limit_b = Arc::new(ExactRate::new_clustered(
            128,
            Duration::from_secs(60),
            "limit:api",
        ));
        let token_a = Arc::new(ExactRate::new_clustered(
            128,
            Duration::from_secs(60),
            "token_quota:llm",
        ));
        let token_b = Arc::new(ExactRate::new_clustered(
            128,
            Duration::from_secs(60),
            "token_quota:llm",
        ));

        // Subscribe raw observer before starting services so we can wait
        // deterministically for both watches to warm up.
        let mut observer = manager_b
            .subscribe_events(CLUSTER_QUOTA_CHANNEL)
            .await
            .unwrap()
            .unwrap();
        let _ = tokio::time::timeout(
            Duration::from_millis(150),
            observer.next_events(),
        )
        .await;

        let (shutdown_tx_a, shutdown_rx_a) = watch::channel(false);
        let (shutdown_tx_b, shutdown_rx_b) = watch::channel(false);
        let svc_a = ClusterQuotaService::with_registry(
            manager_a.clone(),
            reg_a.clone(),
        );
        let svc_b = ClusterQuotaService::with_registry(
            manager_b.clone(),
            reg_b.clone(),
        );
        let task_a =
            tokio::spawn(async move { svc_a.start(shutdown_rx_a).await });
        let task_b =
            tokio::spawn(async move { svc_b.start(shutdown_rx_b).await });

        reg_a.register("limit:api", Duration::from_millis(100), &limit_a);
        reg_b.register("limit:api", Duration::from_millis(100), &limit_b);
        reg_a.register("token_quota:llm", Duration::from_millis(100), &token_a);
        reg_b.register("token_quota:llm", Duration::from_millis(100), &token_b);

        // Warm up watches across both nodes using a dedicated warmup bucket.
        let warm_a = Arc::new(ExactRate::new_clustered(
            16,
            Duration::from_secs(60),
            "limit:warmup",
        ));
        let warm_b = Arc::new(ExactRate::new_clustered(
            16,
            Duration::from_secs(60),
            "limit:warmup",
        ));
        reg_a.register("limit:warmup", Duration::from_millis(50), &warm_a);
        reg_b.register("limit:warmup", Duration::from_millis(50), &warm_b);

        let warmup_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        let mut watches_live = false;
        while tokio::time::Instant::now() < warmup_deadline {
            warm_a.add_tokens("probe-a", 1);
            warm_b.add_tokens("probe-b", 1);
            if warm_b.current_rate("probe-a").0 >= 1.0
                && warm_a.current_rate("probe-b").0 >= 1.0
            {
                watches_live = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            true, watches_live,
            "cluster_quota etcd watches did not warm up"
        );

        // 1. `limit` (exact rate): Node A admits 2 requests (max=3), syncs delta to Node B.
        assert_eq!(true, limit_a.observe_and_check("ip-1", 3.0).0 <= 3.0);
        assert_eq!(true, limit_a.observe_and_check("ip-1", 3.0).0 <= 3.0);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline
            && limit_b.current_rate("ip-1").0 < 2.0
        {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(2.0, limit_b.current_rate("ip-1").0);

        // Node B admits the 3rd shared request, then rejects the 4th immediately.
        assert_eq!(true, limit_b.observe_and_check("ip-1", 3.0).0 <= 3.0);
        assert_eq!(true, limit_b.observe_and_check("ip-1", 3.0).0 > 3.0);

        // Node B's admitted 3rd request syncs back to Node A without echo amplification (total == 3).
        let back_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < back_deadline
            && limit_a.current_rate("ip-1").0 < 3.0
        {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(3.0, limit_a.current_rate("ip-1").0);
        assert_eq!(3.0, limit_b.current_rate("ip-1").0);

        // 2. `token_quota`: Node A debits 100 tokens post-stream -> Node B rejects pre-flight (max=100).
        token_a.add_tokens("tenant-llm", 100);
        let token_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < token_deadline
            && token_b.current_rate("tenant-llm").0 < 100.0
        {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(100.0, token_b.current_rate("tenant-llm").0);

        let _ = shutdown_tx_a.send(true);
        let _ = shutdown_tx_b.send(true);
        let (res_a, res_b) = tokio::join!(task_a, task_b);
        res_a.unwrap();
        res_b.unwrap();
    }

    #[tokio::test]
    async fn test_cluster_quota_degrades_cleanly_when_etcd_unreachable() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let url = format!(
            "etcd://127.0.0.1:{closed_port}/quota-offline?timeout=100ms"
        );
        let manager = Arc::new(new_etcd_config_manager(&url).unwrap());
        let reg = Arc::new(ClusterQuotaRegistry::new());
        let rate = Arc::new(ExactRate::new_clustered(
            64,
            Duration::from_secs(60),
            "limit:offline",
        ));
        reg.register("limit:offline", Duration::from_millis(100), &rate);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let svc = ClusterQuotaService::with_registry(manager, reg);
        let task = tokio::spawn(async move { svc.start(shutdown_rx).await });

        // Local hot path remains completely unaffected despite unreachable etcd.
        assert_eq!(true, rate.observe_and_check("user-1", 2.0).0 <= 2.0);
        assert_eq!(true, rate.observe_and_check("user-1", 2.0).0 <= 2.0);
        assert_eq!(true, rate.observe_and_check("user-1", 2.0).0 > 2.0);

        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("service shutdown timed out")
            .unwrap();
    }
}
