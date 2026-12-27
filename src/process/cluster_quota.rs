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
#[cfg(test)]
use pingap_core::global_cluster_quota_registry;
use pingap_core::{ClusterQuotaEvent, ClusterQuotaRegistry};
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
#[cfg(test)]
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
    pub fn with_registry(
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

    fn remaining_cooldown(&self) -> Option<Duration> {
        self.next_attempt_after.and_then(|deadline| {
            deadline.checked_duration_since(Instant::now())
        })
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
    if let Some(wait) = publish_state.remaining_cooldown() {
        return wait.min(IDLE_FLUSH_SLEEP);
    }
    let (events, next_wait) = registry.drain_due(origin, MAX_DELTAS_PER_EVENT);
    let sleep_for = next_wait.unwrap_or(IDLE_FLUSH_SLEEP);
    if events.is_empty() {
        return sleep_for;
    }

    for (idx, event) in events.iter().enumerate() {
        let ttl = event_ttl_for(event.interval_ms);
        let payload = match serde_json::to_string(event) {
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
            registry.requeue_events(&events[idx..]);
            warn!(
                target: LOG_TARGET,
                error = %err,
                bucket = event.bucket,
                backoff_ms = publish_state.backoff_ms,
                "publish cluster quota delta fail"
            );
            return Duration::from_millis(publish_state.backoff_ms);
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
            let active_buckets = self.registry.active_buckets();
            if active_buckets > 0 {
                warn!(
                    target: LOG_TARGET,
                    active_buckets,
                    "cluster_sync is enabled on quota plugins, but the active config backend does not support cluster events; enforcement remains node-local"
                );
            }
            return;
        }
        let origin = format!("{}-{}", std::process::id(), nanoid::nanoid!(8));
        info!(target: LOG_TARGET, origin, "cluster quota sync service started");

        let mut backoff_ms = 0_u64;
        let mut watching_since: Option<Instant> = None;
        let mut publish_state = OutboundPublishState::new();
        let initial_wait = flush_due_quotas(
            &self.config_manager,
            &self.registry,
            &origin,
            &mut publish_state,
        )
        .await;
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
pub(crate) static GLOBAL_CLUSTER_QUOTA_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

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
            event_id: 1,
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
            event_id: 2,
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
            event_id: 3,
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

        // Account for 1m sliding-window rollover decay (`[0.9 * target, target]`)
        // while keeping `<= target` strict so echo amplification stays caught.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline
            && limit_b.current_rate("ip-1").0 < 1.8
        {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let synced_b = limit_b.current_rate("ip-1").0;
        assert!(
            (1.8..=2.0).contains(&synced_b),
            "expected synced rate in [1.8, 2.0], got {synced_b}"
        );

        // Node B admits the 3rd shared request, then rejects the 4th immediately.
        assert_eq!(true, limit_b.observe_and_check("ip-1", 3.0).0 <= 3.0);
        assert_eq!(true, limit_b.observe_and_check("ip-1", 3.0).0 > 3.0);

        // Node B's admitted 3rd request syncs back to Node A without echo amplification (<= 3.0).
        let back_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < back_deadline
            && limit_a.current_rate("ip-1").0 < 2.7
        {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let synced_a = limit_a.current_rate("ip-1").0;
        let synced_b_total = limit_b.current_rate("ip-1").0;
        assert!(
            (2.7..=3.0).contains(&synced_a),
            "expected synced_a in [2.7, 3.0], got {synced_a}"
        );
        assert!(
            (2.7..=3.0).contains(&synced_b_total),
            "expected synced_b_total in [2.7, 3.0], got {synced_b_total}"
        );

        // 2. `token_quota`: Node A debits 100 tokens post-stream -> Node B receives ~100.
        token_a.add_tokens("tenant-llm", 100);
        let token_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < token_deadline
            && token_b.current_rate("tenant-llm").0 < 90.0
        {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let token_synced = token_b.current_rate("tenant-llm").0;
        assert!(
            (90.0..=100.0).contains(&token_synced),
            "expected token_synced in [90.0, 100.0], got {token_synced}"
        );

        let _ = shutdown_tx_a.send(true);
        let _ = shutdown_tx_b.send(true);
        let (res_a, res_b) = tokio::join!(task_a, task_b);
        res_a.unwrap();
        res_b.unwrap();
    }

    async fn new_test_h1_session(header_line: &str) -> pingora::proxy::Session {
        use tokio_test::io::Builder;
        let raw = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\n{header_line}\r\n\r\n"
        );
        let io = Builder::new().read(raw.as_bytes()).build();
        let mut session = pingora::proxy::Session::new_h1(Box::new(io));
        session.read_request().await.unwrap();
        session
    }

    async fn run_limit_req(
        plugin: &dyn pingap_core::Plugin,
        client: &str,
    ) -> pingap_core::RequestPluginResult {
        let mut session =
            new_test_h1_session(&format!("x-client-id: {client}")).await;
        let mut ctx = pingap_core::Ctx::default();
        plugin
            .handle_request(plugin.step(), &mut session, &mut ctx)
            .await
            .unwrap()
    }

    async fn run_token_quota_req(
        plugin: &dyn pingap_core::Plugin,
        tenant: &str,
    ) -> pingap_core::RequestPluginResult {
        let mut session =
            new_test_h1_session(&format!("x-tenant-id: {tenant}")).await;
        let mut ctx = pingap_core::Ctx::default();
        plugin
            .handle_request(plugin.step(), &mut session, &mut ctx)
            .await
            .unwrap()
    }

    async fn run_token_quota_usage(
        plugin: &dyn pingap_core::Plugin,
        tenant: &str,
        content_type: &str,
        body: &'static [u8],
    ) {
        let mut session =
            new_test_h1_session(&format!("x-tenant-id: {tenant}")).await;
        let mut ctx = pingap_core::Ctx::default();
        let req_res = plugin
            .handle_request(plugin.step(), &mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(pingap_core::RequestPluginResult::Continue, req_res);
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("content-type", content_type).unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut resp)
            .await
            .unwrap();
        let mut opt = Some(bytes::Bytes::from_static(body));
        assert_eq!(
            pingap_core::ResponseBodyPluginResult::Unchanged,
            plugin
                .handle_response_body(&mut session, &mut ctx, &mut opt, true)
                .unwrap()
        );
    }

    fn lookup_quota_rate(
        rt: &crate::runtime::ProxyRuntime,
        bucket: &str,
    ) -> Arc<pingap_core::ExactRate> {
        let (rate, staged) = rt.cluster_quota_registry().stage(
            bucket,
            Duration::from_secs(1),
            10_000,
            Duration::from_secs(60),
        );
        drop(staged);
        rate
    }

    async fn wait_rate_at_least(
        rate: &pingap_core::ExactRate,
        key: &str,
        target: f64,
    ) {
        let min_expected = target * 0.9;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline
            && rate.current_rate(key).0 < min_expected
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let got = rate.current_rate(key).0;
        assert!(
            got >= min_expected,
            "timed out waiting for key {key:?} >= {min_expected} (target {target}), got {got}",
        );
    }

    fn assert_quota_rejected(result: pingap_core::RequestPluginResult) {
        match result {
            pingap_core::RequestPluginResult::Respond(resp) => {
                assert_eq!(http::StatusCode::TOO_MANY_REQUESTS, resp.status);
            },
            other => panic!("expected 429 Respond, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_two_node_in_memory_proxy_runtime_cluster_quota_sync() {
        let hub = pingap_config::MemoryEventHub::new();
        let mgr_a =
            Arc::new(pingap_config::new_memory_config_manager_with_events(
                "",
                None,
                hub.for_peer("node-a"),
            ));
        let mgr_b =
            Arc::new(pingap_config::new_memory_config_manager_with_events(
                "",
                None,
                hub.for_peer("node-b"),
            ));
        let cfg = pingap_config::PingapConfig::new(
            br#"
[plugins.edge_limit]
category = "limit"
mode = "exact"
tag = "header"
key = "x-client-id"
max = 3
max_keys = 10000
interval = "1m"
cluster_sync = true
sync_interval = "100ms"

[plugins.llm_quota]
category = "token_quota"
tag = "header"
key = "x-tenant-id"
max = 100
max_keys = 10000
interval = "1m"
cluster_sync = true
sync_interval = "100ms"
"#,
            false,
        )
        .unwrap();
        cfg.validate().unwrap();

        let (rt_a, _) =
            crate::runtime::ProxyRuntime::new_for_test(mgr_a.clone());
        let (rt_b, _) =
            crate::runtime::ProxyRuntime::new_for_test(mgr_b.clone());
        assert_eq!("", rt_a.initialize_from_config(&cfg, true).unwrap());
        assert_eq!("", rt_b.initialize_from_config(&cfg, true).unwrap());
        assert_eq!(2, rt_a.cluster_quota_registry().active_buckets());
        assert_eq!(2, rt_b.cluster_quota_registry().active_buckets());
        assert!(!Arc::ptr_eq(
            rt_a.cluster_quota_registry(),
            rt_b.cluster_quota_registry()
        ));

        let (tx_a, rx_a) = watch::channel(false);
        let (tx_b, rx_b) = watch::channel(false);
        let svc_a = ClusterQuotaService::with_registry(
            mgr_a,
            rt_a.cluster_quota_registry().clone(),
        );
        let svc_b = ClusterQuotaService::with_registry(
            mgr_b,
            rt_b.cluster_quota_registry().clone(),
        );
        let task_a = tokio::spawn(async move { svc_a.start(rx_a).await });
        let task_b = tokio::spawn(async move { svc_b.start(rx_b).await });
        tokio::time::timeout(
            Duration::from_secs(2),
            hub.wait_for_subscribers(CLUSTER_QUOTA_CHANNEL, 2),
        )
        .await
        .expect("timed out waiting for subscribers");

        let edge_a = rt_a.plugin_provider().get("edge_limit").unwrap();
        let edge_b = rt_b.plugin_provider().get("edge_limit").unwrap();
        let rate_limit_a = lookup_quota_rate(&rt_a, "limit:edge_limit");
        let rate_limit_b = lookup_quota_rate(&rt_b, "limit:edge_limit");

        assert_eq!(
            pingap_core::RequestPluginResult::Continue,
            run_limit_req(&*edge_a, "client-1").await
        );
        assert_eq!(
            pingap_core::RequestPluginResult::Continue,
            run_limit_req(&*edge_a, "client-1").await
        );
        wait_rate_at_least(&rate_limit_b, "client-1", 2.0).await;

        assert_eq!(
            pingap_core::RequestPluginResult::Continue,
            run_limit_req(&*edge_b, "client-1").await
        );
        assert_quota_rejected(run_limit_req(&*edge_b, "client-1").await);
        wait_rate_at_least(&rate_limit_a, "client-1", 3.0).await;
        assert_quota_rejected(run_limit_req(&*edge_a, "client-1").await);
        let rate_a_val = rate_limit_a.current_rate("client-1").0;
        let rate_b_val = rate_limit_b.current_rate("client-1").0;
        assert!(
            (2.7..=3.0).contains(&rate_a_val),
            "expected rate_a in [2.7, 3.0], got {rate_a_val}"
        );
        assert!(
            (2.7..=3.0).contains(&rate_b_val),
            "expected rate_b in [2.7, 3.0], got {rate_b_val}"
        );
        assert_eq!(
            pingap_core::RequestPluginResult::Continue,
            run_limit_req(&*edge_a, "client-other").await
        );

        let llm_a = rt_a.plugin_provider().get("llm_quota").unwrap();
        let llm_b = rt_b.plugin_provider().get("llm_quota").unwrap();
        let rate_llm_b = lookup_quota_rate(&rt_b, "token_quota:llm_quota");

        run_token_quota_usage(
            &*llm_a,
            "tenant-a",
            "application/json",
            br#"{"usage":{"prompt_tokens":30,"completion_tokens":30,"total_tokens":60}}"#,
        )
        .await;
        run_token_quota_usage(
            &*llm_a,
            "tenant-a",
            "text/event-stream",
            b"data: {\"usage\":{\"prompt_tokens\":20,\"completion_tokens\":25,\"total_tokens\":45}}\n\ndata: [DONE]\n\n",
        )
        .await;
        wait_rate_at_least(&rate_llm_b, "tenant-a", 105.0).await;

        assert_quota_rejected(run_token_quota_req(&*llm_b, "tenant-a").await);
        assert_eq!(
            pingap_core::RequestPluginResult::Continue,
            run_token_quota_req(&*llm_b, "tenant-b").await
        );

        let _ = tx_a.send(true);
        let _ = tx_b.send(true);
        let (res_a, res_b) = tokio::join!(task_a, task_b);
        res_a.unwrap();
        res_b.unwrap();
    }

    #[tokio::test]
    async fn test_two_node_in_memory_partition_requeue_and_reconnect_recovery()
    {
        let hub = pingap_config::MemoryEventHub::new();
        let hub_a = hub.for_peer("node-a");
        let hub_b = hub.for_peer("node-b");
        let mgr_a =
            Arc::new(pingap_config::new_memory_config_manager_with_events(
                "",
                None,
                hub_a.clone(),
            ));
        let mgr_b =
            Arc::new(pingap_config::new_memory_config_manager_with_events(
                "",
                None,
                hub_b.clone(),
            ));
        let cfg = pingap_config::PingapConfig::new(
            br#"
[plugins.edge_limit]
category = "limit"
mode = "exact"
tag = "header"
key = "x-client-id"
max = 3
max_keys = 10000
interval = "1m"
cluster_sync = true
sync_interval = "100ms"
"#,
            false,
        )
        .unwrap();
        cfg.validate().unwrap();

        let (rt_a, _) =
            crate::runtime::ProxyRuntime::new_for_test(mgr_a.clone());
        let (rt_b, _) =
            crate::runtime::ProxyRuntime::new_for_test(mgr_b.clone());
        assert_eq!("", rt_a.initialize_from_config(&cfg, true).unwrap());
        assert_eq!("", rt_b.initialize_from_config(&cfg, true).unwrap());

        let (tx_a, rx_a) = watch::channel(false);
        let (tx_b, rx_b) = watch::channel(false);
        let svc_a = ClusterQuotaService::with_registry(
            mgr_a,
            rt_a.cluster_quota_registry().clone(),
        );
        let svc_b = ClusterQuotaService::with_registry(
            mgr_b,
            rt_b.cluster_quota_registry().clone(),
        );
        let task_a = tokio::spawn(async move { svc_a.start(rx_a).await });
        let task_b = tokio::spawn(async move { svc_b.start(rx_b).await });
        tokio::time::timeout(
            Duration::from_secs(2),
            hub.wait_for_subscribers(CLUSTER_QUOTA_CHANNEL, 2),
        )
        .await
        .expect("timed out waiting for initial subscribers");

        let edge_a = rt_a.plugin_provider().get("edge_limit").unwrap();
        let edge_b = rt_b.plugin_provider().get("edge_limit").unwrap();
        let rate_b = lookup_quota_rate(&rt_b, "limit:edge_limit");

        hub_a.set_offline(true);
        hub_a.fail_next_publishes(1);
        for _ in 0..3 {
            assert_eq!(
                pingap_core::RequestPluginResult::Continue,
                run_limit_req(&*edge_a, "part-1").await
            );
        }
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert_eq!(0.0, rate_b.current_rate("part-1").0);

        hub_b.disconnect_subscribers();
        hub_a.set_offline(false);
        tokio::time::timeout(
            Duration::from_secs(3),
            hub.wait_for_subscribers(CLUSTER_QUOTA_CHANNEL, 2),
        )
        .await
        .expect("timed out waiting for subscriber reconnect");

        wait_rate_at_least(&rate_b, "part-1", 3.0).await;
        assert_quota_rejected(run_limit_req(&*edge_b, "part-1").await);

        let _ = tx_a.send(true);
        let _ = tx_b.send(true);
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

    #[test]
    fn test_duplicate_event_delivery_is_applied_once() {
        let reg = ClusterQuotaRegistry::new();
        let rate = Arc::new(ExactRate::new_clustered(
            64,
            Duration::from_secs(60),
            "limit:api",
        ));
        reg.register("limit:api", Duration::from_secs(1), &rate);

        let peer =
            ExactRate::new_clustered(64, Duration::from_secs(60), "limit:api");
        peer.add_tokens("tenant-1", 4);
        let deltas = peer.drain_local_deltas();
        let peer_payload = serde_json::to_string(&ClusterQuotaEvent {
            origin: "node-peer".to_string(),
            event_id: 1,
            bucket: "limit:api".to_string(),
            interval_ms: 60_000,
            deltas: deltas.clone(),
        })
        .unwrap();

        handle_incoming_payload(&reg, &peer_payload, "node-self");
        handle_incoming_payload(&reg, &peer_payload, "node-self");
        assert_eq!(4.0, rate.current_rate("tenant-1").0);

        // Distinct event_id applies normally.
        let next_payload = serde_json::to_string(&ClusterQuotaEvent {
            origin: "node-peer".to_string(),
            event_id: 2,
            bucket: "limit:api".to_string(),
            interval_ms: 60_000,
            deltas,
        })
        .unwrap();
        handle_incoming_payload(&reg, &next_payload, "node-self");
        assert_eq!(8.0, rate.current_rate("tenant-1").0);
    }

    #[tokio::test]
    async fn test_flush_due_quotas_keeps_deltas_while_cooling_down() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let url =
            format!("etcd://127.0.0.1:{closed_port}/quota-cool?timeout=100ms");
        let manager = new_etcd_config_manager(&url).unwrap();
        let reg = ClusterQuotaRegistry::new();
        let rate = Arc::new(ExactRate::new_clustered(
            64,
            Duration::from_secs(60),
            "limit:cool",
        ));
        reg.register("limit:cool", Duration::from_millis(10), &rate);

        let mut publish_state = OutboundPublishState::new();
        publish_state.record_failure();
        rate.add_tokens("k", 5);
        tokio::time::sleep(Duration::from_millis(20)).await;

        let _ = flush_due_quotas(&manager, &reg, "node-a", &mut publish_state)
            .await;
        assert_eq!(1, rate.drain_local_deltas().len());

        // Publish failure without prior cooldown also requeues unsent deltas.
        let mut fresh_state = OutboundPublishState::new();
        rate.add_tokens("k", 3);
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ =
            flush_due_quotas(&manager, &reg, "node-a", &mut fresh_state).await;
        let drained = rate.drain_local_deltas();
        assert_eq!(1, drained.len());
        assert_eq!(3, drained[0].delta);
    }

    #[tokio::test]
    async fn test_service_publishes_deltas_recorded_before_start() {
        let prefix = format!("quota-prestart-{}", nanoid::nanoid!(12));
        let url = format!("etcd://127.0.0.1:2379/{prefix}?timeout=2s");
        let manager = Arc::new(new_etcd_config_manager(&url).unwrap());
        let reg_b = Arc::new(ClusterQuotaRegistry::new());
        let rate_b = Arc::new(ExactRate::new_clustered(
            64,
            Duration::from_secs(60),
            "token_quota:pre",
        ));
        let warm_b = Arc::new(ExactRate::new_clustered(
            16,
            Duration::from_secs(60),
            "limit:warm",
        ));
        reg_b.register("token_quota:pre", Duration::from_millis(50), &rate_b);
        reg_b.register("limit:warm", Duration::from_millis(50), &warm_b);

        let (shutdown_tx_b, shutdown_rx_b) = watch::channel(false);
        let svc_b =
            ClusterQuotaService::with_registry(manager.clone(), reg_b.clone());
        let task_b =
            tokio::spawn(async move { svc_b.start(shutdown_rx_b).await });

        let warm_peer =
            ExactRate::new_clustered(16, Duration::from_secs(60), "limit:warm");
        warm_peer.add_tokens("probe", 1);
        let warm_deltas = warm_peer.drain_local_deltas();
        let warm_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        let mut seq = 1_u64;
        while tokio::time::Instant::now() < warm_deadline
            && warm_b.current_rate("probe").0 < 1.0
        {
            let warm_payload = serde_json::to_string(&ClusterQuotaEvent {
                origin: "warmup-peer".to_string(),
                event_id: seq,
                bucket: "limit:warm".to_string(),
                interval_ms: 60_000,
                deltas: warm_deltas.clone(),
            })
            .unwrap();
            seq += 1;
            let _ = manager
                .publish_event(
                    CLUSTER_QUOTA_CHANNEL,
                    &warm_payload,
                    Duration::from_secs(15),
                )
                .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(true, warm_b.current_rate("probe").0 >= 1.0);

        let reg_a = Arc::new(ClusterQuotaRegistry::new());
        let rate_a = Arc::new(ExactRate::new_clustered(
            64,
            Duration::from_secs(60),
            "token_quota:pre",
        ));
        reg_a.register("token_quota:pre", Duration::from_millis(50), &rate_a);
        rate_a.add_tokens("t", 7);
        tokio::time::sleep(Duration::from_millis(80)).await;

        let (shutdown_tx_a, shutdown_rx_a) = watch::channel(false);
        let svc_a = ClusterQuotaService::with_registry(manager, reg_a);
        let task_a =
            tokio::spawn(async move { svc_a.start(shutdown_rx_a).await });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline
            && rate_b.current_rate("t").0 < 6.3
        {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let observed = rate_b.current_rate("t").0;

        let _ = shutdown_tx_a.send(true);
        let _ = shutdown_tx_b.send(true);
        let _ = tokio::join!(task_a, task_b);
        assert!(
            (6.3..=7.0).contains(&observed),
            "expected observed rate in [6.3, 7.0], got {observed}"
        );
    }

    #[test]
    fn test_handle_incoming_payload_malformed_and_watch_backoff() {
        let reg = ClusterQuotaRegistry::new();
        let rate = Arc::new(ExactRate::new_clustered(
            64,
            Duration::from_secs(60),
            "limit:bad",
        ));
        reg.register("limit:bad", Duration::from_secs(1), &rate);

        // Malformed / empty / wrong-typed payloads are ignored cleanly.
        for bad in [
            "{bad",
            "",
            r#"{"origin":123,"event_id":"abc","bucket":false,"interval_ms":"x","deltas":"bad"}"#,
        ] {
            handle_incoming_payload(&reg, bad, "node-self");
        }
        assert_eq!(0.0, rate.current_rate("t").0);
        assert!(rate.drain_local_deltas().is_empty());

        // Backoff progression and reset in handle_watch_outcome.
        let mut backoff_ms = 0_u64;
        let mut watching_since: Option<Instant> = None;

        // Connected without observer_present asks caller to keep retrying connect.
        assert_eq!(
            false,
            handle_watch_outcome(
                &reg,
                "node-self",
                false,
                Ok(EventPoll::Connected),
                &mut backoff_ms,
                &mut watching_since,
            )
        );
        assert_eq!(None, watching_since);

        // First error starts at MIN_BACKOFF_MS, subsequent ones double up to MAX_BACKOFF_MS.
        for expected in [
            500_u64, 1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000,
        ] {
            assert_eq!(
                true,
                handle_watch_outcome(
                    &reg,
                    "node-self",
                    true,
                    Err(pingap_config::Error::Invalid {
                        message: "watch fail".to_string(),
                    }),
                    &mut backoff_ms,
                    &mut watching_since,
                )
            );
            assert_eq!(expected, backoff_ms);
        }

        // Empty batch keeps existing backoff untouched.
        assert_eq!(
            true,
            handle_watch_outcome(
                &reg,
                "node-self",
                true,
                Ok(EventPoll::Batch(vec![])),
                &mut backoff_ms,
                &mut watching_since,
            )
        );
        assert_eq!(60_000, backoff_ms);

        // Non-empty batch resets backoff to MIN_BACKOFF_MS.
        assert_eq!(
            true,
            handle_watch_outcome(
                &reg,
                "node-self",
                true,
                Ok(EventPoll::Batch(vec!["{bad".to_string()])),
                &mut backoff_ms,
                &mut watching_since,
            )
        );
        assert_eq!(MIN_BACKOFF_MS, backoff_ms);

        // Watching held longer than WATCH_HELD resets backoff after an error.
        backoff_ms = 8_000;
        watching_since =
            Some(Instant::now() - WATCH_HELD - Duration::from_secs(1));
        assert_eq!(
            true,
            handle_watch_outcome(
                &reg,
                "node-self",
                true,
                Err(pingap_config::Error::Invalid {
                    message: "late drop".to_string(),
                }),
                &mut backoff_ms,
                &mut watching_since,
            )
        );
        assert_eq!(MIN_BACKOFF_MS, backoff_ms);
        assert_eq!(None, watching_since);

        // Connected with active observer records watching_since timestamp.
        assert_eq!(
            true,
            handle_watch_outcome(
                &reg,
                "node-self",
                true,
                Ok(EventPoll::Connected),
                &mut backoff_ms,
                &mut watching_since,
            )
        );
        assert!(watching_since.is_some());
    }

    #[tokio::test]
    async fn test_flush_due_quotas_partial_chunk_failure_requeues_tail() {
        use pingap_config::{ConfigMode, Storage};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct FailOnceChunkStorage {
            calls: AtomicUsize,
            fail_call_index: usize,
            published: parking_lot::Mutex<Vec<ClusterQuotaEvent>>,
        }

        #[async_trait]
        impl Storage for FailOnceChunkStorage {
            async fn fetch(
                &self,
                _key: &str,
            ) -> std::result::Result<String, pingap_config::Error> {
                Ok(String::new())
            }
            async fn save(
                &self,
                _key: &str,
                _value: &str,
            ) -> std::result::Result<(), pingap_config::Error> {
                Ok(())
            }
            async fn delete(
                &self,
                _key: &str,
            ) -> std::result::Result<(), pingap_config::Error> {
                Ok(())
            }
            fn support_events(&self) -> bool {
                true
            }
            async fn publish_event(
                &self,
                _channel: &str,
                payload: &str,
                _ttl: Duration,
            ) -> std::result::Result<(), pingap_config::Error> {
                let idx = self.calls.fetch_add(1, Ordering::Relaxed);
                if idx == self.fail_call_index {
                    return Err(pingap_config::Error::Invalid {
                        message: "injected chunk publish failure".to_string(),
                    });
                }
                let ev: ClusterQuotaEvent =
                    serde_json::from_str(payload).unwrap();
                self.published.lock().push(ev);
                Ok(())
            }
        }

        let storage = Arc::new(FailOnceChunkStorage {
            calls: AtomicUsize::new(0),
            fail_call_index: 1,
            published: parking_lot::Mutex::new(Vec::new()),
        });
        let manager = ConfigManager::new(storage.clone(), ConfigMode::Single);

        let reg = ClusterQuotaRegistry::new();
        let rate = Arc::new(ExactRate::new_clustered(
            8_192,
            Duration::from_secs(60),
            "limit:chunked",
        ));
        reg.register("limit:chunked", Duration::from_millis(10), &rate);
        for i in 0..4_500_usize {
            rate.add_tokens(&format!("tenant-{i}"), 1);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut publish_state = OutboundPublishState::new();
        let wait =
            flush_due_quotas(&manager, &reg, "node-a", &mut publish_state)
                .await;
        assert_eq!(Duration::from_millis(MIN_BACKOFF_MS), wait);

        // Chunk 0 (2000 deltas) succeeded; chunk 1 failed and `&events[1..]` (2500) were requeued.
        {
            let guard = storage.published.lock();
            assert_eq!(1, guard.len());
            assert_eq!(MAX_DELTAS_PER_EVENT, guard[0].deltas.len());
        }

        // Wait out publish cooldown and flush again: only the remaining 2500 deltas should publish.
        tokio::time::sleep(Duration::from_millis(MIN_BACKOFF_MS + 30)).await;
        let _ = flush_due_quotas(&manager, &reg, "node-a", &mut publish_state)
            .await;

        let guard = storage.published.lock();
        let chunk_sizes: Vec<usize> =
            guard.iter().map(|ev| ev.deltas.len()).collect();
        assert_eq!(vec![2_000, 2_000, 500], chunk_sizes);
        assert!(rate.drain_local_deltas().is_empty());
    }

    #[tokio::test]
    async fn test_two_node_token_quota_plugin_etcd_sync() {
        use bytes::Bytes;
        use http::StatusCode;
        use pingap_core::{
            Ctx, PluginStep, RequestPluginResult, ResponseBodyPluginResult,
        };
        use pingora::http::ResponseHeader;
        use pingora::proxy::Session;
        use tokio_test::io::Builder;

        async fn build_session(headers: &str) -> Session {
            let raw = format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\n{headers}\r\n\r\n"
            );
            let io = Builder::new().read(raw.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(io));
            session.read_request().await.unwrap();
            session
        }

        let _quota_lock = GLOBAL_CLUSTER_QUOTA_TEST_LOCK.lock().await;
        // Ensure no retired/leftover deltas interfere with global registry assertions.
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = global_cluster_quota_registry()
            .drain_due("pre-clean", MAX_DELTAS_PER_EVENT);

        let prefix = format!("quota-plugin-{}", nanoid::nanoid!(12));
        let url = format!("etcd://127.0.0.1:2379/{prefix}?timeout=2s");
        let manager_a = Arc::new(new_etcd_config_manager(&url).unwrap());
        let manager_b = Arc::new(new_etcd_config_manager(&url).unwrap());

        let mut observer = manager_b
            .subscribe_events(CLUSTER_QUOTA_CHANNEL)
            .await
            .expect("connect local etcd 127.0.0.1:2379 for TokenQuota test")
            .expect("etcd event observer unavailable");
        let _ = tokio::time::timeout(
            Duration::from_millis(150),
            observer.next_events(),
        )
        .await;

        let conf: pingap_config::PluginConf = toml::from_str(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 100
interval = "1m"
headers = true
cluster_sync = true
sync_interval = "100ms""#,
        )
        .unwrap();

        // Node A: instantiate plugin via PluginFactory::create_named("chat_quota", ...).
        let plugin_a = crate::plugin::plugin_factory()
            .create_named("chat_quota", &conf)
            .unwrap();
        let (shutdown_tx_a, shutdown_rx_a) = watch::channel(false);
        let svc_a = new_cluster_quota_service(manager_a.clone());
        let task_a =
            tokio::spawn(async move { svc_a.start(shutdown_rx_a).await });

        // Request 1: JSON 200 response (60 tokens, explicit EOS).
        let mut s1 = build_session("x-tenant: acme").await;
        let mut ctx1 = Ctx::default();
        assert_eq!(
            RequestPluginResult::Continue,
            plugin_a
                .handle_request(plugin_a.step(), &mut s1, &mut ctx1)
                .await
                .unwrap()
        );
        let mut resp1 = ResponseHeader::build(200, None).unwrap();
        resp1
            .insert_header("content-type", "application/json; charset=utf-8")
            .unwrap();
        let _ = plugin_a
            .handle_response(&mut s1, &mut ctx1, &mut resp1)
            .await
            .unwrap();
        let mut body1 = Some(Bytes::from_static(
            br#"{"id":"1","usage":{"prompt_tokens":40,"completion_tokens":20,"total_tokens":60}}"#,
        ));
        assert_eq!(
            ResponseBodyPluginResult::Unchanged,
            plugin_a
                .handle_response_body(&mut s1, &mut ctx1, &mut body1, true)
                .unwrap()
        );
        drop(ctx1);

        // Request 2: SSE 200 response (45 tokens, debited on Ctx drop without EOS).
        let mut s2 = build_session("x-tenant: acme").await;
        let mut ctx2 = Ctx::default();
        assert_eq!(
            RequestPluginResult::Continue,
            plugin_a
                .handle_request(plugin_a.step(), &mut s2, &mut ctx2)
                .await
                .unwrap()
        );
        let mut resp2 = ResponseHeader::build(200, None).unwrap();
        resp2
            .insert_header("content-type", "text/event-stream")
            .unwrap();
        let _ = plugin_a
            .handle_response(&mut s2, &mut ctx2, &mut resp2)
            .await
            .unwrap();
        let mut body2 = Some(Bytes::from_static(
            b"data: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":35,\"total_tokens\":45}}\n\n",
        ));
        assert_eq!(
            ResponseBodyPluginResult::Unchanged,
            plugin_a
                .handle_response_body(&mut s2, &mut ctx2, &mut body2, false)
                .unwrap()
        );
        drop(ctx2);

        // Collect all `"token_quota:chat_quota"` events flushed by Node A to etcd (sum >= 105).
        let mut captured_payloads = Vec::new();
        let mut synced_tokens = 0_u64;
        let capture_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < capture_deadline
            && synced_tokens < 105
        {
            if let Ok(Ok(batch)) = tokio::time::timeout(
                Duration::from_millis(500),
                observer.next_events(),
            )
            .await
            {
                for payload in batch {
                    if let Ok(ev) =
                        serde_json::from_str::<ClusterQuotaEvent>(&payload)
                        && ev.bucket == "token_quota:chat_quota"
                    {
                        synced_tokens +=
                            ev.deltas.iter().map(|d| d.delta).sum::<u64>();
                        captured_payloads.push(payload);
                    }
                }
            }
        }
        assert!(
            synced_tokens >= 105,
            "expected Node A to publish >= 105 tokens to etcd, got {synced_tokens}"
        );

        let _ = shutdown_tx_a.send(true);
        let _ = task_a.await;
        drop(plugin_a);
        tokio::time::sleep(Duration::from_millis(110)).await;
        let _ = global_cluster_quota_registry()
            .drain_due("post-a-clean", MAX_DELTAS_PER_EVENT);

        // Node B: fresh plugins with distinct `chat_quota` and isolated `other_quota`.
        let plugin_b = crate::plugin::plugin_factory()
            .create_named("chat_quota", &conf)
            .unwrap();
        let other_quota = crate::plugin::plugin_factory()
            .create_named("other_quota", &conf)
            .unwrap();

        let mut sb_pre = build_session("x-tenant: acme").await;
        let mut ctx_b_pre = Ctx::default();
        assert_eq!(
            RequestPluginResult::Continue,
            plugin_b
                .handle_request(plugin_b.step(), &mut sb_pre, &mut ctx_b_pre)
                .await
                .unwrap()
        );

        let (shutdown_tx_b, shutdown_rx_b) = watch::channel(false);
        let svc_b = new_cluster_quota_service(manager_b);
        let task_b =
            tokio::spawn(async move { svc_b.start(shutdown_rx_b).await });

        // Warm up Node B's etcd watch before delivering Node A's event payloads.
        let warm_b = Arc::new(ExactRate::new_clustered(
            16,
            Duration::from_secs(60),
            "limit:warm-tq",
        ));
        global_cluster_quota_registry().register(
            "limit:warm-tq",
            Duration::from_millis(50),
            &warm_b,
        );
        let warm_peer = ExactRate::new_clustered(
            16,
            Duration::from_secs(60),
            "limit:warm-tq",
        );
        warm_peer.add_tokens("probe", 1);
        let warm_deltas = warm_peer.drain_local_deltas();
        let warm_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        let mut seq = 1_u64;
        while tokio::time::Instant::now() < warm_deadline
            && warm_b.current_rate("probe").0 < 1.0
        {
            let warm_payload = serde_json::to_string(&ClusterQuotaEvent {
                origin: "warmup-peer".to_string(),
                event_id: seq,
                bucket: "limit:warm-tq".to_string(),
                interval_ms: 60_000,
                deltas: warm_deltas.clone(),
            })
            .unwrap();
            seq += 1;
            let _ = manager_a
                .publish_event(
                    CLUSTER_QUOTA_CHANNEL,
                    &warm_payload,
                    Duration::from_secs(15),
                )
                .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(true, warm_b.current_rate("probe").0 >= 1.0);
        drop(warm_b);

        for payload in captured_payloads {
            manager_a
                .publish_event(
                    CLUSTER_QUOTA_CHANNEL,
                    &payload,
                    Duration::from_secs(15),
                )
                .await
                .unwrap();
        }

        // Node B's `chat_quota` must now reject `x-tenant: acme` pre-flight with 429 + headers.
        let reject_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        let mut rejected_resp = None;
        while tokio::time::Instant::now() < reject_deadline {
            let mut s_check = build_session("x-tenant: acme").await;
            let mut ctx_check = Ctx::default();
            if let RequestPluginResult::Respond(resp) = plugin_b
                .handle_request(
                    PluginStep::Request,
                    &mut s_check,
                    &mut ctx_check,
                )
                .await
                .unwrap()
            {
                rejected_resp = Some(resp);
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let rejected = rejected_resp.expect(
            "Node B chat_quota should reject pre-flight after etcd delta sync",
        );
        assert_eq!(StatusCode::TOO_MANY_REQUESTS, rejected.status);
        let headers = rejected.headers.as_ref().unwrap();
        assert_eq!(
            true,
            headers
                .iter()
                .any(|(name, _)| *name == http::header::RETRY_AFTER)
        );
        assert_eq!(
            Some("0"),
            headers.iter().find_map(|(name, value)| {
                name.as_str()
                    .eq_ignore_ascii_case("x-ratelimit-remaining")
                    .then(|| value.to_str().ok())
                    .flatten()
            })
        );

        // Differently named TokenQuota plugin stays completely isolated.
        let mut s_other = build_session("x-tenant: acme").await;
        let mut ctx_other = Ctx::default();
        assert_eq!(
            RequestPluginResult::Continue,
            other_quota
                .handle_request(
                    other_quota.step(),
                    &mut s_other,
                    &mut ctx_other
                )
                .await
                .unwrap()
        );

        let _ = shutdown_tx_b.send(true);
        let _ = task_b.await;
        drop(plugin_b);
        drop(other_quota);
        tokio::time::sleep(Duration::from_millis(110)).await;
        let _ = global_cluster_quota_registry()
            .drain_due("post-b-clean", MAX_DELTAS_PER_EVENT);
    }
}
