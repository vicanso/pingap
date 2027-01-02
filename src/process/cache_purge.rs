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

use async_trait::async_trait;
use pingap_cache::{
    CachePurgeBroadcaster, CachePurgeEvent, apply_purge_event,
    set_purge_broadcaster,
};
use pingap_config::{ConfigManager, EventObserver};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

static LOG_TARGET: &str = "main::cache_purge";
const CACHE_PURGE_CHANNEL: &str = "cache_purge";
const EVENT_TTL: Duration = Duration::from_secs(60);
const CHANNEL_CAPACITY: usize = 1024;
const MIN_BACKOFF_MS: u64 = 500;
const MAX_BACKOFF_MS: u64 = 60_000;
const WATCH_HELD: Duration = Duration::from_secs(60);

struct ChannelPurgeBroadcaster {
    origin: String,
    tx: mpsc::Sender<CachePurgeEvent>,
}

impl CachePurgeBroadcaster for ChannelPurgeBroadcaster {
    fn broadcast(&self, mut event: CachePurgeEvent) {
        if event.origin.is_empty() {
            event.origin.clone_from(&self.origin);
        }
        if let Err(err) = self.tx.try_send(event) {
            warn!(
                target: LOG_TARGET,
                error = %err,
                "drop cluster cache purge broadcast"
            );
        }
    }
}

/// Synchronizes cache `PURGE` operations across instances backed by an event
/// bus (`etcd://`) without adding blocking I/O to request handling.
pub struct CachePurgeService {
    config_manager: Arc<ConfigManager>,
}

/// Creates a new [`CachePurgeService`] bound to `config_manager`.
pub fn new_cache_purge_service(
    config_manager: Arc<ConfigManager>,
) -> CachePurgeService {
    CachePurgeService { config_manager }
}

/// Publishes a cache purge event directly over the cluster event bus for
/// control-panel (`--cp`) nodes that do not run a local `CachePurgeService`.
pub async fn publish_control_panel_purge_event(
    config_manager: &ConfigManager,
    mut event: CachePurgeEvent,
) -> Result<(), String> {
    if !config_manager.support_events() {
        return Err("cluster event bus is not configured".to_string());
    }
    if event.origin.is_empty() {
        event.origin = format!("cp-{}", std::process::id());
    }
    let payload = serde_json::to_string(&event).map_err(|e| e.to_string())?;
    config_manager
        .publish_event(CACHE_PURGE_CHANNEL, &payload, EVENT_TTL)
        .await
        .map_err(|e| e.to_string())
}

async fn publish_outbound_event(
    config_manager: &ConfigManager,
    mut event: CachePurgeEvent,
    origin: &str,
) {
    if event.origin.is_empty() {
        event.origin = origin.to_string();
    }
    let payload = match serde_json::to_string(&event) {
        Ok(payload) => payload,
        Err(err) => {
            warn!(target: LOG_TARGET, error = %err, "serialize cache purge event fail");
            return;
        },
    };
    if let Err(err) = config_manager
        .publish_event(CACHE_PURGE_CHANNEL, &payload, EVENT_TTL)
        .await
    {
        warn!(
            target: LOG_TARGET,
            error = %err,
            "publish cluster cache purge event fail"
        );
    }
}

async fn handle_incoming_payload(payload: &str, local_origin: &str) {
    let event: CachePurgeEvent = match serde_json::from_str(payload) {
        Ok(event) => event,
        Err(err) => {
            warn!(
                target: LOG_TARGET,
                error = %err,
                "decode cluster cache purge event fail"
            );
            return;
        },
    };
    if event.origin == local_origin {
        return;
    }
    match apply_purge_event(&event).await {
        Ok(removed) => {
            debug!(
                target: LOG_TARGET,
                from_origin = event.origin,
                directory = event.directory.as_deref().unwrap_or("memory"),
                removed,
                "applied cluster cache purge event"
            );
        },
        Err(err) => {
            warn!(
                target: LOG_TARGET,
                error = %err,
                from_origin = event.origin,
                "apply cluster cache purge event fail"
            );
        },
    }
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
        return match config_manager.subscribe_events(CACHE_PURGE_CHANNEL).await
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

#[async_trait]
impl BackgroundService for CachePurgeService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        if !self.config_manager.support_events() {
            return;
        }
        let origin = format!("{}-{}", std::process::id(), nanoid::nanoid!(8));
        let (tx, mut rx) = mpsc::channel(CHANNEL_CAPACITY);
        set_purge_broadcaster(Some(Arc::new(ChannelPurgeBroadcaster {
            origin: origin.clone(),
            tx,
        })));
        info!(
            target: LOG_TARGET,
            origin, "cluster cache purge sync service started"
        );

        let mut backoff_ms = 0_u64;
        let mut watching_since: Option<Instant> = None;
        let next = poll_event_batch(&self.config_manager, None, 0);
        tokio::pin!(next);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    break;
                }
                Some(event) = rx.recv() => {
                    publish_outbound_event(&self.config_manager, event, &origin).await;
                }
                (observer, result) = &mut next => {
                    match result {
                        Ok(EventPoll::Connected) => {
                            if observer.is_none() {
                                break;
                            }
                            watching_since = Some(Instant::now());
                        },
                        Ok(EventPoll::Batch(payloads)) => {
                            if !payloads.is_empty() {
                                backoff_ms = MIN_BACKOFF_MS;
                            }
                            for payload in payloads {
                                handle_incoming_payload(&payload, &origin).await;
                            }
                        },
                        Err(err) => {
                            warn!(
                                target: LOG_TARGET,
                                error = %err,
                                "cluster cache purge watch fail"
                            );
                            let held = watching_since
                                .take()
                                .is_some_and(|since| since.elapsed() >= WATCH_HELD);
                            if held || backoff_ms == 0 {
                                backoff_ms = MIN_BACKOFF_MS;
                            } else {
                                backoff_ms = (backoff_ms * 2).min(MAX_BACKOFF_MS);
                            }
                        },
                    }
                    let wait = if observer.is_none() { backoff_ms } else { 0 };
                    next.set(poll_event_batch(&self.config_manager, observer, wait));
                }
            }
        }

        set_purge_broadcaster(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_cache::{
        CacheObject, CachePurgeAction, CachePurgeEntry, new_cache_backend,
    };
    use pretty_assertions::assert_eq;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_handle_incoming_payload_filters_origin_and_purges_local() {
        let dir = TempDir::new().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();
        let backend = new_cache_backend(&dir_str).unwrap();
        const KEY_SELF: &str = "00000000000000000000000000000021";
        const KEY_PEER: &str = "00000000000000000000000000000022";
        let obj = CacheObject {
            meta: (
                bytes::Bytes::from_static(b"m0"),
                bytes::Bytes::from_static(b"m1"),
            ),
            body: bytes::Bytes::from_static(b"cached"),
        };
        backend
            .cache
            .put(KEY_SELF, b"ns", obj.clone())
            .await
            .unwrap();
        backend.cache.put(KEY_PEER, b"ns", obj).await.unwrap();

        let self_event = serde_json::to_string(&CachePurgeEvent {
            origin: "node-self".to_string(),
            directory: backend.directory.clone(),
            action: CachePurgeAction::Entries {
                entries: vec![CachePurgeEntry {
                    key: KEY_SELF.to_string(),
                    namespace: "ns".to_string(),
                }],
            },
        })
        .unwrap();
        handle_incoming_payload(&self_event, "node-self").await;
        assert_eq!(
            true,
            backend.cache.get(KEY_SELF, b"ns").await.unwrap().is_some()
        );

        let peer_event = serde_json::to_string(&CachePurgeEvent {
            origin: "node-other".to_string(),
            directory: backend.directory.clone(),
            action: CachePurgeAction::Entries {
                entries: vec![CachePurgeEntry {
                    key: KEY_PEER.to_string(),
                    namespace: "ns".to_string(),
                }],
            },
        })
        .unwrap();
        handle_incoming_payload(&peer_event, "node-self").await;
        assert_eq!(
            true,
            backend.cache.get(KEY_PEER, b"ns").await.unwrap().is_none()
        );
    }

    #[tokio::test]
    async fn test_two_node_etcd_cache_purge_sync_and_origin_isolation() {
        use bytes::Bytes;
        use pingap_cache::{HttpCache, broadcast_purge};
        use pingap_config::new_etcd_config_manager;
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheKey, CacheMeta, Storage};
        use std::time::SystemTime;
        use tokio::sync::watch;

        let _cache_lock = crate::plugin::CACHE_PURGE_TEST_LOCK.lock().await;
        struct ResetBroadcaster;
        impl Drop for ResetBroadcaster {
            fn drop(&mut self) {
                set_purge_broadcaster(None);
            }
        }
        let _reset = ResetBroadcaster;

        let prefix = format!("purge-sync-{}", nanoid::nanoid!(12));
        let url = format!("etcd://127.0.0.1:2379/{prefix}?timeout=2s");
        let manager_a = Arc::new(new_etcd_config_manager(&url).unwrap());
        let manager_b = Arc::new(new_etcd_config_manager(&url).unwrap());
        assert_eq!(true, manager_a.support_events());

        let dir_a = TempDir::new().unwrap();
        let dir_a_str = dir_a.path().to_string_lossy().to_string();
        let backend_a = new_cache_backend(&dir_a_str).unwrap();

        let dir_b = TempDir::new().unwrap();
        let dir_b_str = dir_b.path().to_string_lossy().to_string();
        let backend_b = new_cache_backend(&dir_b_str).unwrap();

        // Node A's independent local store addressing the shared cluster
        // cache directory name (`dir_b_str`) so its published events match
        // Node B's registered backend without deleting Node B's copy locally.
        let node_a_http: &'static HttpCache = Box::leak(Box::new(
            HttpCache::new(Some(dir_b_str.clone()), backend_a.cache.clone(), 0),
        ));

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let seed = async |http_cache: &'static HttpCache,
                          primary: &str,
                          tag: Option<&str>| {
            let key = CacheKey::new(primary, "ns");
            let mut resp =
                pingora::http::ResponseHeader::build(200, None).unwrap();
            if let Some(tag) = tag {
                resp.insert_header("cache-tag", tag).unwrap();
            }
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"cached-body"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            key
        };

        // Seed Node A and Node B caches with identical entries.
        let _a_blog_1 =
            seed(node_a_http, "nsGET:a.com/blog/1", Some("news, home")).await;
        let _a_blog_gz =
            seed(node_a_http, "nsgzip:GET:a.com/blog/2", Some("news")).await;
        let _a_static =
            seed(node_a_http, "nsGET:a.com/static/app.js", Some("assets"))
                .await;
        let _a_other_host =
            seed(node_a_http, "nsGET:b.com/blog/1", Some("news")).await;
        let _a_keep =
            seed(node_a_http, "nsGET:a.com/keep/1", Some("keep")).await;

        let b_blog_1 =
            seed(backend_b, "nsGET:a.com/blog/1", Some("news, home")).await;
        let b_blog_gz =
            seed(backend_b, "nsgzip:GET:a.com/blog/2", Some("news")).await;
        let b_static =
            seed(backend_b, "nsGET:a.com/static/app.js", Some("assets")).await;
        let b_other_host =
            seed(backend_b, "nsGET:b.com/blog/1", Some("news")).await;
        let b_keep = seed(backend_b, "nsGET:a.com/keep/1", Some("keep")).await;
        let b_warmup = seed(backend_b, "nsGET:a.com/warmup", None).await;

        let a_self_echo = seed(backend_a, "nsGET:a.com/self-echo", None).await;
        let a_sentinel_ready =
            seed(backend_a, "nsGET:a.com/sentinel-ready", None).await;
        let a_sentinel_done =
            seed(backend_a, "nsGET:a.com/sentinel-done", None).await;

        // Observer on `<prefix>-events/cache_purge` used to confirm startup and
        // strict etcd revision ordering without guessing fixed sleeps.
        let mut raw_observer = manager_b
            .subscribe_events(CACHE_PURGE_CHANNEL)
            .await
            .unwrap()
            .unwrap();
        let _ = tokio::time::timeout(
            Duration::from_millis(200),
            raw_observer.next_events(),
        )
        .await;

        let wait_event_matching =
            async |observer: &mut EventObserver, needle: &str| {
                let deadline =
                    tokio::time::Instant::now() + Duration::from_secs(5);
                while tokio::time::Instant::now() < deadline {
                    if let Ok(Ok(batch)) = tokio::time::timeout_at(
                        deadline,
                        observer.next_events(),
                    )
                    .await
                        && batch.iter().any(|p| p.contains(needle))
                    {
                        return true;
                    }
                }
                false
            };

        let wait_removed = async |cache: &HttpCache, key: &CacheKey| {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while tokio::time::Instant::now() < deadline {
                if cache
                    .cache
                    .get(&key.combined(), b"ns")
                    .await
                    .unwrap()
                    .is_none()
                {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            false
        };

        // Phase 1: Start Node A alone to verify self-echo origin filtering on
        // `<prefix>-events` without interference from a second in-process
        // `CachePurgeService` sharing `BACKENDS`.
        let (shutdown_tx_a1, shutdown_rx_a1) = watch::channel(false);
        let service_a1 = new_cache_purge_service(manager_a.clone());
        let task_a1 = tokio::spawn(async move {
            service_a1.start(shutdown_rx_a1).await;
        });

        let probe_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        let mut a1_broadcaster_ready = false;
        while tokio::time::Instant::now() < probe_deadline {
            broadcast_purge(CachePurgeEvent::entries(
                Some("/pingap-test-probe".to_string()),
                vec![CachePurgeEntry {
                    key: "probe-a1".to_string(),
                    namespace: "ns".to_string(),
                }],
            ));
            if let Ok(Ok(batch)) = tokio::time::timeout(
                Duration::from_millis(100),
                raw_observer.next_events(),
            )
            .await
                && batch.iter().any(|p| p.contains("probe-a1"))
            {
                a1_broadcaster_ready = true;
                break;
            }
        }
        assert_eq!(
            true, a1_broadcaster_ready,
            "node A did not install broadcaster in time"
        );

        let a_watch_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        let mut a_watch_ready = false;
        let sentinel_ready_payload = serde_json::to_string(&CachePurgeEvent {
            origin: "external-peer".to_string(),
            directory: Some(dir_a_str.clone()),
            action: CachePurgeAction::Entries {
                entries: vec![CachePurgeEntry {
                    key: a_sentinel_ready.combined(),
                    namespace: "ns".to_string(),
                }],
            },
        })
        .unwrap();
        while tokio::time::Instant::now() < a_watch_deadline {
            manager_b
                .publish_event(
                    CACHE_PURGE_CHANNEL,
                    &sentinel_ready_payload,
                    EVENT_TTL,
                )
                .await
                .unwrap();
            if backend_a
                .cache
                .get(&a_sentinel_ready.combined(), b"ns")
                .await
                .unwrap()
                .is_none()
            {
                a_watch_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(true, a_watch_ready, "node A etcd watch did not warm up");

        broadcast_purge(CachePurgeEvent::entries(
            Some(dir_a_str.clone()),
            vec![CachePurgeEntry {
                key: a_self_echo.combined(),
                namespace: "ns".to_string(),
            }],
        ));
        assert_eq!(
            true,
            wait_event_matching(&mut raw_observer, &a_self_echo.combined())
                .await
        );

        let sentinel_done_payload = serde_json::to_string(&CachePurgeEvent {
            origin: "external-peer".to_string(),
            directory: Some(dir_a_str),
            action: CachePurgeAction::Entries {
                entries: vec![CachePurgeEntry {
                    key: a_sentinel_done.combined(),
                    namespace: "ns".to_string(),
                }],
            },
        })
        .unwrap();
        manager_b
            .publish_event(
                CACHE_PURGE_CHANNEL,
                &sentinel_done_payload,
                EVENT_TTL,
            )
            .await
            .unwrap();
        assert_eq!(true, wait_removed(backend_a, &a_sentinel_done).await);
        assert_eq!(
            true,
            backend_a
                .cache
                .get(&a_self_echo.combined(), b"ns")
                .await
                .unwrap()
                .is_some()
        );

        let _ = shutdown_tx_a1.send(true);
        task_a1.await.unwrap();

        // Phase 2: Start Node B first, confirm it installed its broadcaster,
        // then start Node A so Node A owns `PURGE_BROADCASTER` (origin_a)
        // while Node B runs its etcd watch (origin_b).
        let (shutdown_tx_b, shutdown_rx_b) = watch::channel(false);
        let service_b = new_cache_purge_service(manager_b.clone());
        let task_b = tokio::spawn(async move {
            service_b.start(shutdown_rx_b).await;
        });

        let startup_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        let mut b_ready = false;
        while tokio::time::Instant::now() < startup_deadline {
            broadcast_purge(CachePurgeEvent::entries(
                Some("/pingap-test-probe".to_string()),
                vec![CachePurgeEntry {
                    key: "probe-b".to_string(),
                    namespace: "ns".to_string(),
                }],
            ));
            if let Ok(Ok(batch)) = tokio::time::timeout(
                Duration::from_millis(100),
                raw_observer.next_events(),
            )
            .await
                && batch.iter().any(|p| p.contains("probe-b"))
            {
                b_ready = true;
                break;
            }
        }
        assert_eq!(true, b_ready, "node B did not install broadcaster in time");

        let (shutdown_tx_a, shutdown_rx_a) = watch::channel(false);
        let service_a = new_cache_purge_service(manager_a.clone());
        let task_a = tokio::spawn(async move {
            service_a.start(shutdown_rx_a).await;
        });

        // Once `b_warmup` disappears from Node B, Node A definitely took over
        // `PURGE_BROADCASTER` (with origin_a) and Node B's etcd watch is live.
        let warmup_deadline =
            tokio::time::Instant::now() + Duration::from_secs(5);
        let mut both_synced = false;
        while tokio::time::Instant::now() < warmup_deadline {
            broadcast_purge(CachePurgeEvent::entries(
                Some(dir_b_str.clone()),
                vec![CachePurgeEntry {
                    key: b_warmup.combined(),
                    namespace: "ns".to_string(),
                }],
            ));
            if backend_b
                .cache
                .get(&b_warmup.combined(), b"ns")
                .await
                .unwrap()
                .is_none()
            {
                both_synced = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(true, both_synced, "node A -> node B sync did not warm up");

        // 1. Node A purges prefix `a.com/blog/` and broadcasts via etcd.
        let prefix_purged = node_a_http
            .purge_by_prefix("ns", "a.com/blog/")
            .await
            .unwrap();
        assert_eq!(2, prefix_purged.len());
        broadcast_purge(CachePurgeEvent::entries(
            node_a_http.directory.clone(),
            prefix_purged,
        ));
        assert_eq!(true, wait_removed(backend_b, &b_blog_1).await);
        assert_eq!(true, wait_removed(backend_b, &b_blog_gz).await);
        assert_eq!(
            true,
            backend_b
                .lookup(&b_other_host, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            true,
            backend_b.lookup(&b_static, &span).await.unwrap().is_some()
        );
        assert_eq!(
            true,
            backend_b.lookup(&b_keep, &span).await.unwrap().is_some()
        );

        // 2. Node A purges `Cache-Tag: assets` and broadcasts via etcd.
        let tag_purged = node_a_http
            .purge_by_tags(Some("ns"), &["assets".to_string()])
            .await
            .unwrap();
        assert_eq!(1, tag_purged.len());
        broadcast_purge(CachePurgeEvent::entries(
            node_a_http.directory.clone(),
            tag_purged,
        ));
        assert_eq!(true, wait_removed(backend_b, &b_static).await);
        assert_eq!(
            true,
            backend_b
                .lookup(&b_other_host, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            true,
            backend_b.lookup(&b_keep, &span).await.unwrap().is_some()
        );

        let _ = shutdown_tx_a.send(true);
        let _ = shutdown_tx_b.send(true);
        let (res_a, res_b) = tokio::join!(task_a, task_b);
        res_a.unwrap();
        res_b.unwrap();
    }
}
