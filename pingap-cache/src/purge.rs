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

use super::{Result, find_file_backend, get_memory_backend};
use parking_lot::RwLock;
use pingap_core::{CacheResourceKeyspace, VariantSpec};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Controls whether a [`ResourcePurgeSpec`] limits invalidation to the
/// resolved header-keyed scope or sweeps every worker-local indexed variant of
/// `keyspace.target()`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HeaderMatchScope {
    /// Purge only the resolved `fixed_keys` + `header_keys` scope on `keyspace`
    /// (used by HTTP `PURGE`, isolating distinct header-keyed tenants).
    ScopedKeyspace,
    /// Also purge every worker-local `meta_index` variant and `slice=meta`
    /// manifest matching `keyspace.target()` (used by Admin UI and `--cp` URL purges).
    #[default]
    AllIndexedVariants,
}

/// Declarative resource-level cascade invalidation payload executed locally
/// on each worker's [`crate::HttpCache`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePurgeSpec {
    pub keyspace: CacheResourceKeyspace,
    #[serde(default)]
    pub variants: VariantSpec,
    #[serde(default)]
    pub scope: HeaderMatchScope,
}

impl ResourcePurgeSpec {
    /// Builds a scoped invalidation spec for HTTP `PURGE` requests.
    #[must_use]
    pub fn scoped(
        keyspace: CacheResourceKeyspace,
        variants: VariantSpec,
    ) -> Self {
        Self {
            keyspace,
            variants,
            scope: HeaderMatchScope::ScopedKeyspace,
        }
    }

    /// Builds a full-scope invalidation spec for Admin UI and `--cp` URL purges.
    #[must_use]
    pub fn all_variants(
        keyspace: CacheResourceKeyspace,
        variants: VariantSpec,
    ) -> Self {
        Self {
            keyspace,
            variants,
            scope: HeaderMatchScope::AllIndexedVariants,
        }
    }
}

/// One cached entry slot (the combined hash key and optional namespace tag) to
/// invalidate across the cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePurgeEntry {
    pub key: String,
    #[serde(default)]
    pub namespace: String,
}

/// What a remote instance should remove from its cache when it receives a
/// cluster purge notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CachePurgeAction {
    Entries {
        entries: Vec<CachePurgeEntry>,
    },
    Resource {
        #[serde(flatten)]
        spec: ResourcePurgeSpec,
    },
    Namespace {
        namespace: String,
    },
    Prefix {
        #[serde(default)]
        namespace: String,
        host_and_prefix: String,
    },
    Tags {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        tags: Vec<String>,
    },
    ClearAll,
}

/// Wire payload broadcast between instances running against a shared event bus
/// (such as etcd) when a local `PURGE` request succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePurgeEvent {
    /// Identifier of the originating process so it can ignore echoes of its own
    /// broadcasts while applying events from peer instances.
    #[serde(default)]
    pub origin: String,
    /// Target file-cache directory, or `None` for the process-wide memory cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    pub action: CachePurgeAction,
}

impl CachePurgeEvent {
    /// Builds a purge event targeting specific combined cache keys.
    pub fn entries(
        directory: Option<String>,
        entries: Vec<CachePurgeEntry>,
    ) -> Self {
        Self {
            origin: String::new(),
            directory,
            action: CachePurgeAction::Entries { entries },
        }
    }

    /// Builds a cluster/control-panel purge event cascading locally across
    /// all representations and `Cache Slice` entries matching `spec`.
    #[must_use]
    pub fn resource(
        directory: Option<String>,
        spec: ResourcePurgeSpec,
    ) -> Self {
        Self {
            origin: String::new(),
            directory,
            action: CachePurgeAction::Resource { spec },
        }
    }

    /// Builds a purge event targeting a whole file-cache namespace.
    pub fn namespace(directory: Option<String>, namespace: String) -> Self {
        Self {
            origin: String::new(),
            directory,
            action: CachePurgeAction::Namespace { namespace },
        }
    }

    /// Builds a purge event targeting entries matching a host + path prefix.
    pub fn prefix(
        directory: Option<String>,
        namespace: String,
        host_and_prefix: String,
    ) -> Self {
        Self {
            origin: String::new(),
            directory,
            action: CachePurgeAction::Prefix {
                namespace,
                host_and_prefix,
            },
        }
    }

    /// Builds a purge event targeting entries matching any tag in `tags`.
    pub fn tags(
        directory: Option<String>,
        namespace: Option<String>,
        tags: Vec<String>,
    ) -> Self {
        Self {
            origin: String::new(),
            directory,
            action: CachePurgeAction::Tags { namespace, tags },
        }
    }

    /// Builds a purge event clearing every entry in the target backend.
    pub fn clear_all(directory: Option<String>) -> Self {
        Self {
            origin: String::new(),
            directory,
            action: CachePurgeAction::ClearAll,
        }
    }
}

/// Sink installed by the binary runtime to forward local cache `PURGE`
/// operations to peer instances without blocking the request path.
pub trait CachePurgeBroadcaster: Send + Sync {
    fn broadcast(&self, event: CachePurgeEvent);
}

static PURGE_BROADCASTER: RwLock<Option<Arc<dyn CachePurgeBroadcaster>>> =
    RwLock::new(None);

/// Installs or clears the global cluster purge broadcaster.
pub fn set_purge_broadcaster(
    broadcaster: Option<Arc<dyn CachePurgeBroadcaster>>,
) {
    *PURGE_BROADCASTER.write() = broadcaster;
}

/// Enqueues `event` for cluster broadcast if a broadcaster is installed.
pub fn broadcast_purge(event: CachePurgeEvent) {
    let broadcaster = PURGE_BROADCASTER.read().clone();
    if let Some(broadcaster) = broadcaster {
        broadcaster.broadcast(event);
    }
}

/// Applies a purge event received from a peer instance against the matching
/// local backend (`memory://` when `directory` is `None`, or the matching file
/// cache directory otherwise).
///
/// Returns `0` when no matching backend is initialized in this process.
pub async fn apply_purge_event(event: &CachePurgeEvent) -> Result<usize> {
    let Some(backend) = (match &event.directory {
        Some(directory) => find_file_backend(directory),
        None => get_memory_backend(),
    }) else {
        return Ok(0);
    };

    match &event.action {
        CachePurgeAction::Entries { entries } => {
            let mut removed = 0;
            // FileCache::remove intentionally returns Ok(None) even when it
            // unlinks a cached file, so count every entry whose removal
            // succeeds on a file backend rather than reporting 0.
            let is_file_backend = backend.directory.is_some();
            for entry in entries {
                if backend
                    .remove(&entry.key, &entry.namespace)
                    .await?
                    .is_some()
                    || is_file_backend
                {
                    removed += 1;
                }
            }
            Ok(removed)
        },
        CachePurgeAction::Resource { spec } => {
            Ok(backend.purge_resource(spec).await?.len())
        },
        CachePurgeAction::Namespace { namespace } => {
            let stats = backend.purge_namespace(namespace).await?;
            Ok(stats.map_or(0, |s| s.success.max(0) as usize))
        },
        CachePurgeAction::Prefix {
            namespace,
            host_and_prefix,
        } => Ok(backend
            .purge_by_prefix(namespace, host_and_prefix)
            .await?
            .len()),
        CachePurgeAction::Tags { namespace, tags } => Ok(backend
            .purge_by_tags(namespace.as_deref(), tags)
            .await?
            .len()),
        CachePurgeAction::ClearAll => backend.clear_all().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CacheObject, new_cache_backend};
    use bytes::Bytes;
    use pretty_assertions::assert_eq;
    use std::sync::Mutex;
    use tempfile::TempDir;

    struct RecordingBroadcaster {
        events: Mutex<Vec<CachePurgeEvent>>,
    }

    impl CachePurgeBroadcaster for RecordingBroadcaster {
        fn broadcast(&self, event: CachePurgeEvent) {
            if let Ok(mut guard) = self.events.lock() {
                guard.push(event);
            }
        }
    }

    #[test]
    fn test_broadcaster_registration() {
        let recorder = Arc::new(RecordingBroadcaster {
            events: Mutex::new(Vec::new()),
        });
        set_purge_broadcaster(Some(recorder.clone()));
        let event = CachePurgeEvent::entries(
            None,
            vec![CachePurgeEntry {
                key: "abc".to_string(),
                namespace: "ns".to_string(),
            }],
        );
        broadcast_purge(event.clone());
        set_purge_broadcaster(None);
        broadcast_purge(event.clone());

        let recorded = recorder.events.lock().unwrap();
        assert_eq!(1, recorded.len());
        assert_eq!(event, recorded[0]);
    }

    #[tokio::test]
    async fn test_apply_purge_event_memory_and_file() {
        let _guard = crate::MEMORY_BACKEND_TEST_LOCK.lock().await;
        let obj = CacheObject {
            meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
            body: Bytes::from_static(b"payload"),
        };

        // Memory backend: entries remove, missing directory -> Ok(0).
        let mem = new_cache_backend("memory://").unwrap();
        mem.cache.put("mem-k1", b"ns", obj.clone()).await.unwrap();
        assert_eq!(
            true,
            mem.cache.get("mem-k1", b"ns").await.unwrap().is_some()
        );

        let removed = apply_purge_event(&CachePurgeEvent::entries(
            None,
            vec![CachePurgeEntry {
                key: "mem-k1".to_string(),
                namespace: "ns".to_string(),
            }],
        ))
        .await
        .unwrap();
        assert_eq!(1, removed);
        assert_eq!(
            true,
            mem.cache.get("mem-k1", b"ns").await.unwrap().is_none()
        );

        let missing = apply_purge_event(&CachePurgeEvent::entries(
            Some("/no/such/pingap/cache/dir".to_string()),
            vec![CachePurgeEntry {
                key: "mem-k1".to_string(),
                namespace: "ns".to_string(),
            }],
        ))
        .await
        .unwrap();
        assert_eq!(0, missing);

        // File backend: entries remove & namespace purge.
        let dir = TempDir::new().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();
        let file = new_cache_backend(&dir_str).unwrap();
        const KEY1: &str = "00000000000000000000000000000011";
        const KEY2: &str = "00000000000000000000000000000012";
        file.cache.put(KEY1, b"site_a", obj.clone()).await.unwrap();
        file.cache.put(KEY2, b"site_a", obj).await.unwrap();

        let removed_entry = apply_purge_event(&CachePurgeEvent::entries(
            file.directory.clone(),
            vec![CachePurgeEntry {
                key: KEY1.to_string(),
                namespace: "site_a".to_string(),
            }],
        ))
        .await
        .unwrap();
        assert_eq!(1, removed_entry);
        assert_eq!(
            true,
            file.cache.get(KEY1, b"site_a").await.unwrap().is_none()
        );
        assert_eq!(
            true,
            file.cache.get(KEY2, b"site_a").await.unwrap().is_some()
        );

        let purged_ns = apply_purge_event(&CachePurgeEvent::namespace(
            file.directory.clone(),
            "site_a".to_string(),
        ))
        .await
        .unwrap();
        assert_eq!(1, purged_ns);
        assert_eq!(
            true,
            file.cache.get(KEY2, b"site_a").await.unwrap().is_none()
        );
    }

    #[tokio::test]
    async fn test_apply_purge_event_memory_namespace_and_missing_entries() {
        let _guard = crate::MEMORY_BACKEND_TEST_LOCK.lock().await;
        let obj = CacheObject {
            meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
            body: Bytes::from_static(b"payload"),
        };

        let mem = new_cache_backend("memory://").unwrap();
        mem.cache.put("existing-key", b"ns", obj).await.unwrap();

        // Memory backend does not support namespace purge -> returns Ok(0).
        let ns_removed = apply_purge_event(&CachePurgeEvent::namespace(
            None,
            "ns".to_string(),
        ))
        .await
        .unwrap();
        assert_eq!(0, ns_removed);

        // Mixed missing + existing entries on memory only counts hits removed.
        let mixed = apply_purge_event(&CachePurgeEvent::entries(
            None,
            vec![
                CachePurgeEntry {
                    key: "never-stored".to_string(),
                    namespace: "ns".to_string(),
                },
                CachePurgeEntry {
                    key: "existing-key".to_string(),
                    namespace: "ns".to_string(),
                },
            ],
        ))
        .await
        .unwrap();
        assert_eq!(1, mixed);

        // File backend counts each entry removal that returns Ok (even absent).
        let dir = TempDir::new().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();
        let file = new_cache_backend(&dir_str).unwrap();
        let file_removed = apply_purge_event(&CachePurgeEvent::entries(
            file.directory.clone(),
            vec![
                CachePurgeEntry {
                    key: "000000000000000000000000000000aa".to_string(),
                    namespace: "ns".to_string(),
                },
                CachePurgeEntry {
                    key: "000000000000000000000000000000bb".to_string(),
                    namespace: "ns".to_string(),
                },
            ],
        ))
        .await
        .unwrap();
        assert_eq!(2, file_removed);
    }

    #[tokio::test]
    async fn test_apply_purge_event_prefix_tags_and_clear_all() {
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheKey, CacheMeta, Storage};
        use pingora::http::ResponseHeader;
        use std::time::{Duration, SystemTime};

        let dir = TempDir::new().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();
        let backend = new_cache_backend(&dir_str).unwrap();
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        let seed = async |primary: &str, ns: &str, tag: &str| {
            let key = CacheKey::new(primary, ns);
            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.insert_header("cache-tag", tag).unwrap();
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss =
                Storage::get_miss_handler(backend, &key, &meta, &span)
                    .await
                    .unwrap();
            miss.write_body(Bytes::from_static(b"body"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            key
        };

        let k1 = seed("pnsGET:p.example/blog/1", "pns", "t_a").await;
        let k2 = seed("pnsGET:p.example/blog/2", "pns", "t_b").await;
        let k3 = seed("pnsGET:p.example/other/3", "pns", "t_c").await;

        let prefix_removed = apply_purge_event(&CachePurgeEvent::prefix(
            backend.directory.clone(),
            "pns".to_string(),
            "p.example/blog/".to_string(),
        ))
        .await
        .unwrap();
        assert_eq!(2, prefix_removed);
        assert_eq!(
            true,
            backend
                .cache
                .get(&k1.combined(), b"pns")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            true,
            backend
                .cache
                .get(&k2.combined(), b"pns")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            true,
            backend
                .cache
                .get(&k3.combined(), b"pns")
                .await
                .unwrap()
                .is_some()
        );

        let tags_removed = apply_purge_event(&CachePurgeEvent::tags(
            backend.directory.clone(),
            Some("pns".to_string()),
            vec!["t_c".to_string()],
        ))
        .await
        .unwrap();
        assert_eq!(1, tags_removed);
        assert_eq!(
            true,
            backend
                .cache
                .get(&k3.combined(), b"pns")
                .await
                .unwrap()
                .is_none()
        );

        let k4 = seed("pnsGET:p.example/all/4", "pns", "t_d").await;
        let cleared = apply_purge_event(&CachePurgeEvent::clear_all(
            backend.directory.clone(),
        ))
        .await
        .unwrap();
        assert_eq!(1, cleared);
        assert_eq!(0, backend.meta_index_len());
        assert_eq!(
            true,
            backend
                .cache
                .get(&k4.combined(), b"pns")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_apply_purge_event_resource_cascade_and_scope() {
        use pingap_core::{
            CacheImageFormat, CacheResourceKeyspace, PrefixSegmentSpec,
            SliceSlot, VariantAxis, VariantSpec,
        };
        use pingora::cache::key::CacheHashKey;
        use pingora::cache::{CacheMeta, Storage};
        use pingora::http::ResponseHeader;
        use std::time::{Duration, SystemTime};

        let _guard = crate::MEMORY_BACKEND_TEST_LOCK.lock().await;
        let dir = TempDir::new().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();
        let worker_b = new_cache_backend(&dir_str).unwrap();

        let seed_obj = |key: pingora::cache::CacheKey| async move {
            let meta = CacheMeta::new(
                SystemTime::now() + Duration::from_secs(60),
                SystemTime::now(),
                0,
                0,
                ResponseHeader::build(200, None).unwrap(),
            );
            let span = pingora::cache::trace::Span::inactive().handle();
            let mut miss =
                Storage::get_miss_handler(worker_b, &key, &meta, &span)
                    .await
                    .unwrap();
            miss.write_body(Bytes::from_static(b"data"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
        };

        let ks_a = CacheResourceKeyspace::from_parts(
            Some("rns"),
            "cdn.example",
            "/hero.png",
            Some("v=1"),
            None,
            vec![],
            vec!["tenant-a".to_string()],
        );
        let ks_b = CacheResourceKeyspace::from_parts(
            Some("rns"),
            "cdn.example",
            "/hero.png",
            Some("v=1"),
            None,
            vec![],
            vec!["tenant-b".to_string()],
        );
        let k_png_a = ks_a.key_for(pingap_core::CacheSlot::Representation {
            method: "GET",
            prefix_keys: &[CacheImageFormat::Png.mime_str().to_string()],
        });
        let k_base_b = ks_b.plain_representation_key("GET");
        seed_obj(k_png_a.clone()).await;
        seed_obj(k_base_b.clone()).await;

        let slice_0_a =
            ks_a.slice_key(SliceSlot::Segment { start: 0, end: 99 });
        let slice_1_b = ks_b.slice_key(SliceSlot::Segment {
            start: 100,
            end: 199,
        });
        seed_obj(slice_0_a.clone()).await;
        seed_obj(slice_1_b.clone()).await;
        worker_b.record_slice_cached(&ks_a, 100, 0).await.unwrap();
        worker_b.record_slice_cached(&ks_b, 100, 1).await.unwrap();

        // 1. ScopedKeyspace event for tenant-a removes tenant-a's PNG variant + slice 0,
        // leaving tenant-b intact.
        let scoped_ev = CachePurgeEvent::resource(
            worker_b.directory.clone(),
            ResourcePurgeSpec::scoped(
                ks_a.clone(),
                VariantSpec::pipeline(vec![PrefixSegmentSpec::Axis(
                    VariantAxis::ImageFormats(vec![CacheImageFormat::Png]),
                )]),
            ),
        );
        let json = serde_json::to_string(&scoped_ev).unwrap();
        let decoded: CachePurgeEvent = serde_json::from_str(&json).unwrap();
        let removed_scoped = apply_purge_event(&decoded).await.unwrap();
        assert_eq!(3, removed_scoped);
        assert!(
            worker_b
                .cache
                .get(&k_png_a.combined(), b"rns")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            worker_b
                .cache
                .get(&slice_0_a.combined(), b"rns")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            worker_b
                .cache
                .get(&k_base_b.combined(), b"rns")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            worker_b
                .cache
                .get(&slice_1_b.combined(), b"rns")
                .await
                .unwrap()
                .is_some()
        );

        // 2. Control-panel (`AllIndexedVariants`) event without header values sweeps tenant-b's
        // header-keyed variant + header-keyed slice=meta manifest + segment 1 on worker B.
        let ks_unscoped = CacheResourceKeyspace::from_parts(
            Some("rns"),
            "cdn.example:8443",
            "/hero.png",
            Some("v=1"),
            None,
            vec![],
            vec![],
        );
        let cp_ev = CachePurgeEvent::resource(
            worker_b.directory.clone(),
            ResourcePurgeSpec::all_variants(
                ks_unscoped,
                VariantSpec::BuiltinMatrix,
            ),
        );
        let cp_removed = apply_purge_event(&cp_ev).await.unwrap();
        assert_eq!(3, cp_removed);
        assert!(
            worker_b
                .cache
                .get(&k_base_b.combined(), b"rns")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            worker_b
                .cache
                .get(&slice_1_b.combined(), b"rns")
                .await
                .unwrap()
                .is_none()
        );
    }
}
