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

use super::LOG_TARGET;
use super::purge::{CachePurgeEntry, HeaderMatchScope, ResourcePurgeSpec};
use super::{Error, Result, get_file_backends};
use ahash::AHashSet;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use pingap_core::Error as ServiceError;
use pingap_core::{
    BackgroundTask, CachePhaseObserver, CacheResourceKeyspace, CacheSlot,
    SliceSlot, VariantSpec,
};
use pingora::cache::key::CacheHashKey;
use pingora::cache::trace::SpanHandle;
use pingora::cache::{
    CacheKey, CacheMeta, CachePhase, HitHandler, MissHandler, NoCacheReason,
    PurgeOutcome, PurgeTarget, PurgeType, Storage,
};
use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;
use tracing::{error, info};

mod hit_miss;
mod meta_index;
mod slice_manifest;
mod types;

pub use hit_miss::is_hit_read_to_the_end;
pub(crate) use hit_miss::{CompleteHit, DiskHit, HIT_CHUNK_SIZE};
use hit_miss::{ObjectMissHandler, parse_content_length, should_spill_payload};
use meta_index::CacheMetaIndex;
use slice_manifest::{
    MANIFEST_LOCK_SHARDS, SLICE_MANIFEST_META_HEADER, SliceManifest,
    build_slice_manifest_meta, merge_unique_tags,
};
use types::parse_cache_tags;
pub use types::{
    BinaryMeta, CacheObject, CachePhaseCounts, CacheStorageRuntimeInfo,
    HitBody, HttpCacheClearStats, HttpCacheStats, HttpCacheStorage,
    InspectedCacheEntry, InspectedResource, InspectedSliceGroup,
    InspectedSliceManifest, StreamingMissWriter, parse_cache_tag_headers,
    push_cache_tag_tokens,
};
pub(crate) use types::{
    MAX_OBJECT_CACHE_SIZE, META_SIZE_LENGTH, payload_weight,
};

/// Sweeps every file backend's inactive files, once every 60 ticks. A
/// backend whose sweep fails is logged and the others still get theirs.
async fn do_file_storage_clear(count: u32) -> bool {
    if !count.is_multiple_of(60) {
        return false;
    }
    for backend in get_file_backends() {
        let cache = &backend.cache;
        let Some(inactive) = cache.inactive() else {
            continue;
        };
        let Some(access_before) = SystemTime::now().checked_sub(inactive)
        else {
            continue;
        };
        match cache.clear(access_before).await {
            Ok(stats) => info!(
                target: LOG_TARGET,
                success = stats.success,
                fail = stats.fail,
                description = stats.description,
            ),
            Err(e) => error!(
                target: LOG_TARGET,
                error = %e,
                directory = backend.directory.as_deref(),
                "clear cache file fail"
            ),
        }
    }
    true
}

struct StorageClearTask {}

#[async_trait]
impl BackgroundTask for StorageClearTask {
    async fn execute(&self, count: u32) -> Result<bool, ServiceError> {
        Ok(do_file_storage_clear(count).await)
    }
}

pub fn new_storage_clear_service() -> Option<Box<dyn BackgroundTask>> {
    Some(Box::new(StorageClearTask {}))
}

pub struct HttpCache {
    pub directory: Option<String>,
    pub cache: Arc<dyn HttpCacheStorage>,
    pub max_size: u64,
    pub(crate) meta_index: Arc<CacheMetaIndex>,
    manifest_locks: [tokio::sync::Mutex<()>; MANIFEST_LOCK_SHARDS],
    hits: AtomicU64,
    misses: AtomicU64,
    stales: AtomicU64,
    revalidated: AtomicU64,
    expired: AtomicU64,
    bypasses: AtomicU64,
}

impl HttpCache {
    pub fn new(
        directory: Option<String>,
        cache: Arc<dyn HttpCacheStorage>,
        max_size: u64,
    ) -> Self {
        Self {
            directory,
            cache,
            max_size,
            meta_index: Arc::new(CacheMetaIndex::default()),
            manifest_locks: std::array::from_fn(
                |_| tokio::sync::Mutex::new(()),
            ),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            stales: AtomicU64::new(0),
            revalidated: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            bypasses: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn record_phase(&self, phase: CachePhase) {
        let counter = match phase {
            CachePhase::Hit => &self.hits,
            CachePhase::Miss => &self.misses,
            CachePhase::Stale | CachePhase::StaleUpdating => &self.stales,
            CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_) => {
                &self.revalidated
            },
            CachePhase::Expired => &self.expired,
            CachePhase::Bypass => &self.bypasses,
            CachePhase::Disabled(NoCacheReason::NeverEnabled)
            | CachePhase::Uninit
            | CachePhase::CacheKey => return,
            CachePhase::Disabled(_) => &self.bypasses,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn phase_counts(&self) -> CachePhaseCounts {
        CachePhaseCounts {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            stales: self.stales.load(Ordering::Relaxed),
            revalidated: self.revalidated.load(Ordering::Relaxed),
            expired: self.expired.load(Ordering::Relaxed),
            bypasses: self.bypasses.load(Ordering::Relaxed),
        }
    }

    #[inline]
    pub fn runtime_info(&self) -> CacheStorageRuntimeInfo {
        self.cache.runtime_info()
    }

    #[inline]
    pub fn meta_index_len(&self) -> usize {
        self.meta_index.len()
    }

    pub fn find_exact_variants(
        &self,
        namespace: &str,
        method_filter: Option<&str>,
        host_and_path_query: &str,
    ) -> Vec<(String, String)> {
        self.meta_index.find_by_exact_target(
            namespace,
            method_filter,
            host_and_path_query,
        )
    }

    pub async fn remove_existing(
        &self,
        key: &str,
        namespace: &str,
    ) -> Result<bool> {
        let removed = self
            .cache
            .remove_existing(key, namespace.as_bytes())
            .await?;
        self.meta_index.remove(namespace, key);
        Ok(removed)
    }

    pub async fn inspect_entry(
        &self,
        key: &str,
        namespace: &str,
        primary_hint: Option<&str>,
    ) -> Result<Option<InspectedCacheEntry>> {
        let Some((binary_meta, body_size, storage_tier)) =
            self.cache.inspect_entry(key, namespace.as_bytes()).await?
        else {
            return Ok(None);
        };
        if binary_meta.0.is_empty() && binary_meta.1.is_empty() {
            return Ok(None);
        }
        let Ok(meta) = CacheMeta::deserialize(&binary_meta.0, &binary_meta.1)
        else {
            return Ok(None);
        };
        let now = SystemTime::now();
        let to_secs = |t: SystemTime| {
            t.duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        };
        let freshness = if meta.is_fresh(now) {
            "fresh"
        } else if meta.serve_stale_while_revalidate(now)
            || meta.serve_stale_if_error(now)
        {
            "stale"
        } else {
            "expired"
        };
        let headers = meta
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        let primary = primary_hint
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| self.meta_index.get_primary(namespace, key));
        Ok(Some(InspectedCacheEntry {
            key: key.to_string(),
            primary,
            namespace: namespace.to_string(),
            storage_tier,
            status: meta.response_header().status.as_u16(),
            headers,
            tags: parse_cache_tags(&meta),
            body_size,
            created_at: to_secs(meta.created()),
            updated_at: to_secs(meta.updated()),
            fresh_until: to_secs(meta.fresh_until()),
            stale_while_revalidate_secs: meta.stale_while_revalidate_sec(),
            stale_if_error_secs: meta.stale_if_error_sec(),
            freshness,
            has_variance: meta.variance().is_some(),
        }))
    }

    async fn inspect_slice_manifest_raw(
        &self,
        manifest_key: &str,
        namespace: &str,
    ) -> Result<Vec<InspectedSliceGroup>> {
        let Some(obj) =
            self.cache.get(manifest_key, namespace.as_bytes()).await?
        else {
            return Ok(Vec::new());
        };
        let Some(manifest) = SliceManifest::decode(obj.body) else {
            return Ok(Vec::new());
        };
        Ok(manifest
            .groups
            .into_iter()
            .map(|group| InspectedSliceGroup {
                slice_size: group.slice_size,
                cached_indices: group.indices,
            })
            .collect())
    }

    /// Inspects any persisted `slice=meta` manifest belonging to `keyspace`.
    pub async fn inspect_slice_manifest(
        &self,
        keyspace: &CacheResourceKeyspace,
    ) -> Result<Vec<InspectedSliceGroup>> {
        let manifest_key = keyspace.slice_key(SliceSlot::Manifest).combined();
        self.inspect_slice_manifest_raw(&manifest_key, keyspace.namespace())
            .await
    }

    /// Inspects all matching cached representations (`method` expanded across
    /// `variants` plus worker-local `meta_index` exact matches) and any
    /// persisted `slice=meta` manifest for `keyspace`.
    pub async fn inspect_resource(
        &self,
        keyspace: &CacheResourceKeyspace,
        method: &str,
        variants: &VariantSpec,
    ) -> Result<InspectedResource> {
        let ns = keyspace.namespace();
        let mut seen = AHashSet::new();
        let mut candidates = Vec::new();
        for prefix_keys in variants.expand_prefixes() {
            let key = keyspace.key_for(CacheSlot::Representation {
                method,
                prefix_keys: &prefix_keys,
            });
            let combined = key.combined();
            if seen.insert(combined.clone()) {
                let hint =
                    key.primary_key_str().unwrap_or_default().to_string();
                candidates.push((combined, hint));
            }
        }
        for (combined, primary) in self.find_exact_variants(
            ns,
            Some(method),
            keyspace.target().as_str(),
        ) {
            if seen.insert(combined.clone()) {
                candidates.push((combined, primary));
            }
        }
        let mut entries = Vec::new();
        for (key, hint) in candidates {
            if let Some(entry) =
                self.inspect_entry(&key, ns, Some(&hint)).await?
            {
                entries.push(entry);
            }
        }
        let manifest_key = keyspace.slice_key(SliceSlot::Manifest).combined();
        let groups = self.inspect_slice_manifest_raw(&manifest_key, ns).await?;
        let slice_manifest =
            (!groups.is_empty()).then_some(InspectedSliceManifest {
                manifest_key,
                groups,
            });
        Ok(InspectedResource {
            entries,
            slice_manifest,
        })
    }

    pub async fn clear_all(&self) -> Result<usize> {
        let stats = self.cache.clear_all().await?;
        self.meta_index.clear_all();
        Ok(stats.success.max(0) as usize)
    }

    #[inline]
    fn manifest_lock(&self, manifest_key: &str) -> &tokio::sync::Mutex<()> {
        let idx = (self.meta_index.hash_key(manifest_key) as usize)
            % MANIFEST_LOCK_SHARDS;
        &self.manifest_locks[idx]
    }

    #[inline]
    pub fn stats(&self) -> Option<HttpCacheStats> {
        self.cache.stats()
    }
    pub fn max_size(&self) -> u64 {
        self.max_size
    }

    /// Removes `key` in `namespace` from both the storage backend and the
    /// metadata index.
    pub async fn remove(
        &self,
        key: &str,
        namespace: &str,
    ) -> Result<Option<CacheObject>> {
        let removed = self.cache.remove(key, namespace.as_bytes()).await?;
        self.meta_index.remove(namespace, key);
        Ok(removed)
    }

    /// Purges all entries in `namespace` from storage and clears matching
    /// entries from the metadata index.
    pub async fn purge_namespace(
        &self,
        namespace: &str,
    ) -> Result<Option<HttpCacheClearStats>> {
        let stats = self.cache.purge_namespace(namespace).await?;
        if stats.is_some() {
            self.meta_index.remove_namespace(namespace);
        }
        Ok(stats)
    }

    async fn purge_candidates_with_seen(
        &self,
        candidates: Vec<CachePurgeEntry>,
        seen: &mut AHashSet<(String, String)>,
    ) -> Result<Vec<CachePurgeEntry>> {
        let mut purged = Vec::new();
        let is_file_backend = self.directory.is_some();
        for entry in candidates {
            if !seen.insert((entry.namespace.clone(), entry.key.clone())) {
                continue;
            }
            let removed = self
                .cache
                .remove(&entry.key, entry.namespace.as_bytes())
                .await?;
            self.meta_index.remove(&entry.namespace, &entry.key);
            if removed.is_some() || is_file_backend {
                purged.push(entry);
            }
        }
        Ok(purged)
    }

    async fn slice_segment_tags(
        &self,
        keyspace: &CacheResourceKeyspace,
        slice_size: u64,
        slice_index: u32,
    ) -> Result<Vec<String>> {
        let Some(seg_slot) =
            SliceSlot::aligned_segment(slice_size, slice_index)
        else {
            return Ok(Vec::new());
        };
        let ns = keyspace.namespace();
        let seg_key = keyspace.slice_key(seg_slot).combined();
        if let Some(tags) = self.meta_index.get_tags(ns, &seg_key) {
            return Ok(tags);
        }
        let Some((binary_meta, _, _)) =
            self.cache.inspect_entry(&seg_key, ns.as_bytes()).await?
        else {
            return Ok(Vec::new());
        };
        Ok(CacheMeta::deserialize(&binary_meta.0, &binary_meta.1)
            .map(|meta| parse_cache_tags(&meta))
            .unwrap_or_default())
    }

    async fn try_purge_cold_slice_manifest(
        &self,
        namespace: &str,
        key: &str,
        seen: &mut AHashSet<(String, String)>,
    ) -> Result<Option<Vec<CachePurgeEntry>>> {
        let Some((binary_meta, _, _)) =
            self.cache.inspect_entry(key, namespace.as_bytes()).await?
        else {
            return Ok(None);
        };
        let Ok(meta) = CacheMeta::deserialize(&binary_meta.0, &binary_meta.1)
        else {
            return Ok(None);
        };
        if !meta.headers().contains_key(SLICE_MANIFEST_META_HEADER) {
            return Ok(None);
        }
        let Some(obj) = self.cache.get(key, namespace.as_bytes()).await? else {
            return Ok(None);
        };
        let Some(manifest) = SliceManifest::decode(obj.body) else {
            return Ok(None);
        };
        let Some(base_rest) = manifest.base_rest else {
            return Ok(None);
        };
        let base_primary = format!("{namespace}{base_rest}");
        let group_purged = self
            .purge_manifest_group(
                namespace,
                key,
                &base_primary,
                &base_rest,
                seen,
            )
            .await?;
        Ok(Some(group_purged))
    }

    /// Purges cached entries in `namespace` whose primary key matches
    /// `<METHOD>:<host><prefix>`, expanding any `slice=meta` manifests before
    /// deleting them so evicted slice segments are removed together.
    pub async fn purge_by_prefix(
        &self,
        namespace: &str,
        host_and_prefix: &str,
    ) -> Result<Vec<CachePurgeEntry>> {
        let mut seen = AHashSet::new();
        let mut purged = Vec::new();
        for (manifest_key, base_rest) in self
            .meta_index
            .find_slice_manifests_by_prefix(namespace, host_and_prefix)
        {
            let base_primary = format!("{namespace}{base_rest}");
            purged.extend(
                self.purge_manifest_group(
                    namespace,
                    &manifest_key,
                    &base_primary,
                    &base_rest,
                    &mut seen,
                )
                .await?,
            );
        }
        let candidates =
            self.meta_index.find_by_prefix(namespace, host_and_prefix);
        purged.extend(
            self.purge_candidates_with_seen(candidates, &mut seen)
                .await?,
        );
        Ok(purged)
    }

    /// Purges cached entries matching any tag in `tags` (scoped to `namespace`
    /// when `Some`), searching both the in-memory index and cold disk storage
    /// and cascading any matched `Cache Slice` entries with their `slice=meta`
    /// manifest.
    pub async fn purge_by_tags(
        &self,
        namespace: Option<&str>,
        tags: &[String],
    ) -> Result<Vec<CachePurgeEntry>> {
        if tags.is_empty() {
            return Ok(Vec::new());
        }
        let mut seen = AHashSet::new();
        let mut purged = Vec::new();
        let mut direct_candidates = Vec::new();

        for (entry, slice_base_rest) in
            self.meta_index.find_by_tags_detailed(namespace, tags)
        {
            if let Some(base_rest) = slice_base_rest {
                let manifest_key =
                    CacheResourceKeyspace::slice_key_from_base_rest(
                        &entry.namespace,
                        &base_rest,
                        SliceSlot::Manifest,
                    )
                    .combined();
                let base_primary = format!("{}{}", entry.namespace, base_rest);
                purged.extend(
                    self.purge_manifest_group(
                        &entry.namespace,
                        &manifest_key,
                        &base_primary,
                        &base_rest,
                        &mut seen,
                    )
                    .await?,
                );
            } else {
                direct_candidates.push(entry);
            }
        }

        let disk_matches =
            self.cache.find_keys_by_tags(namespace, tags).await?;
        for (key, ns) in disk_matches {
            if seen.contains(&(ns.clone(), key.clone())) {
                continue;
            }
            if let Some(group_purged) = self
                .try_purge_cold_slice_manifest(&ns, &key, &mut seen)
                .await?
            {
                purged.extend(group_purged);
            } else {
                direct_candidates.push(CachePurgeEntry { key, namespace: ns });
            }
        }
        purged.extend(
            self.purge_candidates_with_seen(direct_candidates, &mut seen)
                .await?,
        );
        Ok(purged)
    }

    /// Records a newly cached slice index in `keyspace`'s persisted slice
    /// manifest (`slice=meta`) and indexes the manifest key for prefix and
    /// resource purges.
    pub async fn record_slice_cached(
        &self,
        keyspace: &CacheResourceKeyspace,
        slice_size: u64,
        slice_index: u32,
    ) -> Result<()> {
        if slice_size == 0 {
            return Ok(());
        }
        let seg_tags = self
            .slice_segment_tags(keyspace, slice_size, slice_index)
            .await?;
        let ns = keyspace.namespace();
        let manifest_ck = keyspace.slice_key(SliceSlot::Manifest);
        let manifest_key = manifest_ck.combined();
        let manifest_primary =
            manifest_ck.primary_key_str().unwrap_or_default();
        let base_get = keyspace.plain_representation_key("GET");
        let base_primary = base_get.primary_key_str().unwrap_or_default();
        let base_rest = base_primary.strip_prefix(ns).unwrap_or(base_primary);
        let _guard = self.manifest_lock(&manifest_key).lock().await;
        let existing = self.cache.get(&manifest_key, ns.as_bytes()).await?;
        let existing_tags = existing
            .as_ref()
            .and_then(|obj| {
                CacheMeta::deserialize(&obj.meta.0, &obj.meta.1).ok()
            })
            .map(|meta| parse_cache_tags(&meta))
            .unwrap_or_default();
        let (merged_tags, tags_changed) =
            merge_unique_tags(existing_tags, seg_tags);
        let mut manifest = existing
            .as_ref()
            .and_then(|obj| SliceManifest::decode(obj.body.clone()))
            .unwrap_or_default();
        let base_changed = manifest.set_base_rest(base_rest);
        let index_changed = manifest.insert(slice_size, slice_index);
        if index_changed || tags_changed || base_changed || existing.is_none() {
            let meta = if merged_tags.is_empty() {
                (Bytes::new(), Bytes::new())
            } else {
                build_slice_manifest_meta(&merged_tags)?
            };
            self.cache
                .put(
                    &manifest_key,
                    ns.as_bytes(),
                    CacheObject {
                        meta,
                        body: manifest.encode(),
                    },
                )
                .await?;
        }
        self.meta_index.upsert(
            ns,
            manifest_primary,
            &manifest_key,
            merged_tags,
        );
        Ok(())
    }

    /// Removes a single [`SliceSlot`] belonging to `keyspace`.
    pub async fn remove_slice_slot(
        &self,
        keyspace: &CacheResourceKeyspace,
        slot: SliceSlot,
    ) -> Result<bool> {
        let key = keyspace.slice_key(slot);
        self.remove_existing(&key.combined(), key.user_tag()).await
    }

    async fn purge_existing_candidates(
        &self,
        candidates: Vec<CachePurgeEntry>,
        seen: &mut AHashSet<(String, String)>,
    ) -> Result<Vec<CachePurgeEntry>> {
        let mut purged = Vec::new();
        for entry in candidates {
            if !seen.insert((entry.namespace.clone(), entry.key.clone())) {
                continue;
            }
            if self.remove_existing(&entry.key, &entry.namespace).await? {
                purged.push(entry);
            }
        }
        Ok(purged)
    }

    async fn purge_manifest_group(
        &self,
        namespace: &str,
        manifest_key: &str,
        base_primary: &str,
        base_rest: &str,
        seen: &mut AHashSet<(String, String)>,
    ) -> Result<Vec<CachePurgeEntry>> {
        let mut candidates =
            self.meta_index.find_slices_by_base(namespace, base_primary);
        let _guard = self.manifest_lock(manifest_key).lock().await;
        if let Some(obj) =
            self.cache.get(manifest_key, namespace.as_bytes()).await?
        {
            candidates.push(CachePurgeEntry {
                key: manifest_key.to_string(),
                namespace: namespace.to_string(),
            });
            if let Some(manifest) = SliceManifest::decode(obj.body) {
                manifest.into_candidates(namespace, base_rest, &mut candidates);
            }
        }
        self.purge_existing_candidates(candidates, seen).await
    }

    /// Purges `slice=meta` and all cached slice segments belonging to `keyspace`,
    /// checking both the in-memory metadata index and the persisted manifest.
    pub async fn purge_slices(
        &self,
        keyspace: &CacheResourceKeyspace,
    ) -> Result<Vec<CachePurgeEntry>> {
        let ns = keyspace.namespace();
        let manifest_key = keyspace.slice_key(SliceSlot::Manifest).combined();
        let base_get = keyspace.plain_representation_key("GET");
        let base_primary = base_get.primary_key_str().unwrap_or_default();
        let base_rest = base_primary.strip_prefix(ns).unwrap_or(base_primary);
        let mut seen = AHashSet::new();
        self.purge_manifest_group(
            ns,
            &manifest_key,
            base_primary,
            base_rest,
            &mut seen,
        )
        .await
    }

    /// Executes full worker-local cascade invalidation for `spec` (`GET`/`HEAD`
    /// expanded across `spec.variants`, worker-local `meta_index` exact matches
    /// when `spec.scope == AllIndexedVariants`, `slice=meta`, and all cached
    /// `Cache Slice` segments).
    pub async fn purge_resource(
        &self,
        spec: &ResourcePurgeSpec,
    ) -> Result<Vec<CachePurgeEntry>> {
        let ns = spec.keyspace.namespace();
        let target = spec.keyspace.target().as_str();
        let mut candidates = Vec::new();
        for prefix_keys in spec.variants.expand_prefixes() {
            for method in ["GET", "HEAD"] {
                let key = spec.keyspace.key_for(CacheSlot::Representation {
                    method,
                    prefix_keys: &prefix_keys,
                });
                candidates.push(CachePurgeEntry {
                    key: key.combined(),
                    namespace: ns.to_string(),
                });
            }
        }
        if spec.scope == HeaderMatchScope::AllIndexedVariants {
            for (combined, _) in
                self.meta_index.find_by_exact_target(ns, None, target)
            {
                candidates.push(CachePurgeEntry {
                    key: combined,
                    namespace: ns.to_string(),
                });
            }
        }
        let mut seen = AHashSet::with_capacity(candidates.len());
        let mut purged = self
            .purge_existing_candidates(candidates, &mut seen)
            .await?;

        let primary_manifest =
            spec.keyspace.slice_key(SliceSlot::Manifest).combined();
        let base_get = spec.keyspace.plain_representation_key("GET");
        let base_primary = base_get.primary_key_str().unwrap_or_default();
        let base_rest = base_primary.strip_prefix(ns).unwrap_or(base_primary);
        purged.extend(
            self.purge_manifest_group(
                ns,
                &primary_manifest,
                base_primary,
                base_rest,
                &mut seen,
            )
            .await?,
        );

        if spec.scope == HeaderMatchScope::AllIndexedVariants {
            for (extra_manifest, extra_rest) in
                self.meta_index.find_slice_manifests_by_target(ns, target)
            {
                if extra_manifest == primary_manifest {
                    continue;
                }
                let extra_base = format!("{ns}{extra_rest}");
                purged.extend(
                    self.purge_manifest_group(
                        ns,
                        &extra_manifest,
                        &extra_base,
                        &extra_rest,
                        &mut seen,
                    )
                    .await?,
                );
            }
        }
        Ok(purged)
    }

    async fn build_miss_handler(
        &self,
        key: &CacheKey,
        meta: &CacheMeta,
    ) -> pingora::Result<ObjectMissHandler> {
        let content_length = parse_content_length(meta);
        let hash = key.combined();
        let (meta0, meta1) = meta.serialize()?;
        let meta_len = meta0.len().saturating_add(meta1.len());
        let binary_meta: BinaryMeta = (meta0.into(), meta1.into());
        let namespace = key.user_tag().as_bytes().to_vec();
        let discarded =
            self.cache.max_cacheable_bytes().is_some_and(|max_bytes| {
                meta_len > max_bytes
                    || content_length.is_some_and(|cl| {
                        (meta_len as u64).saturating_add(cl) > max_bytes as u64
                    })
            });

        let (writer, streaming_checked) = if !discarded
            && let Some(cl) = content_length
            && should_spill_payload(
                self.cache.max_hot_body_bytes(),
                meta_len,
                cl,
            ) {
            let writer = self
                .cache
                .begin_streaming_put(
                    &hash,
                    &namespace,
                    binary_meta.clone(),
                    Some(cl),
                )
                .await?;
            (writer, true)
        } else {
            (None, false)
        };

        // Size the body buffer from Content-Length when there is one, capped
        // at the largest object worth caching: the header is the origin's
        // word, not a reason to reserve gigabytes up front. Skip preallocation
        // when streaming directly to disk or when already discarded.
        let capacity = if discarded || writer.is_some() {
            0
        } else {
            content_length
                .and_then(|cl| usize::try_from(cl).ok())
                .unwrap_or(5 * 1024)
                .min(MAX_OBJECT_CACHE_SIZE)
        };
        Ok(ObjectMissHandler {
            meta: binary_meta,
            key: hash,
            primary_key: key.primary_key_str().unwrap_or_default().to_string(),
            namespace,
            tags: parse_cache_tags(meta),
            meta_index: Some(self.meta_index.clone()),
            cache: self.cache.clone(),
            body: BytesMut::with_capacity(capacity),
            body_bytes: 0,
            content_length,
            streaming_checked,
            writer,
            discarded,
        })
    }
}

impl CachePhaseObserver for HttpCache {
    #[inline]
    fn on_cache_phase(&self, phase: CachePhase) {
        self.record_phase(phase);
    }
}

#[async_trait]
impl Storage for HttpCache {
    async fn lookup(
        &'static self,
        key: &CacheKey,
        _trace: &SpanHandle,
    ) -> pingora::Result<Option<(CacheMeta, HitHandler)>> {
        let namespace_str = key.user_tag();
        let namespace = namespace_str.as_bytes();
        let hash = key.combined();
        if let Some((binary_meta, body)) =
            self.cache.lookup_hit(&hash, namespace).await?
        {
            let meta = CacheMeta::deserialize(&binary_meta.0, &binary_meta.1)?;
            if !self.meta_index.contains(namespace_str, &hash) {
                let primary = key.primary_key_str().unwrap_or_default();
                self.meta_index.upsert(
                    namespace_str,
                    primary,
                    &hash,
                    parse_cache_tags(&meta),
                );
            }
            let hit_handler: HitHandler = match body {
                HitBody::Memory(body) => {
                    let size = body.len();
                    Box::new(CompleteHit {
                        body,
                        done: false,
                        range_start: 0,
                        range_end: size,
                    })
                },
                HitBody::Disk {
                    path,
                    body_offset,
                    body_len,
                    file,
                } => Box::new(DiskHit::from_file(
                    path,
                    file,
                    body_offset,
                    body_len,
                )),
            };
            Ok(Some((meta, hit_handler)))
        } else {
            Ok(None)
        }
    }

    async fn get_miss_handler(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> pingora::Result<MissHandler> {
        Ok(Box::new(self.build_miss_handler(key, meta).await?))
    }

    async fn purge(
        &'static self,
        target: PurgeTarget<'_>,
        _type: PurgeType,
        _trace: &SpanHandle,
    ) -> pingora::Result<PurgeOutcome> {
        // This usually purges the primary key because, without a lookup,
        // the variance key is usually empty.
        let key = target.key();
        let hash = key.combined();
        let namespace = key.user_tag();
        // The namespace rides in user_tag, which a CompactCacheKey keeps, so
        // the purge reaches the same partition the entry was written to.
        let cache_removed =
            match self.cache.remove(&hash, namespace.as_bytes()).await {
                Ok(result) => result.is_some(),
                Err(_) => false,
            };
        self.meta_index.remove(namespace, &hash);
        // These storages have no per-entry identity beyond the key itself,
        // so an active purge has no CacheEntryId to report.
        Ok(if cache_removed {
            PurgeOutcome::Purged(None)
        } else {
            PurgeOutcome::NotFound
        })
    }

    async fn update_meta(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> pingora::Result<bool> {
        let namespace_str = key.user_tag();
        let namespace = namespace_str.as_bytes();
        let hash = key.combined();
        let (meta0, meta1) = meta.serialize()?;
        if self
            .cache
            .update_meta(&hash, namespace, (meta0.into(), meta1.into()))
            .await?
        {
            self.meta_index.upsert(
                namespace_str,
                key.primary_key_str().unwrap_or_default(),
                &hash,
                parse_cache_tags(meta),
            );
            Ok(true)
        } else {
            Err(Error::Invalid {
                message: "no meta found".to_string(),
            }
            .into())
        }
    }

    fn support_streaming_partial_write(&self) -> bool {
        false
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PAGE_SIZE;
    use crate::tiny::{CacheMode, TinyUfoCache};
    use bytes::Bytes;
    use pingora::cache::storage::{HandleHit, HandleMiss, MissFinishType};
    use pretty_assertions::assert_eq;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn test_object_miss_handler_discards_oversized_early() {
        use pingora::cache::key::CacheHashKey;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct RecordingStorage {
            max_bytes: usize,
            put_calls: AtomicUsize,
        }

        #[async_trait]
        impl HttpCacheStorage for RecordingStorage {
            async fn get(
                &self,
                _key: &str,
                _namespace: &[u8],
            ) -> Result<Option<CacheObject>> {
                Ok(None)
            }

            async fn put(
                &self,
                _key: &str,
                _namespace: &[u8],
                _data: CacheObject,
            ) -> Result<()> {
                self.put_calls.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }

            fn max_cacheable_bytes(&self) -> Option<usize> {
                Some(self.max_bytes)
            }
        }

        let now = SystemTime::now();
        let storage = Arc::new(RecordingStorage {
            max_bytes: 1024,
            put_calls: AtomicUsize::new(0),
        });
        let http_cache = HttpCache::new(None, storage.clone(), 1024);

        // 1. Known Content-Length exceeding max_cacheable_bytes discards upfront
        //    with zero buffer preallocation, ignores chunks, and skips put/index.
        let key_cl = CacheKey::new("ns", "/oversized-cl");
        let mut resp_cl =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        resp_cl.insert_header("content-length", "2048").unwrap();
        let meta_cl =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp_cl);
        let mut miss_cl = http_cache
            .build_miss_handler(&key_cl, &meta_cl)
            .await
            .unwrap();
        assert_eq!(true, miss_cl.discarded);
        assert_eq!(0, miss_cl.body.capacity());
        miss_cl
            .write_body(Bytes::from(vec![7u8; 512]), false)
            .await
            .unwrap();
        miss_cl
            .write_body(Bytes::from(vec![7u8; 1536]), true)
            .await
            .unwrap();
        assert_eq!(0, miss_cl.body.capacity());
        assert_eq!(true, miss_cl.body.is_empty());
        match Box::new(miss_cl).finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(0, storage.put_calls.load(Ordering::Relaxed));
        assert_eq!(
            false,
            http_cache.meta_index.contains("ns", &key_cl.combined())
        );

        // 2. Streaming without Content-Length buffers below the limit, then drops
        //    its BytesMut buffer as soon as incoming chunk pushes total over limit.
        let key_stream = CacheKey::new("ns", "/oversized-stream");
        let resp_stream =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        let meta_stream = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            resp_stream,
        );
        let mut miss_stream = http_cache
            .build_miss_handler(&key_stream, &meta_stream)
            .await
            .unwrap();
        assert_eq!(false, miss_stream.discarded);
        miss_stream
            .write_body(Bytes::from(vec![1u8; 500]), false)
            .await
            .unwrap();
        assert_eq!(false, miss_stream.discarded);
        assert_eq!(500, miss_stream.body.len());
        assert_eq!(true, miss_stream.body.capacity() >= 500);

        // Next chunk pushes `meta_len + accumulated > 1024`: buffer is dropped.
        miss_stream
            .write_body(Bytes::from(vec![2u8; 600]), false)
            .await
            .unwrap();
        assert_eq!(true, miss_stream.discarded);
        assert_eq!(0, miss_stream.body.capacity());
        assert_eq!(true, miss_stream.body.is_empty());

        // Subsequent chunks are ignored without buffering or growing `BytesMut`.
        miss_stream
            .write_body(Bytes::from(vec![3u8; 4096]), true)
            .await
            .unwrap();
        assert_eq!(0, miss_stream.body.capacity());
        assert_eq!(true, miss_stream.body.is_empty());

        match Box::new(miss_stream).finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(0, storage.put_calls.load(Ordering::Relaxed));
        assert_eq!(
            false,
            http_cache.meta_index.contains("ns", &key_stream.combined())
        );

        // 3. Large TinyUfoCache (>256 MiB) discards >256 MiB Content-Length via
        //    `HttpCache::get_miss_handler` with zero body allocation.
        let large_mem = Arc::new(TinyUfoCache::new(CacheMode::Normal, 100_000));
        let large_http: &'static HttpCache = Box::leak(Box::new(
            HttpCache::new(None, large_mem.clone(), 4096 * 100_000),
        ));
        let u16_cap_bytes = usize::from(u16::MAX).saturating_mul(PAGE_SIZE);
        let key_256 = CacheKey::new("ns", "/over-256m-cl");
        let mut resp_256 =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        resp_256
            .insert_header(
                "content-length",
                (u16_cap_bytes as u64 + 1).to_string(),
            )
            .unwrap();
        let meta_256 =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp_256);
        let span = pingora::cache::trace::Span::inactive().handle();
        let mut handle = large_http
            .get_miss_handler(&key_256, &meta_256, &span)
            .await
            .unwrap();
        handle
            .write_body(Bytes::from(vec![9u8; 64 * 1024]), true)
            .await
            .unwrap();
        match handle.finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(
            true,
            large_mem
                .get(&key_256.combined(), b"ns")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            false,
            large_http.meta_index.contains("ns", &key_256.combined())
        );

        // 4. Mid-sized TinyUFO (~80 MiB = 20_000 pages) discards a 45 MiB miss
        //    early (never storing a phantom meta_index entry or returning Created(>0)).
        let mid_mem = Arc::new(TinyUfoCache::new(CacheMode::Normal, 20_000));
        let mid_http: &'static HttpCache = Box::leak(Box::new(HttpCache::new(
            None,
            mid_mem.clone(),
            4096 * 20_000,
        )));
        let key_45m = CacheKey::new("ns", "/over-40m-mid");
        let mut resp_45m =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        resp_45m
            .insert_header("content-length", (45 * 1024 * 1024).to_string())
            .unwrap();
        let meta_45m =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp_45m);
        let mut h_45m = mid_http
            .get_miss_handler(&key_45m, &meta_45m, &span)
            .await
            .unwrap();
        h_45m
            .write_body(Bytes::from(vec![3u8; 64 * 1024]), true)
            .await
            .unwrap();
        match h_45m.finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(
            false,
            mid_http.meta_index.contains("ns", &key_45m.combined())
        );

        // 5. Oversized meta_len (> max_bytes) discards upfront even without Content-Length.
        let tiny_storage = Arc::new(RecordingStorage {
            max_bytes: 16,
            put_calls: AtomicUsize::new(0),
        });
        let tiny_http = HttpCache::new(None, tiny_storage.clone(), 16);
        let key_big_meta = CacheKey::new("ns", "/oversized-meta");
        let mut resp_big_meta =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        resp_big_meta
            .insert_header("x-big", "a".repeat(128))
            .unwrap();
        let meta_big = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            resp_big_meta,
        );
        let (m0, m1) = meta_big.serialize().unwrap();
        assert_eq!(true, m0.len().saturating_add(m1.len()) > 16);
        let miss_big_meta = tiny_http
            .build_miss_handler(&key_big_meta, &meta_big)
            .await
            .unwrap();
        assert_eq!(true, miss_big_meta.discarded);
        assert_eq!(0, miss_big_meta.body.capacity());
        match Box::new(miss_big_meta).finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(0, tiny_storage.put_calls.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_http_cache_update_meta() {
        let storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 100));
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(None, storage, 4096 * 100)));
        let key = CacheKey::new("ns", "/update-meta");
        let span = pingora::cache::trace::Span::inactive().handle();

        let now = SystemTime::now();
        let mut h1 = pingora::http::ResponseHeader::build(200, None).unwrap();
        h1.insert_header("etag", "\"v1\"").unwrap();
        let m1 = CacheMeta::new(now + Duration::from_secs(10), now, 0, 0, h1);

        // Missing entry returns Err("no meta found").
        let err = http_cache
            .update_meta(&key, &m1, &span)
            .await
            .expect_err("missing key should error");
        assert!(err.to_string().contains("no meta found"), "{err}");

        // Seed via get_miss_handler.
        let mut miss =
            http_cache.get_miss_handler(&key, &m1, &span).await.unwrap();
        miss.write_body(Bytes::from_static(b"cached-payload"), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();

        // Update meta via Storage::update_meta and verify lookup preserves body.
        let mut h2 = pingora::http::ResponseHeader::build(200, None).unwrap();
        h2.insert_header("etag", "\"v2\"").unwrap();
        let m2 = CacheMeta::new(now + Duration::from_secs(120), now, 0, 0, h2);
        assert_eq!(
            true,
            http_cache.update_meta(&key, &m2, &span).await.unwrap()
        );

        let (looked_meta, mut hit) =
            http_cache.lookup(&key, &span).await.unwrap().unwrap();
        assert_eq!(
            Some(b"\"v2\"".as_slice()),
            looked_meta.headers().get("etag").map(|v| v.as_bytes())
        );
        let body = hit.read_body().await.unwrap().unwrap();
        assert_eq!(b"cached-payload", body.as_ref());
        assert_eq!(true, hit.read_body().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_http_cache_purge_by_prefix_and_tags() {
        let storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 200));
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(None, storage, 4096 * 200)));
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        let seed = async |primary: &str, ns: &str, tag_header: Option<&str>| {
            let key = CacheKey::new(primary, ns);
            let mut resp =
                pingora::http::ResponseHeader::build(200, None).unwrap();
            if let Some(tag) = tag_header {
                resp.insert_header("cache-tag", tag).unwrap();
            }
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"payload"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            key
        };

        let k_blog_1 =
            seed("nsGET:a.com/blog/1", "ns", Some("news, home")).await;
        let k_blog_gz =
            seed("nsgzip:GET:a.com/blog/2", "ns", Some("news")).await;
        let k_other_host = seed("nsGET:b.com/blog/1", "ns", Some("news")).await;
        let k_other_path =
            seed("nsGET:a.com/static/app.js", "ns", Some("assets")).await;
        let k_other_ns =
            seed("otherGET:a.com/blog/1", "other", Some("news")).await;

        // Prefix purge isolates both namespace and host.
        let purged = http_cache
            .purge_by_prefix("ns", "a.com/blog/")
            .await
            .unwrap();
        assert_eq!(2, purged.len());
        assert!(http_cache.lookup(&k_blog_1, &span).await.unwrap().is_none());
        assert!(
            http_cache
                .lookup(&k_blog_gz, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            http_cache
                .lookup(&k_other_host, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            http_cache
                .lookup(&k_other_path, &span)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            http_cache
                .lookup(&k_other_ns, &span)
                .await
                .unwrap()
                .is_some()
        );

        // Update meta refreshes tags in the index.
        let mut updated_resp =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        updated_resp
            .insert_header("cache-tag", "assets, refreshed")
            .unwrap();
        let updated_meta = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            updated_resp,
        );
        assert!(
            http_cache
                .update_meta(&k_other_path, &updated_meta, &span)
                .await
                .unwrap()
        );

        // Tag purge scoped to namespace "ns" skips "other".
        let tagged = http_cache
            .purge_by_tags(
                Some("ns"),
                &["news".to_string(), "refreshed".to_string()],
            )
            .await
            .unwrap();
        assert_eq!(2, tagged.len());
        assert!(
            http_cache
                .lookup(&k_other_host, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            http_cache
                .lookup(&k_other_path, &span)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            http_cache
                .lookup(&k_other_ns, &span)
                .await
                .unwrap()
                .is_some()
        );

        // Unscoped tag purge clears remaining "other" entry.
        let remaining = http_cache
            .purge_by_tags(None, &["news".to_string()])
            .await
            .unwrap();
        assert_eq!(1, remaining.len());
        assert!(
            http_cache
                .lookup(&k_other_ns, &span)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_purge_prefix_evicted_slices_and_tag_purge_manifest() {
        use crate::file::FileCache;
        use tempfile::TempDir;

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();

        let seed_slice = async |http_cache: &'static HttpCache,
                                ks: &CacheResourceKeyspace,
                                idx: u32,
                                slice_size: u64,
                                tag: Option<&str>| {
            let slot = SliceSlot::aligned_segment(slice_size, idx).unwrap();
            let key = ks.slice_key(slot);
            let mut resp =
                pingora::http::ResponseHeader::build(206, None).unwrap();
            if let Some(t) = tag {
                resp.insert_header("cache-tag", t).unwrap();
            }
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"slice-bytes"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            http_cache
                .record_slice_cached(ks, slice_size, idx)
                .await
                .unwrap();
            key
        };

        // 1. Prefix purge expands `slice=meta` even after segment keys are evicted from meta_index.
        let mem_storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 200));
        let mut bounded_cache = HttpCache::new(None, mem_storage, 4096 * 200);
        bounded_cache.meta_index = Arc::new(CacheMetaIndex::with_shard_cap(2));
        let bounded: &'static HttpCache = Box::leak(Box::new(bounded_cache));

        let ks_evicted = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/dir/evicted.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let es0 = seed_slice(bounded, &ks_evicted, 0, 100, Some("evict")).await;
        let es1 = seed_slice(bounded, &ks_evicted, 1, 100, None).await;
        let em = ks_evicted.slice_key(SliceSlot::Manifest).combined();
        // Force meta_index eviction of segment keys while slice=meta stays or vice-versa.
        bounded.meta_index.remove("ns", &es0.combined());
        bounded.meta_index.remove("ns", &es1.combined());

        let prefix_purged =
            bounded.purge_by_prefix("ns", "a.com/dir/").await.unwrap();
        assert_eq!(3, prefix_purged.len());
        assert!(bounded.lookup(&es0, &span).await.unwrap().is_none());
        assert!(bounded.lookup(&es1, &span).await.unwrap().is_none());
        assert!(bounded.cache.get(&em, b"ns").await.unwrap().is_none());

        // Also works when slice=meta itself was evicted from meta_index while a segment stayed.
        let ks_meta_evicted = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/dir/meta-evicted.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let ms0 =
            seed_slice(bounded, &ks_meta_evicted, 0, 100, Some("m-evict"))
                .await;
        let ms1 = seed_slice(bounded, &ks_meta_evicted, 1, 100, None).await;
        let mm = ks_meta_evicted.slice_key(SliceSlot::Manifest).combined();
        bounded.meta_index.remove("ns", &mm);
        bounded.meta_index.remove("ns", &ms1.combined());

        let prefix_purged2 =
            bounded.purge_by_prefix("ns", "a.com/dir/").await.unwrap();
        assert_eq!(3, prefix_purged2.len());
        assert!(bounded.lookup(&ms0, &span).await.unwrap().is_none());
        assert!(bounded.lookup(&ms1, &span).await.unwrap().is_none());
        assert!(bounded.cache.get(&mm, b"ns").await.unwrap().is_none());

        // 2. Warm tag purge clears tagged segments, untagged sibling segments, and slice=meta.
        let ks_warm_tag = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/warm-tagged.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let wt0 =
            seed_slice(bounded, &ks_warm_tag, 0, 100, Some("t-warm")).await;
        let wt1 = seed_slice(bounded, &ks_warm_tag, 1, 100, None).await;
        let wm = ks_warm_tag.slice_key(SliceSlot::Manifest).combined();
        assert!(
            bounded
                .inspect_slice_manifest(&ks_warm_tag)
                .await
                .unwrap()
                .len()
                == 1
        );

        let warm_purged = bounded
            .purge_by_tags(Some("ns"), &["t-warm".to_string()])
            .await
            .unwrap();
        assert_eq!(3, warm_purged.len());
        assert!(bounded.lookup(&wt0, &span).await.unwrap().is_none());
        assert!(bounded.lookup(&wt1, &span).await.unwrap().is_none());
        assert!(bounded.cache.get(&wm, b"ns").await.unwrap().is_none());
        assert!(
            bounded
                .inspect_slice_manifest(&ks_warm_tag)
                .await
                .unwrap()
                .is_empty()
        );

        // 3. Cold disk restart: empty meta_index tag purge removes segments AND slice=meta.
        let dir = TempDir::new().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();
        let disk_1 = Box::leak(Box::new(HttpCache::new(
            Some(dir_str.clone()),
            Arc::new(FileCache::new(&dir_str).unwrap()),
            0,
        )));
        let ks_cold = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/cold-tagged.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let ct0 = seed_slice(disk_1, &ks_cold, 0, 100, Some("t-cold")).await;
        let ct1 = seed_slice(disk_1, &ks_cold, 1, 100, None).await;
        let cm = ks_cold.slice_key(SliceSlot::Manifest).combined();

        let disk_2 = Box::leak(Box::new(HttpCache::new(
            Some(dir_str.clone()),
            Arc::new(FileCache::new(&dir_str).unwrap()),
            0,
        )));
        assert_eq!(0, disk_2.meta_index_len());
        let cold_purged = disk_2
            .purge_by_tags(Some("ns"), &["t-cold".to_string()])
            .await
            .unwrap();
        assert_eq!(3, cold_purged.len());
        assert!(
            disk_2
                .cache
                .get(&ct0.combined(), b"ns")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            disk_2
                .cache
                .get(&ct1.combined(), b"ns")
                .await
                .unwrap()
                .is_none()
        );
        assert!(disk_2.cache.get(&cm, b"ns").await.unwrap().is_none());
        assert!(
            disk_2
                .inspect_slice_manifest(&ks_cold)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_purge_slices_memory_and_cold_disk() {
        use crate::file::FileCache;
        use tempfile::TempDir;

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let seed_slice = async |http_cache: &'static HttpCache,
                                ks: &CacheResourceKeyspace,
                                idx: u32,
                                slice_size: u64| {
            let slot = SliceSlot::aligned_segment(slice_size, idx).unwrap();
            let key = ks.slice_key(slot);
            let resp = pingora::http::ResponseHeader::build(206, None).unwrap();
            let meta =
                CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
            let mut miss = http_cache
                .get_miss_handler(&key, &meta, &span)
                .await
                .unwrap();
            miss.write_body(Bytes::from_static(b"slice-bytes"), true)
                .await
                .unwrap();
            miss.finish().await.unwrap();
            http_cache
                .record_slice_cached(ks, slice_size, idx)
                .await
                .unwrap();
            key
        };

        // Memory cache: prefix purge + linked exact purge remove slices & manifest.
        let mem_storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 200));
        let mem_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(None, mem_storage, 4096 * 200)));
        let ks_a = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/assets/big.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let ks_b = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/assets/other.bin",
            None,
            None,
            vec![],
            vec![],
        );
        let s0 = seed_slice(mem_cache, &ks_a, 0, 100).await;
        let s1 = seed_slice(mem_cache, &ks_a, 1, 100).await;
        let sb = seed_slice(mem_cache, &ks_b, 0, 100).await;

        let purged = mem_cache.purge_slices(&ks_a).await.unwrap();
        assert_eq!(3, purged.len());
        assert!(mem_cache.lookup(&s0, &span).await.unwrap().is_none());
        assert!(mem_cache.lookup(&s1, &span).await.unwrap().is_none());
        assert!(mem_cache.lookup(&sb, &span).await.unwrap().is_some());

        // Cold disk restart: fresh HttpCache (empty meta_index) still purges via slice=meta.
        let dir = TempDir::new().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();
        let disk_storage_1 = Arc::new(FileCache::new(&dir_str).unwrap());
        let disk_cache_1: &'static HttpCache = Box::leak(Box::new(
            HttpCache::new(Some(dir_str.clone()), disk_storage_1, 0),
        ));
        let ds0 = seed_slice(disk_cache_1, &ks_a, 0, 100).await;
        let ds1 = seed_slice(disk_cache_1, &ks_a, 1, 100).await;

        let disk_storage_2 = Arc::new(FileCache::new(&dir_str).unwrap());
        let disk_cache_2: &'static HttpCache = Box::leak(Box::new(
            HttpCache::new(Some(dir_str), disk_storage_2, 0),
        ));
        let base_a = ks_a
            .plain_representation_key("GET")
            .primary_key_str()
            .unwrap()
            .to_string();
        // Fresh instance has empty meta_index, yet purge_slices clears both slices.
        assert!(
            disk_cache_2
                .meta_index
                .find_slices_by_base("ns", &base_a)
                .is_empty()
        );
        let cold_purged = disk_cache_2.purge_slices(&ks_a).await.unwrap();
        assert_eq!(3, cold_purged.len());
        assert!(disk_cache_2.lookup(&ds0, &span).await.unwrap().is_none());
        assert!(disk_cache_2.lookup(&ds1, &span).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_slice_base_matching_tags_and_hit_edge_cases() {
        let mut tags = Vec::new();
        push_cache_tag_tokens(" alpha , beta\t\nalpha  , , gamma ", &mut tags);
        assert_eq!(vec!["alpha", "beta", "gamma"], tags);

        let not_a_hit = 42u32;
        assert_eq!(false, is_hit_read_to_the_end(&not_a_hit));

        let mem_storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 32));
        let http_cache = HttpCache::new(None, mem_storage, 4096 * 32);
        assert_eq!(4096 * 32, http_cache.max_size());
        assert_eq!(true, http_cache.stats().is_none());
        assert_eq!(
            true,
            http_cache.purge_namespace("ns").await.unwrap().is_none()
        );
        assert_eq!(
            true,
            http_cache
                .purge_by_tags(None, &[])
                .await
                .unwrap()
                .is_empty()
        );

        let mut empty_hit = CompleteHit {
            body: Bytes::new(),
            done: false,
            range_start: 0,
            range_end: 0,
        };
        assert_eq!(true, HandleHit::can_seek(&empty_hit));
        assert_eq!(true, HandleHit::seek(&mut empty_hit, 0, None).is_err());
        let first_piece = empty_hit.read_body().await.unwrap();
        assert_eq!(Some(Bytes::new()), first_piece);
        assert_eq!(true, is_hit_read_to_the_end(&empty_hit));
        assert_eq!(None, empty_hit.read_body().await.unwrap());

        let mut missing_disk =
            DiskHit::new(PathBuf::from("/no/such/pingap/cache/object"), 0, 16);
        assert_eq!(true, HandleHit::can_seek(&missing_disk));
        assert_eq!(true, HandleHit::seek(&mut missing_disk, 16, None).is_err());
        assert_eq!(true, missing_disk.read_body().await.is_err());
    }

    #[tokio::test]
    async fn test_http_cache_phase_counts_inspect_variants_slice_and_clear_all()
    {
        use pingora::cache::{CacheKey, CacheMeta, Storage};
        use pingora::http::ResponseHeader;

        let storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 64));
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(None, storage, 4096 * 64)));

        // Phase counter tracking & ignored internal phases.
        http_cache.record_phase(CachePhase::Hit);
        http_cache.record_phase(CachePhase::Hit);
        http_cache.record_phase(CachePhase::Miss);
        http_cache.record_phase(CachePhase::Stale);
        http_cache.record_phase(CachePhase::StaleUpdating);
        http_cache.record_phase(CachePhase::Revalidated);
        http_cache.record_phase(CachePhase::RevalidatedNoCache(
            NoCacheReason::NeverEnabled,
        ));
        http_cache.record_phase(CachePhase::Expired);
        http_cache.record_phase(CachePhase::Bypass);
        http_cache.record_phase(CachePhase::Disabled(
            NoCacheReason::CacheLockTimeout,
        ));
        http_cache
            .record_phase(CachePhase::Disabled(NoCacheReason::NeverEnabled));
        http_cache.record_phase(CachePhase::Uninit);
        http_cache.record_phase(CachePhase::CacheKey);

        assert_eq!(
            CachePhaseCounts {
                hits: 2,
                misses: 1,
                stales: 2,
                revalidated: 2,
                expired: 1,
                bypasses: 2,
            },
            http_cache.phase_counts()
        );

        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let primary = "nsGET:a.com/asset.json";
        let key = CacheKey::new(primary, "ns");
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("cache-tag", "tag-a, tag-b").unwrap();
        resp.insert_header("x-custom", "yes").unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);
        let mut miss =
            Storage::get_miss_handler(http_cache, &key, &meta, &span)
                .await
                .unwrap();
        miss.write_body(Bytes::from_static(b"json-payload"), true)
            .await
            .unwrap();
        miss.finish().await.unwrap();

        assert_eq!(true, http_cache.meta_index_len() >= 1);
        let asset_ks = CacheResourceKeyspace::from_parts(
            Some("ns"),
            "a.com",
            "/asset.json",
            None,
            None,
            vec![],
            vec![],
        );
        http_cache
            .record_slice_cached(&asset_ks, 1024, 0)
            .await
            .unwrap();
        http_cache
            .record_slice_cached(&asset_ks, 1024, 2)
            .await
            .unwrap();

        // `find_exact_variants` includes the asset entry and excludes `slice=`.
        let variants = http_cache.find_exact_variants(
            "ns",
            Some("GET"),
            "a.com/asset.json",
        );
        assert_eq!(1, variants.len());
        assert_eq!(key.combined(), variants[0].0);

        let inspected = http_cache
            .inspect_entry(&key.combined(), "ns", Some(primary))
            .await
            .unwrap()
            .unwrap();
        assert_eq!("memory", inspected.storage_tier);
        assert_eq!(200, inspected.status);
        assert_eq!(
            vec!["tag-a".to_string(), "tag-b".to_string()],
            inspected.tags
        );
        assert_eq!(12, inspected.body_size);
        assert_eq!("fresh", inspected.freshness);
        assert_eq!(Some(primary.to_string()), inspected.primary);

        let slices =
            http_cache.inspect_slice_manifest(&asset_ks).await.unwrap();
        assert_eq!(1, slices.len());
        assert_eq!(1024, slices[0].slice_size);
        assert_eq!(vec![0, 2], slices[0].cached_indices);

        let inspected_res = http_cache
            .inspect_resource(&asset_ks, "GET", &VariantSpec::plain_only())
            .await
            .unwrap();
        assert_eq!(1, inspected_res.entries.len());
        assert_eq!(
            vec![0, 2],
            inspected_res.slice_manifest.as_ref().unwrap().groups[0]
                .cached_indices
        );

        assert_eq!(
            true,
            http_cache
                .remove_existing(&key.combined(), "ns")
                .await
                .unwrap()
        );
        assert_eq!(
            false,
            http_cache
                .remove_existing(&key.combined(), "ns")
                .await
                .unwrap()
        );

        let _ = http_cache.clear_all().await.unwrap();
        assert_eq!(0, http_cache.meta_index_len());
        assert_eq!(
            true,
            http_cache
                .inspect_slice_manifest(&asset_ks)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_object_miss_handler_discard_removes_stale_cached_entry() {
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 2));
        let http_cache: &'static HttpCache = Box::leak(Box::new(
            HttpCache::new(None, storage.clone(), (2 * PAGE_SIZE) as u64),
        ));

        let key = CacheKey::new("nsGET:example.com/stale-replacement", "ns");
        let resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);

        // 1. Seed a small valid entry and verify it is cached and indexed.
        let mut miss_small = http_cache
            .get_miss_handler(&key, &meta, &span)
            .await
            .unwrap();
        miss_small
            .write_body(Bytes::from_static(b"small-v1"), true)
            .await
            .unwrap();
        miss_small.finish().await.unwrap();
        assert_eq!(
            true,
            http_cache.lookup(&key, &span).await.unwrap().is_some()
        );
        assert_eq!(true, http_cache.meta_index.contains("ns", &key.combined()));

        // 2. Replace with an oversized response without Content-Length that
        //    spills past max_cacheable_bytes during write_body -> stale entry evicted.
        let mut miss_stream_oversized = http_cache
            .get_miss_handler(&key, &meta, &span)
            .await
            .unwrap();
        miss_stream_oversized
            .write_body(Bytes::from(vec![5u8; 3 * PAGE_SIZE]), true)
            .await
            .unwrap();
        match miss_stream_oversized.finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(
            true,
            http_cache.lookup(&key, &span).await.unwrap().is_none()
        );
        assert_eq!(
            false,
            http_cache.meta_index.contains("ns", &key.combined())
        );

        // 3. Re-seed and replace with known oversized Content-Length -> evicted upfront on finish.
        let mut miss_small_again = http_cache
            .get_miss_handler(&key, &meta, &span)
            .await
            .unwrap();
        miss_small_again
            .write_body(Bytes::from_static(b"small-v2"), true)
            .await
            .unwrap();
        miss_small_again.finish().await.unwrap();
        assert_eq!(
            true,
            http_cache.lookup(&key, &span).await.unwrap().is_some()
        );

        let mut big_cl_resp =
            pingora::http::ResponseHeader::build(200, None).unwrap();
        big_cl_resp
            .insert_header("content-length", (4 * PAGE_SIZE).to_string())
            .unwrap();
        let big_cl_meta = CacheMeta::new(
            now + Duration::from_secs(60),
            now,
            0,
            0,
            big_cl_resp,
        );
        let miss_cl_oversized = http_cache
            .get_miss_handler(&key, &big_cl_meta, &span)
            .await
            .unwrap();
        match miss_cl_oversized.finish().await.unwrap() {
            MissFinishType::Created(size) => assert_eq!(0, size),
            _ => panic!("expected MissFinishType::Created(0)"),
        }
        assert_eq!(
            true,
            http_cache.lookup(&key, &span).await.unwrap().is_none()
        );
        assert_eq!(
            false,
            http_cache.meta_index.contains("ns", &key.combined())
        );
    }

    #[tokio::test]
    async fn test_complete_hit_empty_roundtrip_via_http_cache() {
        let storage = Arc::new(TinyUfoCache::new(CacheMode::Normal, 32));
        let http_cache: &'static HttpCache =
            Box::leak(Box::new(HttpCache::new(None, storage, 4096 * 32)));
        let span = pingora::cache::trace::Span::inactive().handle();
        let now = SystemTime::now();
        let key = CacheKey::new("nsGET:example.com/empty", "ns");
        let resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        let meta =
            CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, resp);

        let mut miss = http_cache
            .get_miss_handler(&key, &meta, &span)
            .await
            .unwrap();
        miss.write_body(Bytes::new(), true).await.unwrap();
        miss.finish().await.unwrap();

        let (_meta, mut hit) =
            http_cache.lookup(&key, &span).await.unwrap().unwrap();
        assert_eq!(false, is_hit_read_to_the_end(hit.as_any()));
        assert_eq!(Some(Bytes::new()), hit.read_body().await.unwrap());
        assert_eq!(true, is_hit_read_to_the_end(hit.as_any()));
        assert_eq!(None, hit.read_body().await.unwrap());
    }

    #[tokio::test]
    async fn test_storage_clear_service_tick_modulo_and_expired_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();
        let backend =
            crate::new_cache_backend(&format!("{dir_str}?inactive=10s"))
                .unwrap();

        let task = new_storage_clear_service().unwrap();
        let obj = CacheObject {
            meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
            body: Bytes::from_static(b"payload"),
        };

        let key_expired_0 = "00000000000000000000000000000001";
        let key_fresh = "00000000000000000000000000000002";
        backend
            .cache
            .put(key_expired_0, b"ns", obj.clone())
            .await
            .unwrap();
        backend
            .cache
            .put(key_fresh, b"ns", obj.clone())
            .await
            .unwrap();

        let expired_0_path = dir.path().join("ns").join(key_expired_0);
        let fresh_path = dir.path().join("ns").join(key_fresh);
        let old_time = SystemTime::now() - Duration::from_secs(3600);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&expired_0_path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_accessed(old_time))
            .unwrap();

        // Non-multiple-of-60 ticks skip sweeping.
        assert_eq!(false, task.execute(1).await.unwrap());
        assert_eq!(false, task.execute(59).await.unwrap());
        assert_eq!(true, expired_0_path.exists());
        assert_eq!(true, fresh_path.exists());

        // Count 0 triggers sweep and removes expired file while keeping fresh file.
        assert_eq!(true, task.execute(0).await.unwrap());
        assert_eq!(false, expired_0_path.exists());
        assert_eq!(true, fresh_path.exists());

        // Seed another expired entry and test count 61 (skip) vs 60 (sweep).
        let key_expired_60 = "00000000000000000000000000000003";
        backend.cache.put(key_expired_60, b"ns", obj).await.unwrap();
        let expired_60_path = dir.path().join("ns").join(key_expired_60);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&expired_60_path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_accessed(old_time))
            .unwrap();

        assert_eq!(false, task.execute(61).await.unwrap());
        assert_eq!(true, expired_60_path.exists());

        assert_eq!(true, task.execute(60).await.unwrap());
        assert_eq!(false, expired_60_path.exists());
        assert_eq!(true, fresh_path.exists());
    }
}
