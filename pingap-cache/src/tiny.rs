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

use super::http_cache::{
    BinaryMeta, CacheObject, CacheStorageRuntimeInfo, HttpCacheClearStats,
    HttpCacheStorage,
};
use super::{LOG_TARGET, PAGE_SIZE, Result};
use ahash::RandomState;
use async_trait::async_trait;
use parking_lot::RwLock;
use pingap_core::TinyUfo;
use std::sync::atomic::{AtomicU64, Ordering};
use strum::EnumString;
use tracing::debug;

/// TinyUFO keyed by the hash of the cache key.
///
/// TinyUFO only ever stores `hash_one(key)` - a `String` key is hashed on
/// every call and then dropped - so hashing here first loses nothing and
/// saves the `String` that `&str` -> `&String` used to allocate on every
/// `get`, `put` and `remove`.
///
/// Weights are 4 KB pages (`CacheObject::get_weight`), so the weight limit
/// is also the most entries the cache can ever hold, which is what TinyUFO
/// wants as its size estimate: it sizes its frequency sketch and its index
/// from that number. An estimate in bytes made both hundreds of MB for a
/// cache that could never hold that many entries.
pub(crate) struct MemoryCache {
    ufo: TinyUfo<u64, CacheObject>,
    hasher: RandomState,
    /// The total weight the cache holds.
    limit: usize,
}

/// TinyUFO variant. `normal` (also `default`) is the lock-free index,
/// `compact` trades some speed for a smaller footprint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, EnumString)]
#[strum(ascii_case_insensitive)]
pub enum CacheMode {
    #[default]
    #[strum(serialize = "normal", serialize = "default")]
    Normal,
    Compact,
}

/// Objects the memory caches of this process gave up to make room.
static EVICTIONS: AtomicU64 = AtomicU64::new(0);

/// How many objects the memory cache has evicted since the process
/// started: what TinyUFO took out to stay within the cache's size. A
/// number that keeps growing says the cache is smaller than what is asked
/// of it.
///
/// How many objects it holds, and how large they are, is not known:
/// TinyUFO does not say, and a count kept next to it would drift with
/// every object that replaces one of the same key.
pub fn memory_cache_evictions() -> u64 {
    EVICTIONS.load(Ordering::Relaxed)
}

impl MemoryCache {
    pub(crate) fn new(mode: CacheMode, total_weight_limit: usize) -> Self {
        // TinyUFO's sketch is sized from a `1/items` error bound; zero items
        // makes that infinite.
        let limit = total_weight_limit.max(1);
        let ufo = match mode {
            CacheMode::Compact => TinyUfo::new_compact(limit, limit),
            CacheMode::Normal => TinyUfo::new(limit, limit),
        };
        Self {
            ufo,
            hasher: RandomState::new(),
            limit,
        }
    }

    #[inline]
    fn hash(&self, key: &str) -> u64 {
        self.hasher.hash_one(key)
    }

    pub(crate) fn get(&self, key: &str) -> Option<CacheObject> {
        self.ufo.get(&self.hash(key))
    }

    /// Stores `data`, unless it exceeds the cache's weight or byte ceiling.
    ///
    /// TinyUFO makes room for what it is given by evicting, and for an
    /// object over the limit that is everything: one large response - 40 MB
    /// and more weigh the maximum, 256 MB - emptied a cache of that size or
    /// less, and was then alone in it over budget. Such an object is not
    /// cached in memory.
    ///
    /// Because TinyUFO tracks weight as a `u16` (capped at `u16::MAX` 4 KiB
    /// pages, ~256 MiB), a cache configured larger than 256 MiB would otherwise
    /// admit objects >256 MiB while charging only `u16::MAX` pages. Enforce
    /// the raw byte cap (`limit * PAGE_SIZE` capped at `u16::MAX * PAGE_SIZE`)
    /// alongside the weight check.
    pub(crate) fn put(&self, key: &str, data: CacheObject, weight: u16) {
        let payload_len = data
            .body
            .len()
            .saturating_add(data.meta.0.len())
            .saturating_add(data.meta.1.len());
        let max_bytes = self
            .limit
            .saturating_mul(PAGE_SIZE)
            .min(usize::from(u16::MAX).saturating_mul(PAGE_SIZE));
        if weight as usize > self.limit || payload_len > max_bytes {
            self.ufo.remove(&self.hash(key));
            debug!(
                target: LOG_TARGET,
                key,
                weight,
                payload_len,
                limit = self.limit,
                max_bytes,
                "object is larger than the memory cache, not stored"
            );
            return;
        }
        let evicted = self.ufo.put(self.hash(key), data, weight);
        if !evicted.is_empty() {
            EVICTIONS.fetch_add(evicted.len() as u64, Ordering::Relaxed);
        }
    }

    pub(crate) fn remove(&self, key: &str) -> Option<CacheObject> {
        self.ufo.remove(&self.hash(key))
    }
}

/// The in-memory backend: a `MemoryCache` behind `HttpCacheStorage`.
pub struct TinyUfoCache {
    mode: CacheMode,
    cache: RwLock<MemoryCache>,
}

impl TinyUfoCache {
    /// `total_weight_limit` is in 4 KB pages.
    pub fn new(mode: CacheMode, total_weight_limit: usize) -> Self {
        Self {
            mode,
            cache: RwLock::new(MemoryCache::new(mode, total_weight_limit)),
        }
    }
}

#[async_trait]
impl HttpCacheStorage for TinyUfoCache {
    async fn get(
        &self,
        key: &str,
        namespace: &[u8],
    ) -> Result<Option<CacheObject>> {
        debug!(
            target: LOG_TARGET,
            key, namespace, "getting cache entry from TinyUfo storage"
        );
        let obj = self.cache.read().get(key);
        Ok(obj)
    }

    async fn put(
        &self,
        key: &str,
        namespace: &[u8],
        data: CacheObject,
    ) -> Result<()> {
        let weight = data.get_weight();
        debug!(
            target: LOG_TARGET,
            key,
            namespace,
            weight,
            "storing cache entry in TinyUfo storage"
        );
        self.cache.read().put(key, data, weight);
        Ok(())
    }

    async fn remove(
        &self,
        key: &str,
        namespace: &[u8],
    ) -> Result<Option<CacheObject>> {
        debug!(
            target: LOG_TARGET,
            key, namespace, "removing cache entry from TinyUfo storage"
        );
        let obj = self.cache.read().remove(key);
        Ok(obj)
    }

    fn retire(&self) {
        *self.cache.write() = MemoryCache::new(CacheMode::Normal, 1);
    }

    fn runtime_info(&self) -> CacheStorageRuntimeInfo {
        let max_size_bytes =
            (self.cache.read().limit.saturating_mul(PAGE_SIZE)) as u64;
        CacheStorageRuntimeInfo {
            kind: "memory",
            mode: Some(match self.mode {
                CacheMode::Normal => "normal",
                CacheMode::Compact => "compact",
            }),
            max_size_bytes,
            max_object_bytes: self.max_cacheable_bytes(),
            evictions: Some(memory_cache_evictions()),
            ..Default::default()
        }
    }

    async fn inspect_entry(
        &self,
        key: &str,
        _namespace: &[u8],
    ) -> Result<Option<(BinaryMeta, usize, &'static str)>> {
        let obj = self.cache.read().get(key);
        Ok(obj.map(|o| (o.meta, o.body.len(), "memory")))
    }

    async fn remove_existing(
        &self,
        key: &str,
        _namespace: &[u8],
    ) -> Result<bool> {
        Ok(self.cache.read().remove(key).is_some())
    }

    async fn clear_all(&self) -> Result<HttpCacheClearStats> {
        let mut guard = self.cache.write();
        let limit = guard.limit;
        *guard = MemoryCache::new(self.mode, limit);
        Ok(HttpCacheClearStats {
            success: 1,
            fail: 0,
            description: "reset memory cache backend".to_string(),
        })
    }

    fn max_cacheable_bytes(&self) -> Option<usize> {
        let limit = self.cache.read().limit;
        let byte_cap = if limit < usize::from(u16::MAX) {
            limit
                .saturating_mul(PAGE_SIZE)
                .min(crate::http_cache::MAX_OBJECT_CACHE_SIZE - 1)
        } else {
            usize::from(u16::MAX).saturating_mul(PAGE_SIZE)
        };
        Some(byte_cap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use pretty_assertions::assert_eq;
    use std::str::FromStr;

    #[test]
    fn test_cache_mode() {
        for (value, compact) in [
            ("normal", false),
            ("default", false),
            ("Normal", false),
            ("compact", true),
            ("Compact", true),
        ] {
            let mode = CacheMode::from_str(value).expect(value);
            assert_eq!(compact, matches!(mode, CacheMode::Compact), "{value}");
        }
        assert_eq!(true, CacheMode::from_str("tiny").is_err());
    }

    #[tokio::test]
    async fn test_tiny_ufo_cache() {
        for mode in [CacheMode::Normal, CacheMode::Compact] {
            let cache = TinyUfoCache::new(mode, 10);
            let key = "key";
            let obj = CacheObject {
                meta: (
                    Bytes::from_static(b"Hello"),
                    Bytes::from_static(b"World"),
                ),
                body: Bytes::from_static(b"Hello World!"),
            };
            let result = cache.get(key, b"").await.unwrap();
            assert_eq!(true, result.is_none());
            cache.put(key, b"", obj.clone()).await.unwrap();
            let result = cache.get(key, b"").await.unwrap().unwrap();
            assert_eq!(obj, result);

            cache.remove(key, b"").await.unwrap().unwrap();
            let result = cache.get(key, b"").await.unwrap();
            assert_eq!(true, result.is_none());

            // `update_meta` returns Ok(false) on a miss, and updates metadata
            // in place while keeping the body intact on a hit.
            assert_eq!(
                false,
                cache
                    .update_meta(
                        key,
                        b"",
                        (
                            Bytes::from_static(b"NewMeta0"),
                            Bytes::from_static(b"NewMeta1"),
                        ),
                    )
                    .await
                    .unwrap()
            );
            cache.put(key, b"", obj.clone()).await.unwrap();
            assert_eq!(
                true,
                cache
                    .update_meta(
                        key,
                        b"",
                        (
                            Bytes::from_static(b"NewMeta0"),
                            Bytes::from_static(b"NewMeta1"),
                        ),
                    )
                    .await
                    .unwrap()
            );
            let updated = cache.get(key, b"").await.unwrap().unwrap();
            assert_eq!(
                (
                    Bytes::from_static(b"NewMeta0"),
                    Bytes::from_static(b"NewMeta1"),
                ),
                updated.meta
            );
            assert_eq!(obj.body, updated.body);

            let (lookup_meta, lookup_body) =
                cache.lookup_hit(key, b"").await.unwrap().unwrap();
            assert_eq!(updated.meta, lookup_meta);
            assert_eq!(
                crate::http_cache::HitBody::Memory(obj.body.clone()),
                lookup_body
            );
        }
    }

    /// A zero weight limit must not blow up TinyUFO's sketch sizing.
    /// Regression: an object that weighs more than the cache holds was
    /// handed to TinyUFO, which made room for it by evicting everything
    /// else.
    #[test]
    fn test_object_over_the_limit_is_not_stored() {
        let cache = MemoryCache::new(CacheMode::Normal, 100);
        let small = CacheObject {
            body: bytes::Bytes::from_static(b"small"),
            ..Default::default()
        };
        for index in 0..10 {
            cache.put(&format!("small-{index}"), small.clone(), 1);
        }
        let large = CacheObject {
            body: vec![0; 4096 * 101].into(),
            ..Default::default()
        };
        assert_eq!(101, large.get_weight());
        cache.put("large", large.clone(), large.get_weight());
        assert_eq!(true, cache.get("large").is_none());
        for index in 0..10 {
            assert_eq!(
                true,
                cache.get(&format!("small-{index}")).is_some(),
                "small-{index} was evicted"
            );
        }
        // One that fits is stored.
        let fits = CacheObject {
            body: vec![0; 4096 * 100].into(),
            ..Default::default()
        };
        assert_eq!(100, fits.get_weight());
        cache.put("fits", fits, 100);
        assert_eq!(true, cache.get("fits").is_some());
    }

    #[tokio::test]
    async fn test_tiny_ufo_rejects_oversized_raw_payloads() {
        let u16_cap_bytes = usize::from(u16::MAX).saturating_mul(PAGE_SIZE);

        // Cache configured smaller than 256 MiB enforces its byte limit even if
        // `MemoryCache::put` is given a weight <= `limit`, and advertises that
        // limit via `max_cacheable_bytes()`.
        let small_cache = TinyUfoCache::new(CacheMode::Normal, 10);
        assert_eq!(Some(10 * PAGE_SIZE), small_cache.max_cacheable_bytes());
        let fits = CacheObject {
            meta: (Bytes::from_static(b"m"), Bytes::new()),
            body: vec![1u8; 10 * PAGE_SIZE - 1].into(),
        };
        small_cache.put("fits", b"", fits).await.unwrap();
        assert_eq!(true, small_cache.get("fits", b"").await.unwrap().is_some());

        let slightly_over = CacheObject {
            meta: (Bytes::from_static(b"m"), Bytes::new()),
            body: vec![2u8; 10 * PAGE_SIZE].into(),
        };
        small_cache
            .cache
            .read()
            .put("spoofed-weight", slightly_over, 10);
        assert_eq!(
            true,
            small_cache
                .get("spoofed-weight", b"")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(true, small_cache.get("fits", b"").await.unwrap().is_some());

        // Cache configured > 256 MiB (e.g. ~400 MiB = 100_000 pages) caps
        // `max_cacheable_bytes` at `u16::MAX * PAGE_SIZE` and rejects entries
        // whose raw bytes exceed it instead of admitting an undercounted entry.
        let large_cache = TinyUfoCache::new(CacheMode::Normal, 100_000);
        assert_eq!(Some(u16_cap_bytes), large_cache.max_cacheable_bytes());
        let resident = CacheObject {
            body: Bytes::from_static(b"keep-me"),
            ..Default::default()
        };
        large_cache.put("resident", b"", resident).await.unwrap();

        let over_256m = CacheObject {
            meta: (Bytes::from_static(b"m"), Bytes::new()),
            body: vec![0u8; u16_cap_bytes].into(),
        };
        assert_eq!(u16::MAX, over_256m.get_weight());
        large_cache.put("over-256m", b"", over_256m).await.unwrap();
        assert_eq!(
            true,
            large_cache.get("over-256m", b"").await.unwrap().is_none()
        );
        assert_eq!(
            true,
            large_cache.get("resident", b"").await.unwrap().is_some()
        );

        // Cache sized between 40 MiB and 256 MiB (e.g. 20_000 pages ≈ 80 MiB)
        // advertises `MAX_OBJECT_CACHE_SIZE - 1` via `max_cacheable_bytes()`,
        // matching the saturation ceiling in `payload_weight`.
        let mid_cache = TinyUfoCache::new(CacheMode::Normal, 20_000);
        assert_eq!(
            Some(crate::http_cache::MAX_OBJECT_CACHE_SIZE - 1),
            mid_cache.max_cacheable_bytes()
        );
    }

    /// What TinyUFO takes out to stay within the limit is counted.
    #[test]
    fn test_evictions_are_counted() {
        let cache = MemoryCache::new(CacheMode::Normal, 10);
        let object = CacheObject {
            body: bytes::Bytes::from_static(b"object"),
            ..Default::default()
        };
        let before = memory_cache_evictions();
        for index in 0..10 {
            cache.put(&format!("fits-{index}"), object.clone(), 1);
        }
        // The counter is the process's: other tests may add to it, none
        // takes anything off.
        let filled = memory_cache_evictions();
        assert_eq!(true, filled >= before);
        for index in 0..30 {
            cache.put(&format!("more-{index}"), object.clone(), 1);
        }
        // Ten fit, so each of the thirty put one out.
        assert_eq!(true, memory_cache_evictions() >= filled + 30);
    }

    #[test]
    fn test_zero_limit() {
        let _ = TinyUfoCache::new(CacheMode::Normal, 0);
        let _ = TinyUfoCache::new(CacheMode::Compact, 0);
    }

    #[tokio::test]
    async fn test_cache_mode_parse_and_tiny_ufo_remove_retire() {
        use std::str::FromStr;

        assert_eq!(CacheMode::Normal, CacheMode::default());
        assert_eq!(CacheMode::Normal, CacheMode::from_str("normal").unwrap());
        assert_eq!(CacheMode::Normal, CacheMode::from_str("DEFAULT").unwrap());
        assert_eq!(CacheMode::Compact, CacheMode::from_str("Compact").unwrap());
        assert_eq!(true, CacheMode::from_str("invalid").is_err());

        let cache = TinyUfoCache::new(CacheMode::Normal, 16);
        let obj = CacheObject {
            meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
            body: Bytes::from_static(b"data"),
        };
        cache.put("k-del", b"ns", obj.clone()).await.unwrap();
        assert_eq!(true, cache.get("k-del", b"ns").await.unwrap().is_some());

        assert_eq!(true, cache.remove("k-del", b"ns").await.unwrap().is_some());
        assert_eq!(true, cache.remove("k-del", b"ns").await.unwrap().is_none());
        assert_eq!(true, cache.get("k-del", b"ns").await.unwrap().is_none());

        cache.put("k-keep", b"ns", obj).await.unwrap();
        assert_eq!(true, cache.get("k-keep", b"ns").await.unwrap().is_some());
        cache.retire();
        assert_eq!(true, cache.get("k-keep", b"ns").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_tiny_ufo_runtime_inspect_remove_existing_and_clear_all() {
        let cache = TinyUfoCache::new(CacheMode::Compact, 8);
        let info = cache.runtime_info();
        assert_eq!("memory", info.kind);
        assert_eq!(Some("compact"), info.mode);
        assert_eq!((8 * PAGE_SIZE) as u64, info.max_size_bytes);
        assert_eq!(true, info.evictions.is_some());

        let obj = CacheObject {
            meta: (Bytes::from_static(b"h0"), Bytes::from_static(b"h1")),
            body: Bytes::from_static(b"hello-world"),
        };
        cache.put("k-1", b"ns", obj.clone()).await.unwrap();
        cache.put("k-2", b"ns", obj.clone()).await.unwrap();

        let (meta, body_len, tier) =
            cache.inspect_entry("k-1", b"ns").await.unwrap().unwrap();
        assert_eq!(obj.meta, meta);
        assert_eq!(obj.body.len(), body_len);
        assert_eq!("memory", tier);
        assert_eq!(
            true,
            cache
                .inspect_entry("missing", b"ns")
                .await
                .unwrap()
                .is_none()
        );

        assert_eq!(
            false,
            cache.remove_existing("missing", b"ns").await.unwrap()
        );
        assert_eq!(true, cache.remove_existing("k-1", b"ns").await.unwrap());
        assert_eq!(false, cache.remove_existing("k-1", b"ns").await.unwrap());

        let stats = cache.clear_all().await.unwrap();
        assert_eq!(0, stats.fail);
        assert_eq!(true, cache.get("k-2", b"ns").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_oversized_replacement_evicts_stale_tiny_ufo_entry() {
        for mode in [CacheMode::Normal, CacheMode::Compact] {
            let mem = MemoryCache::new(mode, 4);
            let small = CacheObject {
                meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
                body: Bytes::from_static(b"small-v1"),
            };
            mem.put("target", small.clone(), small.get_weight());
            mem.put("keep", small.clone(), small.get_weight());
            assert_eq!(Some(small.clone()), mem.get("target"));

            // Weight > limit must evict the stale entry under "target".
            let oversized = CacheObject {
                body: vec![7u8; 5 * PAGE_SIZE].into(),
                ..Default::default()
            };
            mem.put("target", oversized, 5);
            assert_eq!(true, mem.get("target").is_none());
            assert_eq!(Some(small.clone()), mem.get("keep"));

            // Payload bytes > max_bytes (even with spoofed weight <= limit)
            // must also evict the stale entry.
            mem.put("target", small.clone(), small.get_weight());
            assert_eq!(Some(small.clone()), mem.get("target"));
            let too_many_bytes = CacheObject {
                meta: (Bytes::from_static(b"m"), Bytes::new()),
                body: vec![8u8; 4 * PAGE_SIZE].into(),
            };
            mem.put("target", too_many_bytes, 4);
            assert_eq!(true, mem.get("target").is_none());
            assert_eq!(Some(small), mem.get("keep"));
        }

        let cache = TinyUfoCache::new(CacheMode::Normal, 4);
        let initial = CacheObject {
            meta: (Bytes::from_static(b"m0"), Bytes::from_static(b"m1")),
            body: Bytes::from_static(b"initial"),
        };
        cache.put("k", b"ns", initial.clone()).await.unwrap();
        assert_eq!(Some(initial), cache.get("k", b"ns").await.unwrap());
        let replacement = CacheObject {
            body: vec![9u8; 5 * PAGE_SIZE].into(),
            ..Default::default()
        };
        cache.put("k", b"ns", replacement).await.unwrap();
        assert_eq!(true, cache.get("k", b"ns").await.unwrap().is_none());
    }
}
