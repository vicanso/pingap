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

use super::http_cache::{CacheObject, HttpCacheStorage};
use super::{LOG_TARGET, Result};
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

    /// Stores `data`, unless it weighs more than the whole cache holds.
    ///
    /// TinyUFO makes room for what it is given by evicting, and for an
    /// object over the limit that is everything: one large response - 40 MB
    /// and more weigh the maximum, 256 MB - emptied a cache of that size or
    /// less, and was then alone in it over budget. Such an object is not
    /// cached in memory.
    pub(crate) fn put(&self, key: &str, data: CacheObject, weight: u16) {
        if weight as usize > self.limit {
            debug!(
                target: LOG_TARGET,
                key,
                weight,
                limit = self.limit,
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
    cache: RwLock<MemoryCache>,
}

impl TinyUfoCache {
    /// `total_weight_limit` is in 4 KB pages.
    pub fn new(mode: CacheMode, total_weight_limit: usize) -> Self {
        Self {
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
        cache.put("fits", large, 100);
        assert_eq!(true, cache.get("fits").is_some());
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
}
