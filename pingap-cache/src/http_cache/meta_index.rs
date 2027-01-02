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

use crate::purge::CachePurgeEntry;
use ahash::{AHashMap, AHashSet, RandomState};
use parking_lot::RwLock;
use pingap_core::{CacheResourceKeyspace, PrimaryKeyOffsets, SliceSlot};
use pingora::cache::key::CacheHashKey;

const META_INDEX_SHARDS: usize = 16;
const META_INDEX_SHARD_CAP: usize = 8192;

#[derive(Clone, Debug)]
struct MetaIndexEntry {
    namespace: String,
    primary: String,
    offsets: PrimaryKeyOffsets,
    combined_key: String,
    tags: Vec<String>,
    seq: u64,
}

#[derive(Default)]
struct MetaIndexShardInner {
    entries: AHashMap<String, Vec<MetaIndexEntry>>,
    total: usize,
    next_seq: u64,
}

impl MetaIndexShardInner {
    fn evict_oldest_half(&mut self, max_per_shard: usize) {
        let evict_count = (max_per_shard / 2).max(1);
        if self.total < evict_count {
            return;
        }
        let mut seqs: Vec<u64> = self
            .entries
            .values()
            .flat_map(|list| list.iter().map(|entry| entry.seq))
            .collect();
        if seqs.len() < evict_count {
            return;
        }
        let (_, pivot, _) = seqs.select_nth_unstable(evict_count - 1);
        let cutoff = *pivot;
        let mut kept = 0usize;
        self.entries.retain(|_, list| {
            list.retain(|entry| entry.seq > cutoff);
            kept += list.len();
            !list.is_empty()
        });
        self.total = kept;
    }

    fn upsert(
        &mut self,
        namespace: &str,
        primary: &str,
        combined_key: &str,
        tags: Vec<String>,
        max_per_shard: usize,
    ) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        if let Some(list) = self.entries.get_mut(combined_key)
            && let Some(existing) =
                list.iter_mut().find(|entry| entry.namespace == namespace)
        {
            if !primary.is_empty() {
                existing.primary = primary.to_string();
                existing.offsets = PrimaryKeyOffsets::parse(namespace, primary);
            }
            existing.tags = tags;
            existing.seq = seq;
            return;
        }
        if self.total >= max_per_shard {
            self.evict_oldest_half(max_per_shard);
        }
        self.entries
            .entry(combined_key.to_string())
            .or_default()
            .push(MetaIndexEntry {
                namespace: namespace.to_string(),
                primary: primary.to_string(),
                offsets: PrimaryKeyOffsets::parse(namespace, primary),
                combined_key: combined_key.to_string(),
                tags,
                seq,
            });
        self.total += 1;
    }

    fn remove(&mut self, namespace: &str, combined_key: &str) {
        let Some(list) = self.entries.get_mut(combined_key) else {
            return;
        };
        let before = list.len();
        list.retain(|entry| entry.namespace != namespace);
        let removed = before.saturating_sub(list.len());
        self.total = self.total.saturating_sub(removed);
        if list.is_empty() {
            self.entries.remove(combined_key);
        }
    }

    fn remove_namespace(&mut self, namespace: &str) {
        let mut removed = 0usize;
        self.entries.retain(|_, list| {
            let before = list.len();
            list.retain(|entry| entry.namespace != namespace);
            removed += before.saturating_sub(list.len());
            !list.is_empty()
        });
        self.total = self.total.saturating_sub(removed);
    }
}

#[repr(align(128))]
#[derive(Default)]
struct MetaIndexShard {
    inner: RwLock<MetaIndexShardInner>,
}

/// Bounded 16-shard metadata index mapping cache keys to their primary strings
/// and `Cache-Tag` tokens for prefix and tag purges.
pub(crate) struct CacheMetaIndex {
    shards: [MetaIndexShard; META_INDEX_SHARDS],
    hasher: RandomState,
    max_per_shard: usize,
}

impl Default for CacheMetaIndex {
    fn default() -> Self {
        Self::with_shard_cap(META_INDEX_SHARD_CAP)
    }
}

impl CacheMetaIndex {
    pub(crate) fn with_shard_cap(max_per_shard: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| MetaIndexShard::default()),
            hasher: RandomState::new(),
            max_per_shard: max_per_shard.max(1),
        }
    }

    #[inline]
    pub(super) fn hash_key(&self, key: &str) -> u64 {
        self.hasher.hash_one(key)
    }

    #[inline]
    fn shard(&self, combined_key: &str) -> &MetaIndexShard {
        let idx = (self.hash_key(combined_key) as usize) % META_INDEX_SHARDS;
        &self.shards[idx]
    }

    pub(crate) fn contains(&self, namespace: &str, combined_key: &str) -> bool {
        let guard = self.shard(combined_key).inner.read();
        guard.entries.get(combined_key).is_some_and(|list| {
            list.iter().any(|entry| entry.namespace == namespace)
        })
    }

    pub(crate) fn upsert(
        &self,
        namespace: &str,
        primary: &str,
        combined_key: &str,
        tags: Vec<String>,
    ) {
        let mut guard = self.shard(combined_key).inner.write();
        guard.upsert(
            namespace,
            primary,
            combined_key,
            tags,
            self.max_per_shard,
        );
    }

    pub(crate) fn remove(&self, namespace: &str, combined_key: &str) {
        let mut guard = self.shard(combined_key).inner.write();
        guard.remove(namespace, combined_key);
    }

    pub(crate) fn remove_namespace(&self, namespace: &str) {
        for shard in &self.shards {
            shard.inner.write().remove_namespace(namespace);
        }
    }

    pub(crate) fn find_by_prefix(
        &self,
        namespace: &str,
        host_and_prefix: &str,
    ) -> Vec<CachePurgeEntry> {
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if entry.offsets.matches_prefix(
                        &entry.namespace,
                        &entry.primary,
                        namespace,
                        host_and_prefix,
                    ) {
                        matches.push(CachePurgeEntry {
                            key: entry.combined_key.clone(),
                            namespace: entry.namespace.clone(),
                        });
                    }
                }
            }
        }
        matches
    }

    pub(crate) fn find_by_tags_detailed(
        &self,
        namespace: Option<&str>,
        tags: &[String],
    ) -> Vec<(CachePurgeEntry, Option<String>)> {
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if namespace.is_some_and(|ns| entry.namespace != ns) {
                        continue;
                    }
                    if entry
                        .tags
                        .iter()
                        .any(|t| tags.iter().any(|wanted| wanted == t))
                    {
                        let base_rest = entry
                            .offsets
                            .is_slice()
                            .then(|| {
                                entry
                                    .offsets
                                    .slice_base_rest(&entry.primary)
                                    .map(str::to_string)
                            })
                            .flatten();
                        matches.push((
                            CachePurgeEntry {
                                key: entry.combined_key.clone(),
                                namespace: entry.namespace.clone(),
                            },
                            base_rest,
                        ));
                    }
                }
            }
        }
        matches
    }

    pub(crate) fn get_tags(
        &self,
        namespace: &str,
        combined_key: &str,
    ) -> Option<Vec<String>> {
        let guard = self.shard(combined_key).inner.read();
        guard
            .entries
            .get(combined_key)?
            .iter()
            .find(|entry| entry.namespace == namespace)
            .map(|entry| entry.tags.clone())
    }

    pub(crate) fn find_slice_manifests_by_prefix(
        &self,
        namespace: &str,
        host_and_prefix: &str,
    ) -> Vec<(String, String)> {
        let mut seen = AHashSet::new();
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if !entry.offsets.is_slice()
                        || !entry.offsets.matches_prefix(
                            &entry.namespace,
                            &entry.primary,
                            namespace,
                            host_and_prefix,
                        )
                    {
                        continue;
                    }
                    if let Some(base_rest) =
                        entry.offsets.slice_base_rest(&entry.primary)
                    {
                        let manifest_key =
                            CacheResourceKeyspace::slice_key_from_base_rest(
                                namespace,
                                base_rest,
                                SliceSlot::Manifest,
                            )
                            .combined();
                        if seen.insert(manifest_key.clone()) {
                            matches.push((manifest_key, base_rest.to_string()));
                        }
                    }
                }
            }
        }
        matches
    }

    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.inner.read().total)
            .sum()
    }

    pub(crate) fn clear_all(&self) {
        for shard in &self.shards {
            let mut guard = shard.inner.write();
            guard.entries.clear();
            guard.total = 0;
        }
    }

    pub(crate) fn get_primary(
        &self,
        namespace: &str,
        combined_key: &str,
    ) -> Option<String> {
        let guard = self.shard(combined_key).inner.read();
        guard
            .entries
            .get(combined_key)?
            .iter()
            .find(|entry| entry.namespace == namespace)
            .filter(|entry| !entry.primary.is_empty())
            .map(|entry| entry.primary.clone())
    }

    pub(crate) fn find_by_exact_target(
        &self,
        namespace: &str,
        method_filter: Option<&str>,
        host_and_path_query: &str,
    ) -> Vec<(String, String)> {
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if entry.offsets.matches_exact_representation(
                        &entry.namespace,
                        &entry.primary,
                        namespace,
                        method_filter,
                        host_and_path_query,
                    ) {
                        matches.push((
                            entry.combined_key.clone(),
                            entry.primary.clone(),
                        ));
                    }
                }
            }
        }
        matches
    }

    pub(crate) fn find_slices_by_base(
        &self,
        namespace: &str,
        base_primary: &str,
    ) -> Vec<CachePurgeEntry> {
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if entry.offsets.is_slice_of_base(
                        &entry.namespace,
                        &entry.primary,
                        namespace,
                        base_primary,
                    ) {
                        matches.push(CachePurgeEntry {
                            key: entry.combined_key.clone(),
                            namespace: entry.namespace.clone(),
                        });
                    }
                }
            }
        }
        matches
    }

    pub(crate) fn find_slice_manifests_by_target(
        &self,
        namespace: &str,
        target: &str,
    ) -> Vec<(String, String)> {
        let mut matches = Vec::new();
        for shard in &self.shards {
            let guard = shard.inner.read();
            for list in guard.entries.values() {
                for entry in list {
                    if entry.namespace == namespace
                        && entry.offsets.is_slice_manifest()
                        && entry.offsets.target(&entry.primary) == Some(target)
                        && let Some(base_rest) =
                            entry.offsets.slice_base_rest(&entry.primary)
                    {
                        matches.push((
                            entry.combined_key.clone(),
                            base_rest.to_string(),
                        ));
                    }
                }
            }
        }
        matches
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_cache_meta_index_prefix_and_bounded_eviction() {
        let index = CacheMetaIndex::with_shard_cap(4);
        // Pick keys that land on the same shard to verify half-eviction deterministically.
        let shard0_keys: Vec<String> = (0..1000)
            .map(|i| format!("k-{i:04}"))
            .filter(|k| {
                (index.hash_key(k.as_str()) as usize)
                    .is_multiple_of(META_INDEX_SHARDS)
            })
            .take(5)
            .collect();
        assert_eq!(5, shard0_keys.len());
        for (i, k) in shard0_keys.iter().enumerate() {
            index.upsert(
                "ns",
                &format!("nsGET:a.com/p/{i}"),
                k,
                vec![format!("tag-{i}")],
            );
        }
        // Oldest 2 (k[0], k[1]) were evicted when inserting k[4]; newer ones remain.
        assert!(!index.contains("ns", &shard0_keys[0]));
        assert!(!index.contains("ns", &shard0_keys[1]));
        assert!(index.contains("ns", &shard0_keys[2]));
        assert!(index.contains("ns", &shard0_keys[3]));
        assert!(index.contains("ns", &shard0_keys[4]));

        // Verify PrimaryKeyOffsets stored in index drive prefix & slice-manifest queries.
        index.upsert("ns", "nsUS:GET:[::1]/blog/post", "k-ipv6", Vec::new());
        index.upsert("ns", "nsGET:sub.a.com/blog/post", "k-sub", Vec::new());
        index.upsert(
            "ns",
            "nsGET:a.com/other?next=GET:a.com/blog/post",
            "k-adv",
            Vec::new(),
        );
        let ipv6_hits = index.find_by_prefix("ns", "[::1]/blog/");
        assert_eq!(1, ipv6_hits.len());
        assert_eq!("k-ipv6", ipv6_hits[0].key);
        assert!(index.find_by_prefix("ns", "a.com/blog/").is_empty());

        // Uppercase header/prefix slots before `/` or unclosed `[` still index under real host.
        index.upsert(
            "ns",
            "nsUS:text/html:GET:shop.example.com/a",
            "k-hdr-slash",
            Vec::new(),
        );
        index.upsert(
            "ns",
            "nsMOBILE:[v1:GET:shop.example.com/b",
            "k-hdr-bracket",
            Vec::new(),
        );
        let shop_hits = index.find_by_prefix("ns", "shop.example.com/");
        assert_eq!(2, shop_hits.len());
        assert!(index.find_by_prefix("ns", "text/html").is_empty());
    }
}
