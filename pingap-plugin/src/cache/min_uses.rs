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

use ahash::{AHashMap, RandomState};
use std::hash::{BuildHasher, Hasher};

pub(super) const MIN_USES_SHARDS: usize = 16;
const MIN_USES_SHARD_CAP: usize = 4096;

#[derive(Clone, Copy)]
struct MinUsesEntry {
    count: u32,
    seq: u64,
}

#[derive(Default)]
pub(super) struct MinUsesShardInner {
    entries: AHashMap<u64, MinUsesEntry>,
    next_seq: u64,
}

impl MinUsesShardInner {
    fn evict_oldest_half(&mut self, max_per_shard: usize) {
        let evict_count = (max_per_shard / 2).max(1);
        if self.entries.len() < evict_count {
            return;
        }
        let mut seqs: Vec<u64> =
            self.entries.values().map(|entry| entry.seq).collect();
        if seqs.len() < evict_count {
            return;
        }
        let (_, pivot, _) = seqs.select_nth_unstable(evict_count - 1);
        let cutoff = *pivot;
        self.entries.retain(|_, entry| entry.seq > cutoff);
    }

    pub(super) fn record(&mut self, key: u64, max_per_shard: usize) -> u32 {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.count = entry.count.saturating_add(1);
            entry.seq = seq;
            return entry.count;
        }
        if self.entries.len() >= max_per_shard {
            self.evict_oldest_half(max_per_shard);
        }
        self.entries.insert(key, MinUsesEntry { count: 1, seq });
        1
    }
}

#[repr(align(128))]
#[derive(Default)]
struct MinUsesShard {
    inner: parking_lot::Mutex<MinUsesShardInner>,
}

pub(super) struct MinUsesTracker {
    shards: [MinUsesShard; MIN_USES_SHARDS],
    hasher: RandomState,
    max_per_shard: usize,
}

impl Default for MinUsesTracker {
    fn default() -> Self {
        Self::with_shard_cap(MIN_USES_SHARD_CAP)
    }
}

impl MinUsesTracker {
    pub(super) fn with_shard_cap(max_per_shard: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| MinUsesShard::default()),
            hasher: RandomState::new(),
            max_per_shard: max_per_shard.max(1),
        }
    }

    pub(super) fn hash_key(
        &self,
        namespace: &str,
        host: &str,
        path: &str,
        settled_query: &str,
    ) -> u64 {
        let mut h = self.hasher.build_hasher();
        for part in [namespace, host, path, settled_query] {
            h.write_usize(part.len());
            h.write(part.as_bytes());
        }
        h.finish()
    }

    pub(super) fn increment(
        &self,
        namespace: &str,
        host: &str,
        path: &str,
        settled_query: &str,
    ) -> u32 {
        let key = self.hash_key(namespace, host, path, settled_query);
        let shard = &self.shards[(key as usize) % MIN_USES_SHARDS];
        shard.inner.lock().record(key, self.max_per_shard)
    }
}

#[cfg(test)]
mod tests {
    use super::{MIN_USES_SHARDS, MinUsesShardInner, MinUsesTracker};
    use pretty_assertions::assert_eq;

    #[test]
    fn test_min_uses_shard_inner_record_and_evict_oldest_half() {
        let mut shard = MinUsesShardInner::default();
        assert_eq!(1, shard.record(10, 4));
        assert_eq!(2, shard.record(10, 4));
        assert_eq!(1, shard.record(20, 4));
        assert_eq!(1, shard.record(30, 4));
        // Touch 10 again so 20 and 30 are the oldest two entries.
        assert_eq!(3, shard.record(10, 4));
        assert_eq!(1, shard.record(40, 4));
        assert_eq!(4, shard.entries.len());

        // Inserting a 5th key evicts the oldest half (20 and 30).
        assert_eq!(1, shard.record(50, 4));
        assert_eq!(3, shard.entries.len());
        assert_eq!(false, shard.entries.contains_key(&20));
        assert_eq!(false, shard.entries.contains_key(&30));
        assert_eq!(4, shard.record(10, 4));
        assert_eq!(2, shard.record(40, 4));
        assert_eq!(2, shard.record(50, 4));
    }

    #[test]
    fn test_min_uses_tracker_evicts_oldest_half_at_shard_cap() {
        let tracker = MinUsesTracker::with_shard_cap(4);
        let shard0_keys: Vec<String> = (0..1000)
            .map(|i| format!("/p/{i:04}"))
            .filter(|p| {
                (tracker.hash_key("ns", "a.com", p, "") as usize)
                    .is_multiple_of(MIN_USES_SHARDS)
            })
            .take(5)
            .collect();
        assert_eq!(5, shard0_keys.len());
        for p in &shard0_keys {
            assert_eq!(1, tracker.increment("ns", "a.com", p, ""));
        }
        // Oldest 2 evicted when 5th inserted into cap-4 shard; newer entries retain counts.
        assert_eq!(1, tracker.increment("ns", "a.com", &shard0_keys[0], ""));
        assert_eq!(2, tracker.increment("ns", "a.com", &shard0_keys[4], ""));
    }
}
