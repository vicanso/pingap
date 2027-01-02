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

//! Bounded heavy-hitter Top-N traffic analytics across Pingap's four time
//! windows (`15m`, `1h`, `24h`, `7d`).

use ahash::{AHashMap, RandomState};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::mem::size_of;
use std::sync::LazyLock;

use crate::traffic::{
    EMPTY_EPOCH, SHARDS, TIER_BUCKETS, TIER_COUNT, TIER_INTERVALS,
    TrafficSnapshot, TrafficWindow, current_shard, normalize_host, tier_epoch,
    window_bounds,
};

/// Maximum distinct keys retained per Top-N dimension inside each bucket.
pub const MAX_TOP_N_TRACKED: usize = 64;
/// Maximum items returned per Top-N list in [`TrafficSnapshot`].
pub const MAX_TOP_N_ITEMS: usize = 10;
const MAX_PATH_BYTES: usize = 256;
const MAX_KEY_BYTES: usize = 256;
const DIRECT_REFERER: &str = "(direct)";

static KEY_HASHER: LazyLock<RandomState> = LazyLock::new(RandomState::new);

#[inline]
fn hash_key(key: &str) -> u64 {
    KEY_HASHER.hash_one(key)
}

/// Aggregated traffic counters for a single heavy-hitter key (IP, path,
/// user-agent category, referer host, or country).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TopTrafficItem {
    pub key: String,
    pub requests: u64,
    pub errors: u64,
    pub bytes: u64,
}

/// Per-request metadata passed to [`crate::record_traffic_request_with_meta`].
#[derive(Debug, Clone, Default)]
pub struct TrafficRequestMeta<'a> {
    pub host: &'a str,
    pub path: &'a str,
    pub client_ip: &'a str,
    pub user_agent: &'a str,
    pub referer: &'a str,
    pub country: Option<&'a str>,
    pub sent_bytes: u64,
}

/// Sparse serializable Top-N bucket for one dimension in a single time tier.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedTopNBucket {
    pub epoch: u64,
    #[serde(default)]
    pub items: Vec<TopTrafficItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum UaCategory {
    Bot = 0,
    Mobile = 1,
    Browser = 2,
    Cli = 3,
    Other = 4,
}

impl UaCategory {
    pub(crate) const COUNT: usize = 5;
    pub(crate) const ALL: [Self; Self::COUNT] = [
        Self::Bot,
        Self::Mobile,
        Self::Browser,
        Self::Cli,
        Self::Other,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Bot => "Bot",
            Self::Mobile => "Mobile",
            Self::Browser => "Browser",
            Self::Cli => "CLI",
            Self::Other => "Other",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "Bot" => Some(Self::Bot),
            "Mobile" => Some(Self::Mobile),
            "Browser" => Some(Self::Browser),
            "CLI" => Some(Self::Cli),
            "Other" => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct TopStat {
    pub requests: u64,
    pub errors: u64,
    pub bytes: u64,
}

// spellchecker:off
const BOT_TOKENS: &[&[u8]] = &[
    b"bot",
    b"spider",
    b"crawl",
    b"slurp",
    b"bytespider",
    b"gptbot",
    b"claudebot",
    b"bingpreview",
    b"facebookexternalhit",
];
const CLI_TOKENS: &[&[u8]] = &[
    b"curl/",
    b"wget/",
    b"python-",
    b"go-http-client",
    b"postman",
    b"httpie",
];
const MOBILE_TOKENS: &[&[u8]] = &[b"mobile", b"android", b"iphone", b"ipad"];
const BROWSER_TOKENS: &[&[u8]] =
    &[b"mozilla/", b"chrome/", b"safari/", b"firefox/", b"edg/"];
// spellchecker:on

#[inline]
fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let last_start = haystack.len() - needle.len();
    for i in 0..=last_start {
        if haystack[i].to_ascii_lowercase() == first
            && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return true;
        }
    }
    false
}

#[inline]
fn contains_any_ignore_case(haystack: &[u8], needles: &[&[u8]]) -> bool {
    needles
        .iter()
        .any(|needle| contains_ascii_ignore_case(haystack, needle))
}

/// Fast, zero-regex, zero-allocation ASCII case-insensitive User-Agent
/// category classifier.
pub(crate) fn classify_user_agent(ua: &str) -> UaCategory {
    let trimmed = ua.trim();
    if trimmed.is_empty() {
        return UaCategory::Other;
    }
    let bytes = trimmed.as_bytes();
    if contains_any_ignore_case(bytes, BOT_TOKENS) {
        UaCategory::Bot
    } else if contains_any_ignore_case(bytes, CLI_TOKENS) {
        UaCategory::Cli
    } else if contains_any_ignore_case(bytes, MOBILE_TOKENS) {
        UaCategory::Mobile
    } else if contains_any_ignore_case(bytes, BROWSER_TOKENS) {
        UaCategory::Browser
    } else {
        UaCategory::Other
    }
}

#[inline]
pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Strips `?query`, normalizes empty paths to `/`, and truncates to 256 bytes
/// on a valid UTF-8 character boundary.
pub(crate) fn normalize_path(raw: &str) -> &str {
    let trimmed = raw.trim();
    let without_query =
        trimmed.split_once('?').map_or(trimmed, |(path, _)| path);
    if without_query.is_empty() {
        "/"
    } else {
        truncate_utf8(without_query, MAX_PATH_BYTES)
    }
}

/// Extracts and lowercases the host from a Referer URL (stripping scheme,
/// credentials, port, and path/query/fragment), returning `(direct)` when empty.
pub(crate) fn normalize_referer(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed(DIRECT_REFERER);
    }
    let after_scheme = if let Some((_, rest)) = trimmed.split_once("://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("//") {
        rest
    } else if trimmed.starts_with('/') {
        return Cow::Borrowed(DIRECT_REFERER);
    } else {
        trimmed
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    match normalize_host(host_port) {
        Cow::Borrowed("") => Cow::Borrowed(DIRECT_REFERER),
        Cow::Borrowed(s) => Cow::Borrowed(truncate_utf8(s, MAX_KEY_BYTES)),
        Cow::Owned(mut s) => {
            if s.is_empty() {
                return Cow::Borrowed(DIRECT_REFERER);
            }
            let len = truncate_utf8(&s, MAX_KEY_BYTES).len();
            s.truncate(len);
            Cow::Owned(s)
        },
    }
}

#[inline]
pub(crate) fn normalize_client_ip(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| truncate_utf8(trimmed, MAX_KEY_BYTES))
}

#[inline]
pub(crate) fn normalize_country(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_utf8(s, MAX_KEY_BYTES))
}

#[derive(Clone, Default)]
struct TopNEntry {
    hash: u64,
    key: Box<str>,
    requests: u64,
    errors: u64,
    bytes: u64,
    // Space-Saving priority: tracks min_score + 1 on eviction so a newly
    // admitted heavy hitter survives noise without inflating reported counts.
    score: u64,
}

#[derive(Default)]
struct TopNTable {
    entries: Vec<TopNEntry>,
}

impl TopNTable {
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn merge_entry(
        &mut self,
        hash: u64,
        key: &str,
        requests: u64,
        errors: u64,
        bytes: u64,
        score: u64,
    ) {
        if requests == 0 || key.is_empty() {
            return;
        }
        let mut min_idx = 0usize;
        let mut min_score = u64::MAX;
        let mut min_requests = u64::MAX;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.hash == hash && entry.key.as_ref() == key {
                let found = &mut self.entries[idx];
                found.requests += requests;
                found.errors += errors;
                found.bytes += bytes;
                found.score += score;
                return;
            }
            if entry.score < min_score
                || (entry.score == min_score && entry.requests < min_requests)
            {
                min_score = entry.score;
                min_requests = entry.requests;
                min_idx = idx;
            }
        }
        if self.entries.len() < MAX_TOP_N_TRACKED {
            self.entries.push(TopNEntry {
                hash,
                key: Box::from(key),
                requests,
                errors,
                bytes,
                score,
            });
            return;
        }
        let victim = &mut self.entries[min_idx];
        victim.hash = hash;
        victim.key = Box::from(key);
        victim.requests = requests;
        victim.errors = errors;
        victim.bytes = bytes;
        victim.score = min_score.saturating_add(score);
    }

    fn record_one(&mut self, key: &str, is_error: bool, bytes: u64) {
        self.merge_entry(hash_key(key), key, 1, u64::from(is_error), bytes, 1);
    }

    fn merge_from(&mut self, other: &Self) {
        for entry in &other.entries {
            self.merge_entry(
                entry.hash,
                entry.key.as_ref(),
                entry.requests,
                entry.errors,
                entry.bytes,
                entry.score,
            );
        }
    }

    fn export_items(&self) -> Vec<TopTrafficItem> {
        let mut items: Vec<TopTrafficItem> = self
            .entries
            .iter()
            .filter(|e| e.requests > 0)
            .map(|e| TopTrafficItem {
                key: e.key.to_string(),
                requests: e.requests,
                errors: e.errors,
                bytes: e.bytes,
            })
            .collect();
        items.sort_by(|a, b| {
            b.requests.cmp(&a.requests).then_with(|| a.key.cmp(&b.key))
        });
        items
    }

    fn heap_bytes(&self) -> usize {
        let vec_heap = self.entries.capacity() * size_of::<TopNEntry>();
        let str_heap: usize = self.entries.iter().map(|e| e.key.len()).sum();
        vec_heap + str_heap
    }
}

struct TopNBucket {
    epoch: u64,
    client_ips: TopNTable,
    paths: TopNTable,
    referrers: TopNTable,
    countries: TopNTable,
}

impl Default for TopNBucket {
    fn default() -> Self {
        Self {
            epoch: EMPTY_EPOCH,
            client_ips: TopNTable::default(),
            paths: TopNTable::default(),
            referrers: TopNTable::default(),
            countries: TopNTable::default(),
        }
    }
}

impl TopNBucket {
    fn reset(&mut self, epoch: u64) {
        self.epoch = epoch;
        self.client_ips.clear();
        self.paths.clear();
        self.referrers.clear();
        self.countries.clear();
    }

    fn is_empty(&self) -> bool {
        self.client_ips.is_empty()
            && self.paths.is_empty()
            && self.referrers.is_empty()
            && self.countries.is_empty()
    }

    fn merge(&mut self, delta: &TopNDelta) {
        self.client_ips.merge_from(&delta.client_ips);
        self.paths.merge_from(&delta.paths);
        self.referrers.merge_from(&delta.referrers);
        self.countries.merge_from(&delta.countries);
    }

    fn heap_bytes(&self) -> usize {
        self.client_ips.heap_bytes()
            + self.paths.heap_bytes()
            + self.referrers.heap_bytes()
            + self.countries.heap_bytes()
    }
}

#[derive(Default)]
struct TopNDelta {
    client_ips: TopNTable,
    paths: TopNTable,
    referrers: TopNTable,
    countries: TopNTable,
}

impl TopNDelta {
    fn is_empty(&self) -> bool {
        self.client_ips.is_empty()
            && self.paths.is_empty()
            && self.referrers.is_empty()
            && self.countries.is_empty()
    }

    fn heap_bytes(&self) -> usize {
        self.client_ips.heap_bytes()
            + self.paths.heap_bytes()
            + self.referrers.heap_bytes()
            + self.countries.heap_bytes()
    }
}

struct TopNShard {
    epoch: u64,
    delta: TopNDelta,
}

impl Default for TopNShard {
    fn default() -> Self {
        Self {
            epoch: EMPTY_EPOCH,
            delta: TopNDelta::default(),
        }
    }
}

impl TopNShard {
    fn add(&mut self, req: &TopNRecord<'_>) {
        if let Some(ip) = req.client_ip {
            self.delta
                .client_ips
                .record_one(ip, req.is_error, req.bytes);
        }
        self.delta
            .paths
            .record_one(req.path, req.is_error, req.bytes);
        self.delta.referrers.record_one(
            req.referer.as_ref(),
            req.is_error,
            req.bytes,
        );
        if let Some(country) = req.country {
            self.delta
                .countries
                .record_one(country, req.is_error, req.bytes);
        }
    }

    fn take_delta(&mut self) -> TopNDelta {
        std::mem::take(&mut self.delta)
    }

    fn heap_bytes(&self) -> usize {
        self.delta.heap_bytes()
    }
}

struct TopNRing {
    buckets: Box<[TopNBucket]>,
}

impl TopNRing {
    fn new(len: usize) -> Self {
        Self {
            buckets: (0..len).map(|_| TopNBucket::default()).collect(),
        }
    }

    fn merge(&mut self, epoch: u64, delta: &TopNDelta) {
        let idx = (epoch as usize) % self.buckets.len();
        let slot = &mut self.buckets[idx];
        if slot.epoch == EMPTY_EPOCH || slot.epoch < epoch {
            slot.reset(epoch);
        } else if slot.epoch > epoch {
            return;
        }
        slot.merge(delta);
    }

    fn get_or_init_mut(&mut self, epoch: u64) -> Option<&mut TopNBucket> {
        let idx = (epoch as usize) % self.buckets.len();
        let slot = &mut self.buckets[idx];
        if slot.epoch == EMPTY_EPOCH || slot.epoch < epoch {
            slot.reset(epoch);
        } else if slot.epoch > epoch {
            return None;
        }
        Some(slot)
    }

    fn iter_valid(&self, min_epoch: u64, max_epoch: u64) -> Vec<&TopNBucket> {
        let mut items: Vec<&TopNBucket> = self
            .buckets
            .iter()
            .filter(|b| {
                b.epoch != EMPTY_EPOCH
                    && b.epoch >= min_epoch
                    && b.epoch <= max_epoch
                    && !b.is_empty()
            })
            .collect();
        items.sort_by_key(|b| b.epoch);
        items
    }

    fn heap_bytes(&self) -> usize {
        self.buckets.len() * size_of::<TopNBucket>()
            + self
                .buckets
                .iter()
                .map(TopNBucket::heap_bytes)
                .sum::<usize>()
    }
}

struct TopNTierHistory {
    tiers: [TopNRing; TIER_COUNT],
}

impl TopNTierHistory {
    fn new() -> Self {
        Self {
            tiers: std::array::from_fn(|t| TopNRing::new(TIER_BUCKETS[t])),
        }
    }

    fn merge_epoch10(&mut self, epoch10: u64, delta: &TopNDelta) {
        if delta.is_empty() {
            return;
        }
        for (tier_idx, ring) in self.tiers.iter_mut().enumerate() {
            ring.merge(tier_epoch(epoch10, tier_idx), delta);
        }
    }

    fn heap_bytes(&self) -> usize {
        self.tiers.iter().map(TopNRing::heap_bytes).sum()
    }
}

pub(crate) struct TopNRecord<'a> {
    pub path: &'a str,
    pub client_ip: Option<&'a str>,
    pub referer: Cow<'a, str>,
    pub country: Option<&'a str>,
    pub is_error: bool,
    pub bytes: u64,
}

#[derive(Clone, Copy)]
enum Dimension {
    ClientIp,
    Path,
    Referer,
    Country,
}

impl Dimension {
    fn table(bucket: &TopNBucket, dim: Self) -> &TopNTable {
        match dim {
            Self::ClientIp => &bucket.client_ips,
            Self::Path => &bucket.paths,
            Self::Referer => &bucket.referrers,
            Self::Country => &bucket.countries,
        }
    }

    fn table_mut(bucket: &mut TopNBucket, dim: Self) -> &mut TopNTable {
        match dim {
            Self::ClientIp => &mut bucket.client_ips,
            Self::Path => &mut bucket.paths,
            Self::Referer => &mut bucket.referrers,
            Self::Country => &mut bucket.countries,
        }
    }
}

fn collect_dimension(
    buckets: &[&TopNBucket],
    dim: Dimension,
) -> Vec<TopTrafficItem> {
    let mut totals: AHashMap<&str, (u64, u64, u64)> = AHashMap::new();
    for bucket in buckets {
        for entry in &Dimension::table(bucket, dim).entries {
            let stat = totals.entry(entry.key.as_ref()).or_insert((0, 0, 0));
            stat.0 += entry.requests;
            stat.1 += entry.errors;
            stat.2 += entry.bytes;
        }
    }
    let mut ranked: Vec<(&str, u64, u64, u64)> = totals
        .into_iter()
        .filter(|(_, (requests, _, _))| *requests > 0)
        .map(|(k, (req, err, bytes))| (k, req, err, bytes))
        .collect();
    let cmp = |a: &(&str, u64, u64, u64), b: &(&str, u64, u64, u64)| {
        b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0))
    };
    if ranked.len() > MAX_TOP_N_ITEMS {
        ranked.select_nth_unstable_by(MAX_TOP_N_ITEMS, cmp);
        ranked.truncate(MAX_TOP_N_ITEMS);
    }
    ranked.sort_by(cmp);
    ranked
        .into_iter()
        .map(|(key, requests, errors, bytes)| TopTrafficItem {
            key: key.to_string(),
            requests,
            errors,
            bytes,
        })
        .collect()
}

#[derive(Default)]
pub(crate) struct TopNPersistedExport {
    pub client_ips: [Vec<PersistedTopNBucket>; TIER_COUNT],
    pub paths: [Vec<PersistedTopNBucket>; TIER_COUNT],
    pub referrers: [Vec<PersistedTopNBucket>; TIER_COUNT],
    pub countries: [Vec<PersistedTopNBucket>; TIER_COUNT],
}

fn export_dimension(
    history: &TopNTierHistory,
    now: u64,
    dim: Dimension,
) -> [Vec<PersistedTopNBucket>; TIER_COUNT] {
    std::array::from_fn(|t| {
        let (first, last) =
            window_bounds(now, TIER_INTERVALS[t], TIER_BUCKETS[t]);
        history.tiers[t]
            .iter_valid(first, last)
            .into_iter()
            .filter_map(|bucket| {
                let items = Dimension::table(bucket, dim).export_items();
                (!items.is_empty()).then_some(PersistedTopNBucket {
                    epoch: bucket.epoch,
                    items,
                })
            })
            .collect()
    })
}

fn import_dimension(
    history: &mut TopNTierHistory,
    now: u64,
    tiers: &[Vec<PersistedTopNBucket>; TIER_COUNT],
    dim: Dimension,
) {
    for (t, buckets) in tiers.iter().enumerate() {
        let (first, last) =
            window_bounds(now, TIER_INTERVALS[t], TIER_BUCKETS[t]);
        for persisted in buckets {
            if persisted.epoch < first || persisted.epoch > last + 1 {
                continue;
            }
            let Some(bucket) =
                history.tiers[t].get_or_init_mut(persisted.epoch)
            else {
                continue;
            };
            let table = Dimension::table_mut(bucket, dim);
            for item in &persisted.items {
                let key = truncate_utf8(item.key.trim(), MAX_KEY_BYTES);
                if key.is_empty() || item.requests == 0 {
                    continue;
                }
                table.merge_entry(
                    hash_key(key),
                    key,
                    item.requests,
                    item.errors,
                    item.bytes,
                    item.requests,
                );
            }
        }
    }
}

pub(crate) struct TopNCollector {
    shards: Box<[Mutex<TopNShard>]>,
    history: Mutex<TopNTierHistory>,
}

impl TopNCollector {
    pub(crate) fn new() -> Self {
        Self {
            shards: (0..SHARDS)
                .map(|_| Mutex::new(TopNShard::default()))
                .collect(),
            history: Mutex::new(TopNTierHistory::new()),
        }
    }

    pub(crate) fn record(&self, epoch10: u64, req: &TopNRecord<'_>) {
        let shard_idx = current_shard();
        {
            let mut shard = self.shards[shard_idx].lock();
            if shard.epoch == epoch10 {
                shard.add(req);
                return;
            }
            if shard.epoch == EMPTY_EPOCH {
                shard.epoch = epoch10;
                shard.add(req);
                return;
            }
        }
        // Always lock `history` before `shards[i]` to prevent lock inversion
        // with `fold()`.
        let mut history = self.history.lock();
        let mut shard = self.shards[shard_idx].lock();
        let prev = shard.epoch;
        if prev != epoch10 {
            if prev != EMPTY_EPOCH && !shard.delta.is_empty() {
                let delta = shard.take_delta();
                history.merge_epoch10(prev, &delta);
            }
            shard.epoch = epoch10;
        }
        shard.add(req);
    }

    pub(crate) fn fold(&self) {
        let mut history = self.history.lock();
        for shard_lock in self.shards.iter() {
            let mut shard = shard_lock.lock();
            let epoch10 = shard.epoch;
            if epoch10 == EMPTY_EPOCH || shard.delta.is_empty() {
                continue;
            }
            let delta = shard.take_delta();
            history.merge_epoch10(epoch10, &delta);
        }
    }

    pub(crate) fn fill_snapshot(
        &self,
        now: u64,
        window: TrafficWindow,
        snapshot: &mut TrafficSnapshot,
    ) {
        self.fold();
        let (first, last) =
            window_bounds(now, window.interval(), window.buckets());
        let history = self.history.lock();
        let buckets =
            history.tiers[window.tier_index()].iter_valid(first, last);
        snapshot.top_client_ips =
            collect_dimension(&buckets, Dimension::ClientIp);
        snapshot.top_paths = collect_dimension(&buckets, Dimension::Path);
        // spellchecker:off
        snapshot.top_referers = collect_dimension(&buckets, Dimension::Referer);
        // spellchecker:on
        snapshot.top_countries =
            collect_dimension(&buckets, Dimension::Country);
    }

    pub(crate) fn export(&self, now: u64) -> TopNPersistedExport {
        self.fold();
        let history = self.history.lock();
        TopNPersistedExport {
            client_ips: export_dimension(&history, now, Dimension::ClientIp),
            paths: export_dimension(&history, now, Dimension::Path),
            referrers: export_dimension(&history, now, Dimension::Referer),
            countries: export_dimension(&history, now, Dimension::Country),
        }
    }

    pub(crate) fn import(
        &self,
        now: u64,
        client_ips: &[Vec<PersistedTopNBucket>; TIER_COUNT],
        paths: &[Vec<PersistedTopNBucket>; TIER_COUNT],
        referrers: &[Vec<PersistedTopNBucket>; TIER_COUNT],
        countries: &[Vec<PersistedTopNBucket>; TIER_COUNT],
    ) {
        let mut history = self.history.lock();
        import_dimension(&mut history, now, client_ips, Dimension::ClientIp);
        import_dimension(&mut history, now, paths, Dimension::Path);
        import_dimension(&mut history, now, referrers, Dimension::Referer);
        import_dimension(&mut history, now, countries, Dimension::Country);
    }

    pub(crate) fn memory_bytes(&self) -> usize {
        let shards_heap = self.shards.len() * size_of::<Mutex<TopNShard>>()
            + self
                .shards
                .iter()
                .map(|s| s.lock().heap_bytes())
                .sum::<usize>();
        let history_heap = self.history.lock().heap_bytes();
        size_of::<Self>() + shards_heap + history_heap
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_normalize_path_query_empty_and_utf8_truncation() {
        assert_eq!("/", normalize_path(""));
        assert_eq!("/", normalize_path("   "));
        assert_eq!("/", normalize_path("?foo=bar&baz=1"));
        assert_eq!("/api/v1/users", normalize_path("/api/v1/users?page=2"));
        assert_eq!("/assets/logo.png", normalize_path(" /assets/logo.png "));

        let ascii_long = format!("/{}", "a".repeat(300));
        let truncated_ascii = normalize_path(&ascii_long);
        assert_eq!(MAX_PATH_BYTES, truncated_ascii.len());

        // 3-byte CJK characters (`中`) starting after `/` (1 byte):
        // max <= 256 => 1 + 85 * 3 = 256 bytes exact.
        let cjk = format!("/{}?q=1", "中".repeat(120));
        let truncated_cjk = normalize_path(&cjk);
        assert_eq!(256, truncated_cjk.len());
        assert_eq!(true, std::str::from_utf8(truncated_cjk.as_bytes()).is_ok());

        // 4-byte emoji characters (`🚀`) starting after `/a` (2 bytes):
        // 2 + 63 * 4 = 254 bytes (258 > 256, so stops at 254 without splitting).
        let emoji = format!("/a{}", "🚀".repeat(80));
        let truncated_emoji = normalize_path(&emoji);
        assert_eq!(254, truncated_emoji.len());
        assert_eq!(
            true,
            std::str::from_utf8(truncated_emoji.as_bytes()).is_ok()
        );
    }

    #[test]
    fn test_normalize_referer_host_extraction() {
        assert_eq!("(direct)", normalize_referer("").as_ref());
        assert_eq!("(direct)", normalize_referer("   ").as_ref());
        assert_eq!("(direct)", normalize_referer("https://").as_ref());
        assert_eq!("(direct)", normalize_referer("/relative/path").as_ref());
        assert_eq!(
            "www.google.com",
            normalize_referer("https://www.google.com/search?q=pingap")
                .as_ref()
        );
        assert_eq!(
            "example.com",
            normalize_referer("http://Example.COM:8080/dashboard#top").as_ref()
        );
        assert_eq!(
            "cdn.example.org",
            normalize_referer("//CDN.Example.ORG/app.js").as_ref()
        );
        assert_eq!(
            "portal.example.net",
            normalize_referer("https://user:pass@Portal.Example.Net:8443/in")
                .as_ref()
        );
        assert_eq!(
            "[2001:db8::1]",
            normalize_referer("http://[2001:DB8::1]:8080/path").as_ref()
        );
    }

    #[test]
    fn test_classify_user_agent() {
        // spellchecker:off
        assert_eq!(UaCategory::Other, classify_user_agent(""));
        assert_eq!(UaCategory::Other, classify_user_agent("CustomClient/1.0"));
        assert_eq!(
            UaCategory::Bot,
            classify_user_agent(
                "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
            )
        );
        assert_eq!(
            UaCategory::Bot,
            classify_user_agent(
                "Mozilla/5.0 (Linux; Android 6.0.1) AppleWebKit/537.36 Mobile Safari/537.36 (compatible; Bytespider)"
            )
        );
        assert_eq!(UaCategory::Bot, classify_user_agent("GPTBot/1.0"));
        assert_eq!(UaCategory::Bot, classify_user_agent("ClaudeBot/1.0"));
        assert_eq!(UaCategory::Bot, classify_user_agent("Baiduspider/2.0"));
        assert_eq!(UaCategory::Bot, classify_user_agent("Yahoo! Slurp"));
        assert_eq!(UaCategory::Bot, classify_user_agent("BingPreview/1.0b"));
        assert_eq!(
            UaCategory::Bot,
            classify_user_agent("facebookexternalhit/1.1")
        );
        assert_eq!(UaCategory::Bot, classify_user_agent("MyCrawler/1.0"));

        assert_eq!(UaCategory::Cli, classify_user_agent("curl/8.4.0"));
        assert_eq!(UaCategory::Cli, classify_user_agent("Wget/1.21.4"));
        assert_eq!(
            UaCategory::Cli,
            classify_user_agent("python-requests/2.31.0")
        );
        assert_eq!(UaCategory::Cli, classify_user_agent("Go-http-client/2.0"));
        assert_eq!(
            UaCategory::Cli,
            classify_user_agent("PostmanRuntime/7.36.0")
        );
        assert_eq!(UaCategory::Cli, classify_user_agent("HTTPie/3.2.2"));

        assert_eq!(
            UaCategory::Mobile,
            classify_user_agent(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1"
            )
        );
        assert_eq!(
            UaCategory::Mobile,
            classify_user_agent(
                "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1"
            )
        );
        assert_eq!(
            UaCategory::Mobile,
            classify_user_agent(
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/120.0.0.0"
            )
        );

        assert_eq!(
            UaCategory::Browser,
            classify_user_agent(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
            )
        );
        assert_eq!(
            UaCategory::Browser,
            classify_user_agent(
                "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
            )
        );
        assert_eq!(
            UaCategory::Browser,
            classify_user_agent(
                "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0"
            )
        );
        // spellchecker:on
    }

    #[test]
    fn test_top_n_table_bounded_capacity_and_eviction() {
        let mut table = TopNTable::default();
        // Fill 64 slots with cold keys (1 request each), then bring in a hot key
        // interleaved with more cold keys to verify Space-Saving admission and
        // exact counts.
        for i in 0..64 {
            let key = format!("cold-{i:03}");
            table.record_one(&key, false, 100);
        }
        assert_eq!(MAX_TOP_N_TRACKED, table.entries.len());

        for round in 0..25 {
            table.record_one("hot-key", round % 5 == 0, 512);
            let noise = format!("noise-{round:03}");
            table.record_one(&noise, false, 64);
        }
        assert_eq!(MAX_TOP_N_TRACKED, table.entries.len());

        let exported = table.export_items();
        assert_eq!("hot-key", exported[0].key);
        assert_eq!(25, exported[0].requests);
        assert_eq!(5, exported[0].errors);
        assert_eq!(25 * 512, exported[0].bytes);
    }

    #[test]
    fn test_normalize_client_ip_and_country() {
        assert_eq!(None, normalize_client_ip(""));
        assert_eq!(None, normalize_client_ip("   \t\n "));
        assert_eq!(Some("192.0.2.10"), normalize_client_ip(" 192.0.2.10 "));
        assert_eq!(Some("2001:db8::1"), normalize_client_ip("2001:db8::1\r\n"));

        let long_ip = "1".repeat(300);
        let truncated_ip = normalize_client_ip(&long_ip).unwrap();
        assert_eq!(MAX_KEY_BYTES, truncated_ip.len());

        // 4-byte emoji prefix (> 256 bytes) truncates on valid UTF-8 boundary.
        let utf8_ip = format!("a{}", "🚀".repeat(80));
        let truncated_utf8_ip = normalize_client_ip(&utf8_ip).unwrap();
        assert_eq!(253, truncated_utf8_ip.len());
        assert_eq!(
            true,
            std::str::from_utf8(truncated_utf8_ip.as_bytes()).is_ok()
        );

        assert_eq!(None, normalize_country(None));
        assert_eq!(None, normalize_country(Some("")));
        assert_eq!(None, normalize_country(Some("  \t ")));
        assert_eq!(Some("US"), normalize_country(Some(" US ")));
        assert_eq!(Some("JP"), normalize_country(Some("JP")));

        let long_country = "中".repeat(120);
        let truncated_country = normalize_country(Some(&long_country)).unwrap();
        assert_eq!(255, truncated_country.len());
        assert_eq!(
            true,
            std::str::from_utf8(truncated_country.as_bytes()).is_ok()
        );
    }

    #[test]
    fn test_top_n_collector_export_import_truncation_and_stale_epochs() {
        let now = 3_600 * 5_000;
        let stale_8d = now - 8 * 86_400;
        let mid_2d = now - 2 * 86_400;
        let future = now + 20_000;

        let make_overfull_items = |tag: &str| {
            let mut items = Vec::with_capacity(MAX_TOP_N_TRACKED + 22);
            // Skipped invalid items (empty key and zero-request count).
            items.push(TopTrafficItem {
                key: "   ".to_string(),
                requests: 500,
                errors: 0,
                bytes: 500,
            });
            items.push(TopTrafficItem {
                key: format!("/{tag}/zero"),
                requests: 0,
                errors: 0,
                bytes: 0,
            });
            // Cold items fill capacity past MAX_TOP_N_TRACKED, followed by
            // heavy hitters that must survive Space-Saving admission.
            for i in 0..(MAX_TOP_N_TRACKED + 16) {
                items.push(TopTrafficItem {
                    key: format!("/{tag}/cold/{i:03}"),
                    requests: 1,
                    errors: 0,
                    bytes: 64,
                });
            }
            items.push(TopTrafficItem {
                key: format!("/{tag}/hot-1"),
                requests: 500,
                errors: 10,
                bytes: 50_000,
            });
            items.push(TopTrafficItem {
                key: format!("/{tag}/hot-2"),
                requests: 250,
                errors: 5,
                bytes: 25_000,
            });
            items
        };

        let make_tiers =
            |dim_tag: &str| -> [Vec<PersistedTopNBucket>; TIER_COUNT] {
                std::array::from_fn(|t| {
                    let interval = TIER_INTERVALS[t];
                    vec![
                        PersistedTopNBucket {
                            epoch: stale_8d / interval,
                            items: vec![TopTrafficItem {
                                key: format!("{dim_tag}-stale-8d-t{t}"),
                                requests: 999,
                                errors: 0,
                                bytes: 999,
                            }],
                        },
                        PersistedTopNBucket {
                            epoch: mid_2d / interval,
                            items: vec![TopTrafficItem {
                                key: format!("{dim_tag}-mid-2d-t{t}"),
                                requests: 88,
                                errors: 1,
                                bytes: 880,
                            }],
                        },
                        PersistedTopNBucket {
                            epoch: future / interval,
                            items: vec![TopTrafficItem {
                                key: format!("{dim_tag}-future-t{t}"),
                                requests: 777,
                                errors: 0,
                                bytes: 777,
                            }],
                        },
                        PersistedTopNBucket {
                            epoch: now / interval,
                            items: make_overfull_items(&format!(
                                "{dim_tag}-t{t}"
                            )),
                        },
                    ]
                })
            };

        let collector = TopNCollector::new();
        let client_ips = make_tiers("ip");
        let paths = make_tiers("path");
        let referrers = make_tiers("ref");
        let countries = make_tiers("country");
        collector.import(now, &client_ips, &paths, &referrers, &countries);

        let exported = collector.export(now);
        // Tiers 0..=2 (15m, 1h, 24h) keep only `now`, dropping 8d, 2d, and future.
        for t in 0..3 {
            assert_eq!(1, exported.paths[t].len(), "tier {t}");
            assert_eq!(now / TIER_INTERVALS[t], exported.paths[t][0].epoch);
            assert_eq!(MAX_TOP_N_TRACKED, exported.paths[t][0].items.len());
            assert_eq!(
                format!("/path-t{t}/hot-1"),
                exported.paths[t][0].items[0].key
            );
            assert_eq!(500, exported.paths[t][0].items[0].requests);
            assert_eq!(
                format!("/path-t{t}/hot-2"),
                exported.paths[t][0].items[1].key
            );
            assert_eq!(250, exported.paths[t][0].items[1].requests);
        }

        // Tier 3 (7d) keeps `mid_2d` and `now`, while dropping >7d (`stale_8d`)
        // and `future`.
        assert_eq!(2, exported.paths[3].len());
        assert_eq!(mid_2d / TIER_INTERVALS[3], exported.paths[3][0].epoch);
        assert_eq!(
            "path-mid-2d-t3",
            exported.paths[3][0].items[0].key.as_str()
        );
        assert_eq!(now / TIER_INTERVALS[3], exported.paths[3][1].epoch);
        assert_eq!(MAX_TOP_N_TRACKED, exported.paths[3][1].items.len());
        assert_eq!("/path-t3/hot-1", exported.paths[3][1].items[0].key);

        // Snapshots match tier windows and cap to MAX_TOP_N_ITEMS.
        let mut snap_15m = TrafficSnapshot::default();
        collector.fill_snapshot(
            now,
            TrafficWindow::FifteenMinutes,
            &mut snap_15m,
        );
        assert_eq!(MAX_TOP_N_ITEMS, snap_15m.top_paths.len());
        assert_eq!("/path-t0/hot-1", snap_15m.top_paths[0].key);
        assert_eq!("/ip-t0/hot-1", snap_15m.top_client_ips[0].key);
        // spellchecker:off
        assert_eq!("/ref-t0/hot-1", snap_15m.top_referers[0].key);
        // spellchecker:on
        assert_eq!("/country-t0/hot-1", snap_15m.top_countries[0].key);

        // Advancing time >7 days causes `export` to prune old epochs across
        // every tier and retain only fresh buckets.
        let after_8d = now + 8 * 86_400;
        collector.record(
            after_8d / crate::traffic::TRAFFIC_INTERVAL,
            &TopNRecord {
                path: "/fresh",
                client_ip: Some("203.0.113.9"),
                referer: Cow::Borrowed("fresh.example.com"),
                country: Some("CA"),
                is_error: false,
                bytes: 128,
            },
        );
        let aged_export = collector.export(after_8d);
        for t in 0..TIER_COUNT {
            assert_eq!(1, aged_export.paths[t].len(), "tier {t}");
            assert_eq!(
                after_8d / TIER_INTERVALS[t],
                aged_export.paths[t][0].epoch
            );
            assert_eq!("/fresh", aged_export.paths[t][0].items[0].key);
        }
    }
}
