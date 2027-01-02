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

use crate::top_n::{PersistedTopNBucket, TopTrafficItem};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// Base bucket interval in seconds (`10s`, matching the `15m` window).
pub const TRAFFIC_INTERVAL: u64 = 10;
/// Maximum active matched hosts tracked individually; idle hosts age out
/// after 7 days, unmatched requests go to `(unmatched)`, overflow goes to `(other)`.
pub const MAX_TRACKED_HOSTS: usize = 64;
/// Reserved key for requests that matched no configured location.
pub const UNMATCHED_KEY: &str = "(unmatched)";
/// Reserved key for matched requests whose host was empty or exceeded the host cap.
pub const OTHER_KEY: &str = "(other)";

pub(crate) const SHARDS: usize = 16;
pub(super) const HOT_SLOTS: usize = 8;
pub(crate) const TIER_COUNT: usize = 4;
pub(crate) const TIER_INTERVALS: [u64; TIER_COUNT] = [10, 60, 600, 3_600];
pub(crate) const TIER_BUCKETS: [usize; TIER_COUNT] = [90, 60, 144, 168];
pub(super) const SEVEN_DAYS_SECS: u64 = 7 * 86_400;
pub(crate) const EMPTY_EPOCH: u64 = u64::MAX;

/// Upper bounds of the latency histogram per bucket, in milliseconds.
/// The trailing slot captures everything above 10_000 ms.
pub(super) const LATENCY_BOUNDS: [u64; 11] =
    [5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000];
pub(super) const HIST_LEN: usize = LATENCY_BOUNDS.len() + 1;

/// Supported time windows for [`crate::traffic_snapshot_for`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficWindow {
    FifteenMinutes,
    OneHour,
    TwentyFourHours,
    SevenDays,
}

impl TrafficWindow {
    pub const ALL: [Self; TIER_COUNT] = [
        Self::FifteenMinutes,
        Self::OneHour,
        Self::TwentyFourHours,
        Self::SevenDays,
    ];

    /// Parses a window query string (`None` or empty defaults to `15m`).
    pub fn parse(raw: Option<&str>) -> Option<Self> {
        match raw.map(str::trim) {
            None | Some("") | Some("15m") => Some(Self::FifteenMinutes),
            Some("1h") => Some(Self::OneHour),
            Some("24h") => Some(Self::TwentyFourHours),
            Some("7d") => Some(Self::SevenDays),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FifteenMinutes => "15m",
            Self::OneHour => "1h",
            Self::TwentyFourHours => "24h",
            Self::SevenDays => "7d",
        }
    }

    pub(crate) const fn tier_index(self) -> usize {
        match self {
            Self::FifteenMinutes => 0,
            Self::OneHour => 1,
            Self::TwentyFourHours => 2,
            Self::SevenDays => 3,
        }
    }

    pub const fn interval(self) -> u64 {
        TIER_INTERVALS[self.tier_index()]
    }

    pub const fn buckets(self) -> usize {
        TIER_BUCKETS[self.tier_index()]
    }
}

/// Normalizes a Host/authority string: strips whitespace, trailing dots,
/// optional `:port`, and lowercases ASCII.
pub(crate) fn normalize_host(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim().trim_end_matches('.');
    let without_port = if trimmed.starts_with('[') {
        match trimmed.find(']') {
            Some(end) => &trimmed[..=end],
            None => trimmed,
        }
    } else if trimmed.bytes().filter(|b| *b == b':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    let clean = without_port.trim_end_matches('.');
    if clean.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(clean.to_ascii_lowercase())
    } else {
        Cow::Borrowed(clean)
    }
}

#[inline]
pub(super) fn is_reserved_host_key(key: &str) -> bool {
    key == UNMATCHED_KEY || key == OTHER_KEY
}

#[inline]
pub(super) fn latency_slot(latency: u64) -> usize {
    LATENCY_BOUNDS
        .iter()
        .position(|bound| latency <= *bound)
        .unwrap_or(LATENCY_BOUNDS.len())
}

#[inline]
pub(super) fn status_class(status: Option<u16>) -> Option<usize> {
    status
        .filter(|code| (200..600).contains(code))
        .map(|code| usize::from(code / 100 - 2))
}

#[inline]
pub(crate) fn tier_epoch(epoch10: u64, tier: usize) -> u64 {
    (epoch10 * TRAFFIC_INTERVAL) / TIER_INTERVALS[tier]
}

#[inline]
pub(crate) fn window_bounds(
    now: u64,
    interval: u64,
    buckets: usize,
) -> (u64, u64) {
    let last = now / interval;
    let first = (last + 1).saturating_sub(buckets as u64);
    (first, last)
}

pub(super) fn average(sum: u64, count: u64) -> u64 {
    sum.checked_div(count).unwrap_or_default()
}

/// Upper bound of the histogram bucket containing `percent`th percentile,
/// capped by `max` (`max` when falling into the unbounded overflow slot).
pub(super) fn percentile(histogram: &[u64], percent: u64, max: u64) -> u64 {
    let total: u64 = histogram.iter().sum();
    if total == 0 {
        return 0;
    }
    let rank = (total * percent).div_ceil(100);
    let mut seen = 0;
    for (index, count) in histogram.iter().enumerate() {
        seen += count;
        if seen >= rank {
            return LATENCY_BOUNDS
                .get(index)
                .map_or(max, |bound| (*bound).min(max));
        }
    }
    max
}

/// Aggregated Layer 4 stream connection and byte counts for one stream listener.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamTrafficSummary {
    pub active_connections: i64,
    pub connections_total: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// Per-host or per-location traffic series over the requested [`TrafficWindow`].
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct EntityTraffic {
    pub requests: Vec<u64>,
    pub status_4xx: Vec<u64>,
    pub status_5xx: Vec<u64>,
    pub rx_bytes: Vec<u64>,
    pub tx_bytes: Vec<u64>,
    pub latency_count: Vec<u64>,
    pub latency_avg: Vec<u64>,
    pub latency_max: Vec<u64>,
}

impl EntityTraffic {
    pub(super) fn push_empty(&mut self) {
        for values in [
            &mut self.requests,
            &mut self.status_4xx,
            &mut self.status_5xx,
            &mut self.rx_bytes,
            &mut self.tx_bytes,
            &mut self.latency_count,
            &mut self.latency_avg,
            &mut self.latency_max,
        ] {
            values.push(0);
        }
    }
}

/// Multi-window traffic analytics snapshot returned by `/api/traffic` and MCP.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub enabled: bool,
    pub window: String,
    pub control_panel: bool,
    pub persistence_enabled: bool,
    pub persisted_path: Option<String>,
    pub memory_bytes: usize,
    pub interval: u64,
    /// Start of each bucket in seconds since the Unix epoch.
    pub time: Vec<u64>,
    pub requests: Vec<u64>,
    pub status_2xx: Vec<u64>,
    pub status_3xx: Vec<u64>,
    pub status_4xx: Vec<u64>,
    pub status_5xx: Vec<u64>,
    pub rx_bytes: Vec<u64>,
    pub tx_bytes: Vec<u64>,
    /// Requests included in latency statistics (excludes WebSocket upgrades).
    pub latency_count: Vec<u64>,
    pub latency_avg: Vec<u64>,
    pub latency_p95: Vec<u64>,
    pub latency_max: Vec<u64>,
    /// Prompt/input LLM tokens recorded in each bucket.
    pub llm_prompt_tokens: Vec<u64>,
    /// Completion/output LLM tokens recorded in each bucket.
    pub llm_completion_tokens: Vec<u64>,
    pub hosts: BTreeMap<String, EntityTraffic>,
    pub locations: BTreeMap<String, EntityTraffic>,
    pub upstreams: BTreeMap<String, UpstreamTraffic>,
    pub streams: BTreeMap<String, StreamTrafficSummary>,
    pub cache_memory_evictions: u64,
    #[serde(default)]
    pub top_client_ips: Vec<TopTrafficItem>,
    #[serde(default)]
    pub top_paths: Vec<TopTrafficItem>,
    #[serde(default)]
    pub top_ua_categories: Vec<TopTrafficItem>,
    // spellchecker:off
    #[serde(default)]
    pub top_referers: Vec<TopTrafficItem>,
    // spellchecker:on
    #[serde(default)]
    pub top_countries: Vec<TopTrafficItem>,
    #[serde(default)]
    pub bot_requests: u64,
    #[serde(default)]
    pub bot_ratio: f64,
}

impl TrafficSnapshot {
    pub(super) fn push_empty(&mut self) {
        for values in [
            &mut self.requests,
            &mut self.status_2xx,
            &mut self.status_3xx,
            &mut self.status_4xx,
            &mut self.status_5xx,
            &mut self.rx_bytes,
            &mut self.tx_bytes,
            &mut self.latency_count,
            &mut self.latency_avg,
            &mut self.latency_p95,
            &mut self.latency_max,
            &mut self.llm_prompt_tokens,
            &mut self.llm_completion_tokens,
        ] {
            values.push(0);
        }
    }
}

/// Per-upstream traffic series over the requested [`TrafficWindow`].
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct UpstreamTraffic {
    pub requests: Vec<u64>,
    pub errors: Vec<u64>,
    pub rx_bytes: Vec<u64>,
    pub tx_bytes: Vec<u64>,
    pub latency_count: Vec<u64>,
    pub latency_avg: Vec<u64>,
    pub latency_max: Vec<u64>,
    pub llm_prompt_tokens: Vec<u64>,
    pub llm_completion_tokens: Vec<u64>,
}

impl UpstreamTraffic {
    pub(super) fn push_empty(&mut self) {
        for values in [
            &mut self.requests,
            &mut self.errors,
            &mut self.rx_bytes,
            &mut self.tx_bytes,
            &mut self.latency_count,
            &mut self.latency_avg,
            &mut self.latency_max,
            &mut self.llm_prompt_tokens,
            &mut self.llm_completion_tokens,
        ] {
            values.push(0);
        }
    }
}

/// Sparse serializable bucket for one global tier.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedGlobalBucket {
    pub epoch: u64,
    pub requests: u64,
    #[serde(default)]
    pub status: [u64; 4],
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub latency_count: u64,
    #[serde(default)]
    pub latency_sum: u64,
    #[serde(default)]
    pub latency_max: u64,
    #[serde(default)]
    pub histogram: [u64; HIST_LEN],
    #[serde(default)]
    pub llm_prompt_tokens: u64,
    #[serde(default)]
    pub llm_completion_tokens: u64,
}

/// Sparse serializable bucket for one host, location, or upstream tier.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedEntityBucket {
    pub epoch: u64,
    pub requests: u64,
    #[serde(default)]
    pub err_a: u64,
    #[serde(default)]
    pub err_b: u64,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub latency_count: u64,
    #[serde(default)]
    pub latency_sum: u64,
    #[serde(default)]
    pub latency_max: u64,
    #[serde(default)]
    pub llm_prompt_tokens: u64,
    #[serde(default)]
    pub llm_completion_tokens: u64,
}

/// Persisted 4-tier state of a single entity.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedEntityState {
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub tiers: [Vec<PersistedEntityBucket>; TIER_COUNT],
}

/// On-disk multi-window traffic snapshot persisted across restarts.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficPersistedState {
    pub version: u32,
    pub saved_at: u64,
    #[serde(default)]
    pub global: [Vec<PersistedGlobalBucket>; TIER_COUNT],
    #[serde(default)]
    pub hosts: BTreeMap<String, PersistedEntityState>,
    #[serde(default)]
    pub locations: BTreeMap<String, PersistedEntityState>,
    #[serde(default)]
    pub upstreams: BTreeMap<String, PersistedEntityState>,
    #[serde(default)]
    pub top_client_ips: [Vec<PersistedTopNBucket>; TIER_COUNT],
    #[serde(default)]
    pub top_paths: [Vec<PersistedTopNBucket>; TIER_COUNT],
    #[serde(default)]
    pub top_ua_categories: [Vec<PersistedTopNBucket>; TIER_COUNT],
    // spellchecker:off
    #[serde(default)]
    pub top_referers: [Vec<PersistedTopNBucket>; TIER_COUNT],
    // spellchecker:on
    #[serde(default)]
    pub top_countries: [Vec<PersistedTopNBucket>; TIER_COUNT],
}
