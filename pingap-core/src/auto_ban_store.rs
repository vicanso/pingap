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

use crate::now_sec;
use ahash::AHashMap;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Maximum number of active IP bans stored simultaneously in memory.
pub const MAX_BANNED_IPS: usize = 4096;

/// Maximum number of `(ip, rule_key)` strike counters tracked in memory.
pub const MAX_STRIKE_IPS: usize = 8192;

/// An active IP ban entry stored by the auto-ban engine or manual operator
/// action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BanEntry {
    /// Canonical IP address string.
    pub ip: String,
    /// Unix timestamp in seconds when the ban started.
    pub banned_at: u64,
    /// Unix timestamp in seconds when the ban expires.
    pub expires_at: u64,
    /// Human-readable reason for the ban.
    pub reason: String,
    /// Source of the ban (for example `"manual"` or an auto-ban rule name).
    pub source: String,
    /// Number of blocked requests or strike hits recorded against this ban.
    pub hits: u32,
}

/// Outcome returned by [`record_ip_strike`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrikeOutcome {
    /// Strike recorded below threshold, or input was invalid/disabled.
    None,
    /// IP already had an active ban; its `hits` counter was incremented.
    AlreadyBanned(BanEntry),
    /// Strike threshold reached while `dry_run` is enabled; no ban was stored.
    DryRunTriggered {
        /// Canonical IP address string.
        ip: String,
        /// Strike count within the current window.
        hits: u32,
        /// Configured rule reason.
        reason: String,
    },
    /// Strike threshold reached and IP was newly added to the ban list.
    NewlyBanned(BanEntry),
}

/// Parameters describing a strike event evaluated by [`record_ip_strike`].
#[derive(Debug, Clone, Copy)]
pub struct StrikeParams<'a> {
    /// Client IP address string.
    pub ip: &'a str,
    /// Rule identifier used to isolate strike counters per rule.
    pub rule_key: &'a str,
    /// Strike counting window length in seconds (clamped to `>= 1`).
    pub window_secs: u64,
    /// Number of strikes within the window required to trigger a ban.
    pub threshold: u32,
    /// Duration of the resulting ban in seconds (clamped to `>= 1`).
    pub ban_duration_secs: u64,
    /// Reason recorded on the resulting ban or dry-run trigger.
    pub reason: &'a str,
    /// Source identifier recorded on the resulting [`BanEntry`].
    pub source: &'a str,
    /// When `true`, returns [`StrikeOutcome::DryRunTriggered`] without
    /// storing a ban.
    pub dry_run: bool,
}

struct StoredBan {
    entry: BanEntry,
    seq: u64,
}

struct StrikeCounter {
    window_start: u64,
    window_secs: u64,
    count: u32,
    seq: u64,
}

#[derive(Default)]
struct AutoBanStore {
    next_seq: u64,
    bans: AHashMap<String, StoredBan>,
    strikes: AHashMap<(String, String), StrikeCounter>,
}

impl AutoBanStore {
    fn next_sequence(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn insert_ban(&mut self, entry: BanEntry, now: u64) -> BanEntry {
        let ip = entry.ip.clone();
        if !self.bans.contains_key(&ip) && self.bans.len() >= MAX_BANNED_IPS {
            self.bans.retain(|_, stored| stored.entry.expires_at > now);
            while self.bans.len() >= MAX_BANNED_IPS {
                let oldest = self
                    .bans
                    .iter()
                    .min_by_key(|(_, stored)| {
                        (stored.entry.banned_at, stored.seq)
                    })
                    .map(|(key, _)| key.clone());
                let Some(evict_key) = oldest else {
                    break;
                };
                self.bans.remove(&evict_key);
            }
        }
        let seq = self.next_sequence();
        self.bans.insert(
            ip,
            StoredBan {
                entry: entry.clone(),
                seq,
            },
        );
        entry
    }

    fn upsert_strike(
        &mut self,
        ip: &str,
        rule_key: &str,
        window_secs: u64,
        now: u64,
    ) -> u32 {
        let key = (ip.to_string(), rule_key.to_string());
        if let Some(counter) = self.strikes.get_mut(&key) {
            if now.saturating_sub(counter.window_start) >= window_secs {
                self.next_seq = self.next_seq.wrapping_add(1);
                counter.window_start = now;
                counter.window_secs = window_secs;
                counter.count = 1;
                counter.seq = self.next_seq;
            } else {
                counter.window_secs = window_secs;
                counter.count = counter.count.saturating_add(1);
            }
            return counter.count;
        }

        if self.strikes.len() >= MAX_STRIKE_IPS {
            self.strikes.retain(|_, counter| {
                now.saturating_sub(counter.window_start) < counter.window_secs
            });
            while self.strikes.len() >= MAX_STRIKE_IPS {
                let oldest = self
                    .strikes
                    .iter()
                    .min_by_key(|(_, c)| (c.window_start, c.seq))
                    .map(|(k, _)| k.clone());
                let Some(evict_key) = oldest else {
                    break;
                };
                self.strikes.remove(&evict_key);
            }
        }

        let seq = self.next_sequence();
        self.strikes.insert(
            key,
            StrikeCounter {
                window_start: now,
                window_secs,
                count: 1,
                seq,
            },
        );
        1
    }
}

static BANNED_COUNT: AtomicUsize = AtomicUsize::new(0);
static AUTO_BAN_STORE: LazyLock<parking_lot::Mutex<AutoBanStore>> =
    LazyLock::new(|| parking_lot::Mutex::new(AutoBanStore::default()));

fn normalize_ip_if_valid(ip: &str) -> String {
    let trimmed = ip.trim();
    if let Ok(addr) = trimmed.parse::<IpAddr>() {
        addr.to_canonical().to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_canonical_ip(ip: &str) -> Option<String> {
    ip.trim()
        .parse::<IpAddr>()
        .ok()
        .map(|addr| addr.to_canonical().to_string())
}

/// Checks whether `ip` is currently banned, returning the active [`BanEntry`]
/// with its `hits` counter incremented.
///
/// Valid IP addresses are parsed and canonicalized before lookup. Expired
/// entries are removed and treated as not banned.
pub fn is_ip_banned(ip: &str) -> Option<BanEntry> {
    if BANNED_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    let key = normalize_ip_if_valid(ip);
    if key.is_empty() {
        return None;
    }
    let now = now_sec();
    let mut store = AUTO_BAN_STORE.lock();
    let expired = match store.bans.get_mut(&key) {
        Some(stored) if stored.entry.expires_at > now => {
            stored.entry.hits = stored.entry.hits.saturating_add(1);
            return Some(stored.entry.clone());
        },
        Some(_) => true,
        None => return None,
    };
    if expired {
        store.bans.remove(&key);
        BANNED_COUNT.store(store.bans.len(), Ordering::Release);
    }
    None
}

/// Records one strike for `params.ip` under `params.rule_key` and promotes the
/// IP to a ban when the strike count reaches `params.threshold`.
pub fn record_ip_strike(params: StrikeParams<'_>) -> StrikeOutcome {
    if params.threshold == 0 {
        return StrikeOutcome::None;
    }
    let Some(canonical_ip) = parse_canonical_ip(params.ip) else {
        return StrikeOutcome::None;
    };
    let now = now_sec();
    let window_secs = params.window_secs.max(1);
    let mut store = AUTO_BAN_STORE.lock();

    if let Some(stored) = store.bans.get_mut(&canonical_ip) {
        if stored.entry.expires_at > now {
            stored.entry.hits = stored.entry.hits.saturating_add(1);
            return StrikeOutcome::AlreadyBanned(stored.entry.clone());
        }
        store.bans.remove(&canonical_ip);
        BANNED_COUNT.store(store.bans.len(), Ordering::Release);
    }

    let count =
        store.upsert_strike(&canonical_ip, params.rule_key, window_secs, now);
    if count < params.threshold {
        return StrikeOutcome::None;
    }

    if params.dry_run {
        return StrikeOutcome::DryRunTriggered {
            ip: canonical_ip,
            hits: count,
            reason: params.reason.to_string(),
        };
    }

    store.strikes.retain(|(ip, _), _| ip != &canonical_ip);
    let duration = params.ban_duration_secs.max(1);
    let entry = BanEntry {
        ip: canonical_ip,
        banned_at: now,
        expires_at: now.saturating_add(duration),
        reason: params.reason.to_string(),
        source: params.source.to_string(),
        hits: count,
    };
    let saved = store.insert_ban(entry, now);
    BANNED_COUNT.store(store.bans.len(), Ordering::Release);
    StrikeOutcome::NewlyBanned(saved)
}

/// Manually bans `ip` for `duration_secs` seconds (clamped to `>= 1`).
///
/// Returns an error if `ip` is not a valid [`IpAddr`].
pub fn ban_ip_manual(
    ip: &str,
    duration_secs: u64,
    reason: &str,
) -> std::result::Result<BanEntry, String> {
    let Some(canonical_ip) = parse_canonical_ip(ip) else {
        return Err(format!("invalid ip address: {ip}"));
    };
    let now = now_sec();
    let duration = duration_secs.max(1);
    let entry = BanEntry {
        ip: canonical_ip,
        banned_at: now,
        expires_at: now.saturating_add(duration),
        reason: reason.to_string(),
        source: "manual".to_string(),
        hits: 0,
    };
    let mut store = AUTO_BAN_STORE.lock();
    let saved = store.insert_ban(entry, now);
    BANNED_COUNT.store(store.bans.len(), Ordering::Release);
    Ok(saved)
}

/// Removes `ip` from the ban table and clears any recorded strike counters
/// for that IP.
///
/// Returns `true` if `ip` had an active (unexpired) ban that was removed.
pub fn unban_ip(ip: &str) -> bool {
    let key = normalize_ip_if_valid(ip);
    if key.is_empty() {
        return false;
    }
    let now = now_sec();
    let mut store = AUTO_BAN_STORE.lock();
    store.strikes.retain(|(strike_ip, _), _| strike_ip != &key);
    let removed = store.bans.remove(&key);
    BANNED_COUNT.store(store.bans.len(), Ordering::Release);
    removed.is_some_and(|stored| stored.entry.expires_at > now)
}

/// Lists all currently active IP bans sorted by `banned_at` descending
/// (newest first), pruning expired entries.
pub fn list_active_bans() -> Vec<BanEntry> {
    let now = now_sec();
    let mut store = AUTO_BAN_STORE.lock();
    store.bans.retain(|_, stored| stored.entry.expires_at > now);
    BANNED_COUNT.store(store.bans.len(), Ordering::Release);
    let mut entries: Vec<(&BanEntry, u64)> = store
        .bans
        .values()
        .map(|stored| (&stored.entry, stored.seq))
        .collect();
    entries.sort_unstable_by(|a, b| {
        b.0.banned_at
            .cmp(&a.0.banned_at)
            .then_with(|| b.1.cmp(&a.1))
    });
    entries
        .into_iter()
        .map(|(entry, _)| entry.clone())
        .collect()
}

/// Clears all active bans and strike counters from the in-memory store.
pub fn clear_all_bans() {
    let mut store = AUTO_BAN_STORE.lock();
    store.bans.clear();
    store.strikes.clear();
    BANNED_COUNT.store(0, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    static TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    #[test]
    fn test_manual_ban_validation_normalization_and_unban() {
        let _guard = TEST_LOCK.lock();
        clear_all_bans();

        assert_eq!(true, ban_ip_manual("", 60, "empty").is_err());
        assert_eq!(true, ban_ip_manual("not-an-ip", 60, "bad").is_err());
        assert_eq!(
            true,
            ban_ip_manual("192.0.2.1:8080", 60, "with-port").is_err()
        );

        let entry = ban_ip_manual(
            " 2001:0db8:0000:0000:0000:0000:0000:0001 ",
            0,
            "manual block",
        )
        .unwrap();
        assert_eq!("2001:db8::1", entry.ip);
        assert_eq!("manual", entry.source);
        assert_eq!("manual block", entry.reason);
        assert_eq!(0, entry.hits);
        assert_eq!(entry.banned_at + 1, entry.expires_at);

        let hit1 = is_ip_banned("2001:db8::1").unwrap();
        assert_eq!(1, hit1.hits);
        let hit2 = is_ip_banned("2001:db8:0:0:0:0:0:1").unwrap();
        assert_eq!(2, hit2.hits);

        // IPv4-mapped IPv6 canonicalizes to IPv4.
        let v4_entry =
            ban_ip_manual("::ffff:192.0.2.10", 120, "mapped").unwrap();
        assert_eq!("192.0.2.10", v4_entry.ip);
        assert_eq!(true, is_ip_banned("192.0.2.10").is_some());
        assert_eq!(true, unban_ip("::ffff:192.0.2.10"));
        assert_eq!(false, is_ip_banned("192.0.2.10").is_some());

        assert_eq!(true, unban_ip("2001:db8::1"));
        assert_eq!(false, unban_ip("2001:db8::1"));
        assert_eq!(None, is_ip_banned("2001:db8::1"));

        clear_all_bans();
    }

    #[test]
    fn test_strike_threshold_rule_isolation_and_dry_run() {
        let _guard = TEST_LOCK.lock();
        clear_all_bans();

        // Zero threshold and invalid IP are ignored.
        assert_eq!(
            StrikeOutcome::None,
            record_ip_strike(StrikeParams {
                ip: "198.51.100.1",
                rule_key: "zero-threshold",
                window_secs: 60,
                threshold: 0,
                ban_duration_secs: 60,
                reason: "disabled",
                source: "rule-zero",
                dry_run: false,
            })
        );
        assert_eq!(
            StrikeOutcome::None,
            record_ip_strike(StrikeParams {
                ip: "unknown",
                rule_key: "invalid-ip",
                window_secs: 60,
                threshold: 1,
                ban_duration_secs: 60,
                reason: "invalid",
                source: "rule-invalid",
                dry_run: false,
            })
        );

        // Dry run triggers without storing a ban.
        for _ in 0..2 {
            assert_eq!(
                StrikeOutcome::None,
                record_ip_strike(StrikeParams {
                    ip: "198.51.100.2",
                    rule_key: "dry-rule",
                    window_secs: 60,
                    threshold: 3,
                    ban_duration_secs: 300,
                    reason: "404 burst",
                    source: "auto-ban",
                    dry_run: true,
                })
            );
        }
        assert_eq!(
            StrikeOutcome::DryRunTriggered {
                ip: "198.51.100.2".to_string(),
                hits: 3,
                reason: "404 burst".to_string(),
            },
            record_ip_strike(StrikeParams {
                ip: "198.51.100.2",
                rule_key: "dry-rule",
                window_secs: 60,
                threshold: 3,
                ban_duration_secs: 300,
                reason: "404 burst",
                source: "auto-ban",
                dry_run: true,
            })
        );
        assert_eq!(None, is_ip_banned("198.51.100.2"));

        // Distinct rule_keys keep isolated counters.
        assert_eq!(
            StrikeOutcome::None,
            record_ip_strike(StrikeParams {
                ip: "198.51.100.3",
                rule_key: "rule-a",
                window_secs: 60,
                threshold: 3,
                ban_duration_secs: 60,
                reason: "scan",
                source: "waf",
                dry_run: false,
            })
        );
        assert_eq!(
            StrikeOutcome::None,
            record_ip_strike(StrikeParams {
                ip: "198.51.100.3",
                rule_key: "rule-b",
                window_secs: 60,
                threshold: 3,
                ban_duration_secs: 60,
                reason: "auth",
                source: "waf",
                dry_run: false,
            })
        );
        assert_eq!(
            StrikeOutcome::None,
            record_ip_strike(StrikeParams {
                ip: "198.51.100.3",
                rule_key: "rule-a",
                window_secs: 60,
                threshold: 3,
                ban_duration_secs: 60,
                reason: "scan",
                source: "waf",
                dry_run: false,
            })
        );
        let outcome = record_ip_strike(StrikeParams {
            ip: "::ffff:198.51.100.3",
            rule_key: "rule-a",
            window_secs: 60,
            threshold: 3,
            ban_duration_secs: 120,
            reason: "scan",
            source: "waf",
            dry_run: false,
        });
        let StrikeOutcome::NewlyBanned(banned) = outcome else {
            panic!("expected NewlyBanned, got {outcome:?}");
        };
        assert_eq!("198.51.100.3", banned.ip);
        assert_eq!(3, banned.hits);
        assert_eq!("waf", banned.source);
        assert_eq!(banned.banned_at + 120, banned.expires_at);

        // Subsequent strikes increment hits and return AlreadyBanned.
        let again = record_ip_strike(StrikeParams {
            ip: "198.51.100.3",
            rule_key: "rule-a",
            window_secs: 60,
            threshold: 3,
            ban_duration_secs: 120,
            reason: "scan",
            source: "waf",
            dry_run: false,
        });
        let StrikeOutcome::AlreadyBanned(already) = again else {
            panic!("expected AlreadyBanned, got {again:?}");
        };
        assert_eq!(4, already.hits);

        // Unbanning clears strikes too, requiring a full fresh threshold.
        assert_eq!(true, unban_ip("198.51.100.3"));
        assert_eq!(
            StrikeOutcome::None,
            record_ip_strike(StrikeParams {
                ip: "198.51.100.3",
                rule_key: "rule-b",
                window_secs: 60,
                threshold: 3,
                ban_duration_secs: 60,
                reason: "auth",
                source: "waf",
                dry_run: false,
            })
        );

        clear_all_bans();
    }

    #[test]
    fn test_ban_and_strike_expiration_and_listing_order() {
        let _guard = TEST_LOCK.lock();
        clear_all_bans();

        let now = now_sec();
        let b1 = ban_ip_manual("203.0.113.1", 60, "first").unwrap();
        let b2 = ban_ip_manual("203.0.113.2", 60, "second").unwrap();
        let _expired = ban_ip_manual("203.0.113.3", 60, "expired").unwrap();

        {
            let mut store = AUTO_BAN_STORE.lock();
            store.bans.get_mut("203.0.113.1").unwrap().entry.banned_at =
                now.saturating_sub(20);
            store.bans.get_mut("203.0.113.2").unwrap().entry.banned_at =
                now.saturating_sub(5);
            let exp = store.bans.get_mut("203.0.113.3").unwrap();
            exp.entry.banned_at = now.saturating_sub(100);
            exp.entry.expires_at = now;
        }

        // Expired ban returns None on check and false on unban.
        assert_eq!(None, is_ip_banned("203.0.113.3"));
        assert_eq!(false, unban_ip("203.0.113.3"));

        // Re-insert expired entry to test list_active_bans pruning + sorting.
        let _ = ban_ip_manual("203.0.113.4", 60, "expired-list").unwrap();
        {
            let mut store = AUTO_BAN_STORE.lock();
            store.bans.get_mut("203.0.113.4").unwrap().entry.expires_at = now;
        }

        let active = list_active_bans();
        assert_eq!(2, active.len());
        assert_eq!(b2.ip, active[0].ip);
        assert_eq!(b1.ip, active[1].ip);

        // Expired strike window resets counter cleanly.
        assert_eq!(
            StrikeOutcome::None,
            record_ip_strike(StrikeParams {
                ip: "203.0.113.5",
                rule_key: "win-expire",
                window_secs: 10,
                threshold: 2,
                ban_duration_secs: 60,
                reason: "burst",
                source: "auto",
                dry_run: false,
            })
        );
        {
            let mut store = AUTO_BAN_STORE.lock();
            let key = ("203.0.113.5".to_string(), "win-expire".to_string());
            store.strikes.get_mut(&key).unwrap().window_start =
                now.saturating_sub(15);
        }
        // First strike after window expiry starts at 1, below threshold 2.
        assert_eq!(
            StrikeOutcome::None,
            record_ip_strike(StrikeParams {
                ip: "203.0.113.5",
                rule_key: "win-expire",
                window_secs: 10,
                threshold: 2,
                ban_duration_secs: 60,
                reason: "burst",
                source: "auto",
                dry_run: false,
            })
        );
        assert_eq!(None, is_ip_banned("203.0.113.5"));

        // Ban expiry allows fresh strike cycle after removal.
        let _ = ban_ip_manual("203.0.113.6", 60, "expiring").unwrap();
        {
            let mut store = AUTO_BAN_STORE.lock();
            store.bans.get_mut("203.0.113.6").unwrap().entry.expires_at = now;
        }
        assert_eq!(
            StrikeOutcome::None,
            record_ip_strike(StrikeParams {
                ip: "203.0.113.6",
                rule_key: "post-ban",
                window_secs: 60,
                threshold: 2,
                ban_duration_secs: 60,
                reason: "post",
                source: "auto",
                dry_run: false,
            })
        );

        clear_all_bans();
    }

    #[test]
    fn test_bounded_ban_and_strike_capacity_eviction() {
        let _guard = TEST_LOCK.lock();
        clear_all_bans();

        // Fill MAX_BANNED_IPS with the first entry marked expired.
        for i in 0..MAX_BANNED_IPS {
            let ip = format!("10.1.{}.{}", (i >> 8) & 0xff, i & 0xff);
            let _ = ban_ip_manual(&ip, 300, "fill").unwrap();
        }
        {
            let mut store = AUTO_BAN_STORE.lock();
            store.bans.get_mut("10.1.0.0").unwrap().entry.expires_at =
                now_sec();
        }

        // Inserting a new ban evicts expired 10.1.0.0 first, keeping 10.1.0.1.
        let _ = ban_ip_manual("10.2.0.1", 300, "evict-expired").unwrap();
        assert_eq!(MAX_BANNED_IPS, list_active_bans().len());
        assert_eq!(None, is_ip_banned("10.1.0.0"));
        assert_eq!(true, is_ip_banned("10.1.0.1").is_some());
        assert_eq!(true, is_ip_banned("10.2.0.1").is_some());

        // Now all MAX_BANNED_IPS are active; inserting one more evicts oldest (10.1.0.1).
        let _ = ban_ip_manual("10.2.0.2", 300, "evict-oldest").unwrap();
        assert_eq!(MAX_BANNED_IPS, list_active_bans().len());
        assert_eq!(None, is_ip_banned("10.1.0.1"));
        assert_eq!(true, is_ip_banned("10.2.0.2").is_some());

        // Updating an already-banned IP does not evict anyone.
        let _ = ban_ip_manual("10.2.0.1", 600, "renew").unwrap();
        assert_eq!(MAX_BANNED_IPS, list_active_bans().len());
        assert_eq!(true, is_ip_banned("10.2.0.2").is_some());

        // Fill MAX_STRIKE_IPS and verify capacity bound + oldest eviction.
        for i in 0..(MAX_STRIKE_IPS + 5) {
            let ip = format!("10.10.{}.{}", (i >> 8) & 0xff, i & 0xff);
            assert_eq!(
                StrikeOutcome::None,
                record_ip_strike(StrikeParams {
                    ip: &ip,
                    rule_key: "cap-test",
                    window_secs: 300,
                    threshold: 5,
                    ban_duration_secs: 60,
                    reason: "cap",
                    source: "auto",
                    dry_run: false,
                })
            );
        }
        {
            let store = AUTO_BAN_STORE.lock();
            assert_eq!(MAX_STRIKE_IPS, store.strikes.len());
            assert_eq!(
                false,
                store.strikes.contains_key(&(
                    "10.10.0.0".to_string(),
                    "cap-test".to_string()
                ))
            );
            assert_eq!(
                true,
                store.strikes.contains_key(&(
                    format!(
                        "10.10.{}.{}",
                        ((MAX_STRIKE_IPS + 4) >> 8) & 0xff,
                        (MAX_STRIKE_IPS + 4) & 0xff
                    ),
                    "cap-test".to_string()
                ))
            );
        }

        clear_all_bans();
        assert_eq!(0, BANNED_COUNT.load(Ordering::Acquire));
    }
}
