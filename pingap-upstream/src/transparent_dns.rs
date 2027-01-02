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

use crate::LOG_TARGET;
use dashmap::DashMap;
use pingap_core::now_ms;
use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;
use tracing::debug;

/// Splits a `Host` value into name and port: `example.com`,
/// `example.com:8080`, `[::1]` or `[::1]:8080`.
pub(crate) fn split_host_port(host: &str, default_port: u16) -> (&str, u16) {
    let (name, port) = if host.starts_with('[') {
        match host.split_once(']') {
            Some((name, rest)) => (&name[1..], rest.strip_prefix(':')),
            None => (host, None),
        }
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if !name.contains(':') => (name, Some(port)),
            _ => (host, None),
        }
    };
    let port = port
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(default_port);
    (name, port)
}

/// The host name part of a `Host` value, without a port or brackets.
pub(crate) fn host_name(host: &str) -> &str {
    split_host_port(host, 0).0
}

/// Short TTL for transparent-proxy hostname lookups so concurrent bursts to
/// the same `Host` avoid dispatching `getaddrinfo` onto Tokio's blocking pool
/// on every request while picking up DNS changes within seconds.
const TRANSPARENT_DNS_TTL_MS: u64 = 5_000;
const MAX_TRANSPARENT_DNS_ENTRIES: usize = 4096;
const MAX_DNS_NAME_LEN: usize = 253;

#[derive(Clone, Copy, Default)]
struct CachedHostIp {
    any: Option<(IpAddr, u64)>,
    ipv4: Option<(IpAddr, u64)>,
}

impl CachedHostIp {
    #[inline]
    fn get(&self, ipv4_only: bool, now: u64) -> Option<IpAddr> {
        let (ip, expires_at) = if ipv4_only { self.ipv4? } else { self.any? };
        (now < expires_at).then_some(ip)
    }

    #[inline]
    fn record(&mut self, ip: IpAddr, ipv4_only: bool, expires_at: u64) {
        if ipv4_only {
            self.ipv4 = Some((ip, expires_at));
        } else {
            self.any = Some((ip, expires_at));
            if ip.is_ipv4() {
                self.ipv4 = Some((ip, expires_at));
            }
        }
    }

    #[inline]
    fn is_expired(&self, now: u64) -> bool {
        self.any.is_none_or(|(_, exp)| now >= exp)
            && self.ipv4.is_none_or(|(_, exp)| now >= exp)
    }
}

static TRANSPARENT_DNS_CACHE: LazyLock<DashMap<Box<str>, CachedHostIp>> =
    LazyLock::new(DashMap::new);

#[inline]
fn normalize_dns_cache_key<'a>(
    name: &'a str,
    lower_buf: &'a mut [u8; 256],
) -> Option<&'a str> {
    if name.is_empty() || name.len() > MAX_DNS_NAME_LEN {
        return None;
    }
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some(name);
    }
    let slice = &mut lower_buf[..name.len()];
    slice.copy_from_slice(name.as_bytes());
    slice.make_ascii_lowercase();
    std::str::from_utf8(slice).ok()
}

#[inline]
fn lookup_cached_host_ip(key: &str, ipv4_only: bool) -> Option<IpAddr> {
    let entry = TRANSPARENT_DNS_CACHE.get(key)?;
    entry.get(ipv4_only, now_ms())
}

fn store_cached_host_ip(key: &str, ip: IpAddr, ipv4_only: bool) {
    let expires_at = now_ms().saturating_add(TRANSPARENT_DNS_TTL_MS);
    if let Some(mut entry) = TRANSPARENT_DNS_CACHE.get_mut(key) {
        entry.record(ip, ipv4_only, expires_at);
        return;
    }
    if TRANSPARENT_DNS_CACHE.len() >= MAX_TRANSPARENT_DNS_ENTRIES {
        let now = now_ms();
        TRANSPARENT_DNS_CACHE.retain(|_, v| !v.is_expired(now));
        if TRANSPARENT_DNS_CACHE.len() >= MAX_TRANSPARENT_DNS_ENTRIES {
            TRANSPARENT_DNS_CACHE.clear();
        }
    }
    let mut cached = CachedHostIp::default();
    cached.record(ip, ipv4_only, expires_at);
    TRANSPARENT_DNS_CACHE.insert(Box::from(key), cached);
}

/// Resolves a `Host` value to a socket address. An IP literal is parsed;
/// a name checks the short-TTL transparent DNS cache first and otherwise
/// looks up on tokio's blocking pool, taking the first address (the first
/// IPv4 one with `ipv4_only`). `None` when it does not resolve.
pub(crate) async fn resolve_host(
    host: &str,
    default_port: u16,
    ipv4_only: bool,
) -> Option<SocketAddr> {
    let (name, port) = split_host_port(host, default_port);
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    let mut lower_buf = [0u8; 256];
    let cache_key = normalize_dns_cache_key(name, &mut lower_buf);
    if let Some(key) = cache_key
        && let Some(ip) = lookup_cached_host_ip(key, ipv4_only)
    {
        return Some(SocketAddr::new(ip, port));
    }
    let resolved = match tokio::net::lookup_host((name, port)).await {
        Ok(mut addrs) => addrs.find(|addr| !ipv4_only || addr.is_ipv4()),
        Err(e) => {
            debug!(
                target: LOG_TARGET,
                host,
                error = %e,
                "resolve transparent host fail"
            );
            None
        },
    }?;
    if let Some(key) = cache_key {
        store_cached_host_ip(key, resolved.ip(), ipv4_only);
    }
    Some(resolved)
}

#[cfg(test)]
pub(crate) static TRANSPARENT_DNS_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_split_host_port() {
        assert_eq!(("example.com", 80), split_host_port("example.com", 80));
        assert_eq!(
            ("example.com", 8080),
            split_host_port("example.com:8080", 80)
        );
        assert_eq!(("::1", 443), split_host_port("[::1]", 443));
        assert_eq!(("::1", 8443), split_host_port("[::1]:8443", 443));
        assert_eq!(("127.0.0.1", 80), split_host_port("127.0.0.1", 80));
        // a bare IPv6 literal is not a name:port
        assert_eq!(("::1", 80), split_host_port("::1", 80));
        assert_eq!("example.com", host_name("example.com:8080"));
    }

    #[tokio::test]
    async fn test_resolve_host() {
        let _guard = TRANSPARENT_DNS_TEST_LOCK.lock().await;
        assert_eq!(
            Some("127.0.0.1:8080".parse().unwrap()),
            resolve_host("127.0.0.1:8080", 80, false).await
        );
        assert_eq!(
            Some("[::1]:443".parse().unwrap()),
            resolve_host("[::1]", 443, false).await
        );
        // A name is looked up; `ipv4_only` skips its IPv6 addresses.
        let addr = resolve_host("localhost", 80, true).await.unwrap();
        assert_eq!(true, addr.is_ipv4());
        assert_eq!(80, addr.port());
        // Mixed-case lookup hits the same normalized cache entry and applies
        // the caller's port.
        let cached_addr =
            resolve_host("LocalHost:8088", 80, true).await.unwrap();
        assert_eq!(addr.ip(), cached_addr.ip());
        assert_eq!(8088, cached_addr.port());
        assert_eq!(None, resolve_host("nonexistent.invalid", 80, false).await);
    }

    #[test]
    fn test_dns_cache_helpers() {
        let mut buf = [0u8; 256];
        assert_eq!(
            Some("example.com"),
            normalize_dns_cache_key("Example.COM", &mut buf)
        );
        assert_eq!(None, normalize_dns_cache_key("", &mut buf));
        let overlong = "a".repeat(254);
        assert_eq!(None, normalize_dns_cache_key(&overlong, &mut buf));

        let mut entry = CachedHostIp::default();
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        entry.record(v4, false, 1_000);
        assert_eq!(Some(v4), entry.get(false, 999));
        assert_eq!(Some(v4), entry.get(true, 999));
        assert_eq!(None, entry.get(false, 1_000));
        assert_eq!(true, entry.is_expired(1_000));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_transparent_dns_cache_concurrent_ttl_expiry_and_eviction() {
        let _guard = TRANSPARENT_DNS_TEST_LOCK.lock().await;
        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                TRANSPARENT_DNS_CACHE
                    .retain(|k, _| !k.starts_with("dns-test-"));
            }
        }
        let _cleanup = Cleanup;

        TRANSPARENT_DNS_CACHE.clear();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // 1. Expired entry returns None on lookup; fresh entry returns Some(ip).
        let now = now_ms();
        let mut expired = CachedHostIp::default();
        expired.record(ip, false, now.saturating_sub(1));
        TRANSPARENT_DNS_CACHE
            .insert(Box::from("dns-test-expired.invalid"), expired);
        assert_eq!(
            None,
            lookup_cached_host_ip("dns-test-expired.invalid", false)
        );
        store_cached_host_ip("dns-test-live.invalid", ip, false);
        assert_eq!(
            Some(ip),
            lookup_cached_host_ip("dns-test-live.invalid", false)
        );

        // 2. When len >= MAX_TRANSPARENT_DNS_ENTRIES with expired entries present,
        // `store_cached_host_ip` retains live entries and prunes expired ones.
        TRANSPARENT_DNS_CACHE.clear();
        let past = now_ms().saturating_sub(10);
        let future = now_ms().saturating_add(60_000);
        for i in 0..2_000 {
            let mut e = CachedHostIp::default();
            e.record(ip, false, past);
            TRANSPARENT_DNS_CACHE
                .insert(Box::from(format!("dns-test-old-{i}.invalid")), e);
        }
        for i in 0..(MAX_TRANSPARENT_DNS_ENTRIES - 2_000) {
            let mut e = CachedHostIp::default();
            e.record(ip, false, future);
            TRANSPARENT_DNS_CACHE
                .insert(Box::from(format!("dns-test-keep-{i}.invalid")), e);
        }
        assert_eq!(MAX_TRANSPARENT_DNS_ENTRIES, TRANSPARENT_DNS_CACHE.len());
        store_cached_host_ip("dns-test-after-retain.invalid", ip, false);
        assert_eq!(
            MAX_TRANSPARENT_DNS_ENTRIES - 2_000 + 1,
            TRANSPARENT_DNS_CACHE.len()
        );
        assert_eq!(
            Some(ip),
            lookup_cached_host_ip("dns-test-keep-0.invalid", false)
        );
        assert_eq!(
            Some(ip),
            lookup_cached_host_ip("dns-test-after-retain.invalid", false)
        );

        // 3. When all 4096 entries are live (none expired), crossing the cap
        // clears the table and inserts the new entry cleanly.
        for i in 0..1_999 {
            let mut e = CachedHostIp::default();
            e.record(ip, false, future);
            TRANSPARENT_DNS_CACHE
                .insert(Box::from(format!("dns-test-fill-{i}.invalid")), e);
        }
        assert_eq!(MAX_TRANSPARENT_DNS_ENTRIES, TRANSPARENT_DNS_CACHE.len());
        store_cached_host_ip("dns-test-overflow.invalid", ip, false);
        assert_eq!(1, TRANSPARENT_DNS_CACHE.len());
        assert_eq!(
            Some(ip),
            lookup_cached_host_ip("dns-test-overflow.invalid", false)
        );

        // 4. Concurrent reads/writes across the 4096 cap do not deadlock/panic
        // and leave the map bounded.
        let mut tasks = Vec::new();
        for tid in 0..8 {
            tasks.push(tokio::spawn(async move {
                let ip: IpAddr =
                    format!("127.0.0.{}", (tid % 250) + 1).parse().unwrap();
                for i in 0..800 {
                    let host = format!("dns-test-c-{tid}-{i}.invalid");
                    store_cached_host_ip(&host, ip, i % 2 == 0);
                    let _ = lookup_cached_host_ip(&host, i % 2 == 0);
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert!(
            TRANSPARENT_DNS_CACHE.len() <= MAX_TRANSPARENT_DNS_ENTRIES + 8,
            "cache len exceeded bound: {}",
            TRANSPARENT_DNS_CACHE.len()
        );
    }
}
