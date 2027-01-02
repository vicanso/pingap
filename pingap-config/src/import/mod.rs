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

//! Static translators converting Nginx (`nginx.conf`, `conf.d/`, or virtual
//! file trees) and Caddy (`Caddyfile` or directories) configurations into draft
//! Pingap TOML configurations.
//!
//! Supported directives produce ready-to-validate `[basic]`, `[servers.*]`,
//! `[streams.*]`, `[locations.*]`, `[upstreams.*]`, `[certificates.*]`, and
//! `[plugins.*]` sections, while unsupported directives are recorded in both
//! structured `warnings` and `# TODO:` header comments with actionable
//! migration guidance.

use crate::{Error, PingapConfig, PingapTomlConfig, Result, ServerConf};
use bytesize::ByteSize;
use serde::Serialize;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::str::FromStr;
use std::time::Duration;
use toml::Value;
use toml::map::Map;

mod caddy;
mod nginx;
mod nginx_load;
mod nginx_parse;
mod nginx_stream;
#[cfg(test)]
mod tests;

pub use caddy::{
    convert_caddy_path_to_toml, convert_caddy_to_toml,
    convert_caddy_with_files_to_toml,
};
pub use nginx::{
    convert_nginx_path_to_toml, convert_nginx_to_toml,
    convert_nginx_with_files_to_toml,
};

/// Output of translating an Nginx or Caddy configuration to Pingap TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportResult {
    /// Generated Pingap TOML document (prefixed with `# TODO:` comments when
    /// any directives could not be translated automatically).
    pub toml: String,
    /// Non-fatal warnings describing skipped or partially translated directives.
    pub warnings: Vec<String>,
    /// Number of generated server entries.
    pub servers: usize,
    /// Number of generated location entries.
    pub locations: usize,
    /// Number of generated upstream entries.
    pub upstreams: usize,
    /// Number of generated certificate entries.
    pub certificates: usize,
}

pub(crate) fn push_escaped_quoted_char(
    word: &mut String,
    quote: char,
    c: char,
) {
    match (quote, c) {
        ('\'', '\'' | '\\') => word.push(c),
        ('\'', _) => {
            word.push('\\');
            word.push(c);
        },
        (_, 'n') => word.push('\n'),
        (_, 'r') => word.push('\r'),
        (_, 't') => word.push('\t'),
        (_, '\\') => word.push('\\'),
        (_, ch) if ch == quote => word.push(ch),
        (_, ch) => {
            word.push('\\');
            word.push(ch);
        },
    }
}

pub(crate) fn read_quoted_word(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    quote: char,
    allow_escape: bool,
) -> (String, bool) {
    let mut word = String::new();
    let mut closed = false;
    let mut escaped = false;
    for c in chars.by_ref() {
        if escaped {
            push_escaped_quoted_char(&mut word, quote, c);
            escaped = false;
            continue;
        }
        if allow_escape && c == '\\' {
            escaped = true;
            continue;
        }
        if c == quote {
            closed = true;
            break;
        }
        word.push(c);
    }
    if escaped {
        word.push('\\');
    }
    (word, closed)
}

pub(crate) fn sanitize_id(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-') {
            out.push(ch);
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn unique_name(
    existing: &HashMap<String, impl Sized>,
    base: &str,
) -> String {
    if !existing.contains_key(base) {
        return base.to_string();
    }
    let mut idx = 2;
    loop {
        let candidate = format!("{base}_{idx}");
        if !existing.contains_key(&candidate) {
            return candidate;
        }
        idx += 1;
    }
}

pub(crate) fn insert_plugin(
    plugins: &mut HashMap<String, Map<String, Value>>,
    base_name: &str,
    entries: Vec<(&str, Value)>,
) -> String {
    let name = unique_name(plugins, base_name);
    let mut map = Map::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    plugins.insert(name.clone(), map);
    name
}

/// Inserts a plugin entry or returns the name of an existing plugin whose
/// configuration map matches identically, avoiding duplicate `[plugins.*]`.
pub(crate) fn insert_or_reuse_plugin(
    plugins: &mut HashMap<String, Map<String, Value>>,
    base_name: &str,
    entries: Vec<(&str, Value)>,
) -> String {
    let mut map = Map::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    if let Some((existing_name, _)) = plugins.iter().find(|(_, v)| *v == &map) {
        return existing_name.clone();
    }
    let name = unique_name(plugins, base_name);
    plugins.insert(name.clone(), map);
    name
}

pub(crate) fn addrs_overlap(a: &str, b: &str) -> bool {
    a.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .any(|addr_a| {
            b.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .any(|addr_b| addr_a == addr_b)
        })
}

fn merge_server_entry(
    existing_name: &str,
    existing: &mut ServerConf,
    incoming_name: &str,
    incoming: ServerConf,
    source: &str,
    warnings: &mut Vec<String>,
) {
    let existing_tls = existing.global_certificates.unwrap_or(false);
    let incoming_tls = incoming.global_certificates.unwrap_or(false);
    if existing_tls != incoming_tls {
        warnings.push(format!(
            "{source} server({incoming_name}) shares addr '{}' with '{existing_name}', colliding TLS and non-TLS listeners",
            incoming.addr
        ));
    }
    if existing_tls || incoming_tls {
        existing.global_certificates = Some(true);
    }
    if existing.enabled_h2.unwrap_or(false)
        || incoming.enabled_h2.unwrap_or(false)
    {
        existing.enabled_h2 = Some(true);
    }
    merge_server_runtime_options(existing, &incoming);
    if let Some(new_locs) = incoming.locations {
        let locs = existing.locations.get_or_insert_with(Vec::new);
        for loc in new_locs {
            if !locs.contains(&loc) {
                locs.push(loc);
            }
        }
    }
}

fn merge_server_runtime_options(
    existing: &mut ServerConf,
    incoming: &ServerConf,
) {
    if incoming.proxy_protocol == Some(true) {
        existing.proxy_protocol = Some(true);
    }
    if incoming.reuse_port == Some(true) {
        existing.reuse_port = Some(true);
    }
    if existing.tcp_fastopen.is_none() {
        existing.tcp_fastopen = incoming.tcp_fastopen;
    }
    if existing.tcp_idle.is_none() {
        existing.tcp_idle = incoming.tcp_idle;
    }
    if existing.tcp_interval.is_none() {
        existing.tcp_interval = incoming.tcp_interval;
    }
    if existing.tcp_probe_count.is_none() {
        existing.tcp_probe_count = incoming.tcp_probe_count;
    }
    if existing.access_log.is_none() {
        existing.access_log.clone_from(&incoming.access_log);
    }
    if existing.tls_min_version.is_none() {
        existing
            .tls_min_version
            .clone_from(&incoming.tls_min_version);
    }
    if existing.tls_max_version.is_none() {
        existing
            .tls_max_version
            .clone_from(&incoming.tls_max_version);
    }
    if existing.tls_cipher_list.is_none() {
        existing
            .tls_cipher_list
            .clone_from(&incoming.tls_cipher_list);
    }
    if existing.tls_ciphersuites.is_none() {
        existing
            .tls_ciphersuites
            .clone_from(&incoming.tls_ciphersuites);
    }
    if existing.tls_client_ca.is_none() {
        existing.tls_client_ca.clone_from(&incoming.tls_client_ca);
    }
    if existing.tls_client_auth.is_none() {
        existing
            .tls_client_auth
            .clone_from(&incoming.tls_client_auth);
    }
    if existing.tls_client_crl.is_none() {
        existing.tls_client_crl.clone_from(&incoming.tls_client_crl);
    }
    if existing.downstream_read_timeout.is_none() {
        existing.downstream_read_timeout = incoming.downstream_read_timeout;
    }
    if existing.downstream_write_timeout.is_none() {
        existing.downstream_write_timeout = incoming.downstream_write_timeout;
    }
    if existing.keepalive_request_limit.is_none() {
        existing.keepalive_request_limit = incoming.keepalive_request_limit;
    }
    if existing.h2_max_concurrent_streams.is_none() {
        existing.h2_max_concurrent_streams = incoming.h2_max_concurrent_streams;
    }
    if existing.allow_ips.is_none() {
        existing.allow_ips.clone_from(&incoming.allow_ips);
    }
    if existing.deny_ips.is_none() {
        existing.deny_ips.clone_from(&incoming.deny_ips);
    }
}

pub(crate) fn insert_or_merge_server(
    config: &mut PingapConfig,
    name: String,
    incoming: ServerConf,
    source: &str,
    warnings: &mut Vec<String>,
) {
    let target = config
        .servers
        .iter()
        .find(|(_, existing)| existing.addr == incoming.addr)
        .map(|(k, _)| k.clone())
        .or_else(|| {
            config
                .servers
                .iter()
                .find(|(_, existing)| {
                    addrs_overlap(&existing.addr, &incoming.addr)
                })
                .map(|(k, _)| k.clone())
        });
    if let Some(existing_name) = target {
        let new_parts: Vec<String> = incoming
            .addr
            .split(',')
            .map(str::trim)
            .filter(|part| {
                !part.is_empty()
                    && !config.servers.iter().any(|(other_name, srv)| {
                        other_name != &existing_name
                            && addrs_overlap(&srv.addr, part)
                    })
            })
            .map(str::to_string)
            .collect();
        if let Some(existing) = config.servers.get_mut(&existing_name) {
            let mut merged_parts: Vec<String> = existing
                .addr
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            for part in new_parts {
                if !merged_parts.contains(&part) {
                    merged_parts.push(part);
                }
            }
            existing.addr = merged_parts.join(",");
            merge_server_entry(
                &existing_name,
                existing,
                &name,
                incoming,
                source,
                warnings,
            );
            return;
        }
    }
    config.servers.insert(name, incoming);
}

/// Normalizes a proxy target URL into `(authority, normalized_addr, optional_sni)`.
pub(crate) fn normalize_proxy_target(
    target: &str,
) -> (String, String, Option<String>) {
    let (authority, is_tls) = split_proxy_target(target);
    let (host, has_port) = split_host_and_port(&authority);
    let addr = if has_port || authority.starts_with("unix:") {
        authority.clone()
    } else {
        let default_port = if is_tls { 443 } else { 80 };
        if host.contains(':') && !authority.starts_with('[') {
            format!("[{authority}]:{default_port}")
        } else {
            format!("{authority}:{default_port}")
        }
    };
    (authority, addr, is_tls.then_some(host))
}

pub(crate) fn split_proxy_target_with_path(
    target: &str,
) -> (String, String, Option<String>, Option<String>) {
    let is_tls =
        target.starts_with("https://") || target.starts_with("grpcs://");
    let stripped = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))
        .or_else(|| target.strip_prefix("grpcs://"))
        .or_else(|| target.strip_prefix("grpc://"))
        .unwrap_or(target);
    if let Some(rest) = stripped.strip_prefix("unix:") {
        let (sock, path) =
            rest.split_once(':').map_or((rest, None), |(s, p)| {
                let p = p.trim();
                (s, (!p.is_empty()).then(|| p.to_string()))
            });
        let unix_addr = format!("unix:{sock}");
        return (unix_addr.clone(), unix_addr, None, path);
    }
    let (authority, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], Some(stripped[idx..].to_string())),
        None => (stripped, None),
    };
    let (host, has_port) = split_host_and_port(authority);
    let addr = if has_port {
        authority.to_string()
    } else {
        let default_port = if is_tls { 443 } else { 80 };
        if host.contains(':') && !authority.starts_with('[') {
            format!("[{authority}]:{default_port}")
        } else {
            format!("{authority}:{default_port}")
        }
    };
    (authority.to_string(), addr, is_tls.then_some(host), path)
}

fn split_proxy_target(target: &str) -> (String, bool) {
    let (authority, _, is_tls, _) = split_proxy_target_with_path(target);
    let tls = target.starts_with("https://")
        || target.starts_with("grpcs://")
        || is_tls.is_some();
    (authority, tls)
}

fn split_host_and_port(authority: &str) -> (String, bool) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((inner, after)) = rest.split_once(']') {
            (inner.to_string(), after.starts_with(':'))
        } else {
            (authority.to_string(), false)
        }
    } else if authority.matches(':').count() > 1 {
        (authority.to_string(), false)
    } else if let Some((h, _)) = authority.split_once(':') {
        (h.to_string(), true)
    } else {
        (authority.to_string(), false)
    }
}

pub(crate) fn parse_nginx_size(raw: &str) -> Option<ByteSize> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.parse::<u64>().ok().map(ByteSize::b);
    }
    if let Some(v) = trimmed.strip_suffix(['k', 'K'])
        && let Ok(n) = v.parse::<u64>()
    {
        return Some(ByteSize::kib(n));
    }
    if let Some(v) = trimmed.strip_suffix(['m', 'M'])
        && let Ok(n) = v.parse::<u64>()
    {
        return Some(ByteSize::mib(n));
    }
    if let Some(v) = trimmed.strip_suffix(['g', 'G'])
        && let Ok(n) = v.parse::<u64>()
    {
        return Some(ByteSize::gib(n));
    }
    ByteSize::from_str(trimmed).ok()
}

pub(crate) fn format_compact_bytesize(size: ByteSize) -> String {
    let bytes = size.as_u64();
    const UNITS: [(u64, &str); 6] = [
        (1 << 30, "gib"),
        (1_000_000_000, "gb"),
        (1 << 20, "mib"),
        (1_000_000, "mb"),
        (1 << 10, "kib"),
        (1_000, "kb"),
    ];
    for (unit, suffix) in UNITS {
        if bytes > 0 && bytes.is_multiple_of(unit) {
            return format!("{}{suffix}", bytes / unit);
        }
    }
    format!("{bytes}b")
}

/// Parses Nginx duration syntax (`ms`, `s`, `m`, `h`, `d`, `w`, `M`, `y`,
/// compound durations like `1h30m`, or bare seconds like `60`).
pub(crate) fn parse_nginx_duration(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse::<u64>().ok().map(Duration::from_secs);
    }
    let mut total_ms: u128 = 0;
    let mut chars = s.char_indices().peekable();
    while chars.peek().is_some() {
        let num_start = chars.peek()?.0;
        let mut num_end = num_start;
        while let Some(&(idx, ch)) = chars.peek() {
            if ch.is_ascii_digit() {
                num_end = idx + ch.len_utf8();
                chars.next();
            } else {
                break;
            }
        }
        if num_end == num_start {
            return None;
        }
        let val = s[num_start..num_end].parse::<u128>().ok()?;
        let unit_start = num_end;
        let mut unit_end = unit_start;
        while let Some(&(idx, ch)) = chars.peek() {
            if ch.is_ascii_alphabetic() {
                unit_end = idx + ch.len_utf8();
                chars.next();
            } else {
                break;
            }
        }
        let mult_ms = match &s[unit_start..unit_end] {
            "ms" => 1,
            "" | "s" => 1_000,
            "m" => 60 * 1_000,
            "h" => 3_600 * 1_000,
            "d" => 86_400 * 1_000,
            "w" => 7 * 86_400 * 1_000,
            "M" => 30 * 86_400 * 1_000,
            "y" => 365 * 86_400 * 1_000,
            _ => return None,
        };
        total_ms = total_ms.checked_add(val.checked_mul(mult_ms)?)?;
    }
    u64::try_from(total_ms).ok().map(Duration::from_millis)
}

pub(crate) fn format_compact_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if ms == 0 {
        return "0s".to_string();
    }
    if ms.is_multiple_of(86_400_000) {
        return format!("{}d", ms / 86_400_000);
    }
    if ms.is_multiple_of(3_600_000) {
        return format!("{}h", ms / 3_600_000);
    }
    if ms.is_multiple_of(60_000) {
        return format!("{}m", ms / 60_000);
    }
    if ms.is_multiple_of(1_000) {
        return format!("{}s", ms / 1_000);
    }
    format!("{ms}ms")
}

pub(crate) fn format_import_result(
    config: PingapConfig,
    warnings: Vec<String>,
) -> Result<ImportResult> {
    let servers = config.servers.len();
    let locations = config.locations.len();
    let upstreams = config.upstreams.len();
    let certificates = config.certificates.len();

    let toml_value = PingapTomlConfig::from_pingap_config(&config)?;
    let mut toml = toml::to_string_pretty(&toml_value)
        .map_err(|source| Error::Ser { source })?;
    if !warnings.is_empty() {
        let mut header = String::new();
        for w in &warnings {
            let _ = writeln!(header, "# TODO: {w}");
        }
        toml = format!("{header}\n{toml}");
    }
    Ok(ImportResult {
        toml,
        warnings,
        servers,
        locations,
        upstreams,
        certificates,
    })
}
