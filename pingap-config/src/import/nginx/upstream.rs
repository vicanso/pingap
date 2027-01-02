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

use super::super::nginx_parse::NginxItem;
use super::super::{
    parse_nginx_duration, sanitize_id, split_proxy_target_with_path,
    unique_name,
};
use super::scoped::ProxySslSettings;
use crate::{PingapConfig, UpstreamConf};
use std::collections::HashMap;
use std::time::Duration;

struct ParsedUpstreamServer {
    formatted: String,
    backup: bool,
    down: bool,
    max_fails: Option<u32>,
    fail_timeout: Option<Duration>,
    slow_start: Option<Duration>,
}

fn parse_nginx_upstream_server_details(
    args: &[String],
    upstream_name: &str,
    warnings: &mut Vec<String>,
) -> Option<ParsedUpstreamServer> {
    let addr = args.first()?.trim();
    if addr.is_empty() {
        return None;
    }
    let mut weight = None;
    let mut backup = false;
    let mut down = false;
    let mut max_fails = None;
    let mut fail_timeout = None;
    let mut slow_start = None;

    for arg in args.iter().skip(1) {
        if arg == "backup" {
            backup = true;
        } else if arg == "down" {
            down = true;
        } else if let Some(w) = arg.strip_prefix("weight=") {
            if let Ok(parsed) = w.parse::<usize>() {
                if parsed == 0 {
                    down = true;
                    warnings.push(format!(
                        "nginx upstream({upstream_name}): server '{addr} weight=0' treated as down and omitted"
                    ));
                } else {
                    weight = Some(parsed);
                }
            }
        } else if let Some(mf) = arg.strip_prefix("max_fails=") {
            max_fails = mf.parse::<u32>().ok().filter(|n| *n > 0);
        } else if let Some(ft) = arg.strip_prefix("fail_timeout=") {
            fail_timeout = parse_nginx_duration(ft).filter(|d| !d.is_zero());
        } else if let Some(ss) = arg.strip_prefix("slow_start=") {
            slow_start = parse_nginx_duration(ss).filter(|d| !d.is_zero());
        }
    }
    let formatted = match weight {
        Some(w) if w != 1 => format!("{addr} {w}"),
        _ => addr.to_string(),
    };
    Some(ParsedUpstreamServer {
        formatted,
        backup,
        down,
        max_fails,
        fail_timeout,
        slow_start,
    })
}

fn map_nginx_upstream_hash_key(
    key: &str,
    name: &str,
    warnings: &mut Vec<String>,
) -> Option<String> {
    match key {
        "$remote_addr" | "$binary_remote_addr" | "$client_ip" => {
            Some("hash:ip".to_string())
        },
        "$request_uri" => Some("hash:url".to_string()),
        "$uri" | "$document_uri" => Some("hash:path".to_string()),
        "$host" => Some("hash:header:host".to_string()),
        other if other.starts_with("$http_") => {
            let hdr = other.trim_start_matches("$http_").replace('_', "-");
            (!hdr.is_empty()).then(|| format!("hash:header:{hdr}"))
        },
        other if other.starts_with("$cookie_") => {
            let ck = other.trim_start_matches("$cookie_");
            (!ck.is_empty()).then(|| format!("hash:cookie:{ck}"))
        },
        other if other.starts_with("$arg_") => {
            let q = other.trim_start_matches("$arg_");
            (!q.is_empty()).then(|| format!("hash:query:{q}"))
        },
        other => {
            warnings.push(format!(
                "nginx upstream({name}): hash key '{other}' is not directly supported; configure algo manually (supports hash:ip, hash:url, hash:path, hash:header:<name>, hash:cookie:<name>, hash:query:<name>)"
            ));
            None
        },
    }
}

fn apply_upstream_algo_directive(
    args: &[String],
    name: &str,
    upstream: &mut UpstreamConf,
    keepalive: &mut Option<usize>,
    warnings: &mut Vec<String>,
) {
    match args.first().map(String::as_str) {
        Some("least_conn") => upstream.algo = Some("least_conn".to_string()),
        Some("ip_hash") => upstream.algo = Some("hash:ip".to_string()),
        Some("hash") => {
            if let Some(key) = args.get(1) {
                upstream.algo =
                    map_nginx_upstream_hash_key(key, name, warnings);
            }
        },
        Some("sticky") => {
            if args.get(1).map(String::as_str) == Some("cookie")
                && let Some(cookie) = args.get(2)
            {
                upstream.algo = Some(format!("sticky:{cookie}"));
            } else {
                warnings.push(format!(
                    "nginx upstream({name}): '{}' cannot be auto-translated (Pingap supports sticky:<cookie_name>)",
                    args.join(" ")
                ));
            }
        },
        Some("keepalive") => {
            if let Some(n) = args.get(1).and_then(|v| v.parse::<usize>().ok())
                && n > 0
            {
                *keepalive = Some(n);
            }
        },
        Some("keepalive_timeout") => {
            if let Some(d) = args.get(1).and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                upstream.idle_timeout = Some(d);
            }
        },
        Some("zone" | "random" | "keepalive_requests" | "keepalive_time") => {
            if args.first().map(String::as_str) == Some("random") {
                warnings.push(format!(
                    "nginx upstream({name}): 'random' algorithm skipped (Pingap defaults to round_robin or least_conn)"
                ));
            }
        },
        _ => warnings.push(format!(
            "nginx upstream({name}): skipped directive '{}'",
            args.join(" ")
        )),
    }
}

pub(in crate::import) fn collect_nginx_upstream_with_backup(
    head: &[String],
    body: &[NginxItem],
    config: &mut PingapConfig,
    backup_upstreams: &mut HashMap<String, String>,
    warnings: &mut Vec<String>,
) -> Option<usize> {
    let raw_name = head.get(1).map(String::as_str).unwrap_or("upstream");
    let name = sanitize_id(raw_name, "upstream");
    let mut addrs = Vec::new();
    let mut backup_addrs = Vec::new();
    let mut upstream = UpstreamConf::default();
    let mut max_fails: Option<u32> = None;
    let mut fail_timeout: Option<Duration> = None;
    let mut slow_start: Option<Duration> = None;
    let mut keepalive: Option<usize> = None;

    for item in body {
        match item {
            NginxItem::Directive(args) => {
                if args.first().map(String::as_str) == Some("server") {
                    if let Some(srv) = parse_nginx_upstream_server_details(
                        &args[1..],
                        &name,
                        warnings,
                    ) {
                        if srv.down {
                            continue;
                        }
                        if srv.max_fails.is_some() && max_fails.is_none() {
                            max_fails = srv.max_fails;
                        }
                        if srv.fail_timeout.is_some() && fail_timeout.is_none()
                        {
                            fail_timeout = srv.fail_timeout;
                        }
                        if srv.slow_start.is_some() && slow_start.is_none() {
                            slow_start = srv.slow_start;
                        }
                        if srv.backup {
                            backup_addrs.push(srv.formatted);
                        } else {
                            addrs.push(srv.formatted);
                        }
                    }
                } else {
                    apply_upstream_algo_directive(
                        args,
                        &name,
                        &mut upstream,
                        &mut keepalive,
                        warnings,
                    );
                }
            },
            NginxItem::Block(sub_head, _) => warnings.push(format!(
                "nginx upstream({name}): skipped block '{}'",
                sub_head.join(" ")
            )),
        }
    }

    if let Some(mf) = max_fails {
        upstream.enable_backend_stats = Some(true);
        upstream.circuit_break_max_consecutive_failures = Some(mf);
        if let Some(ft) = fail_timeout {
            upstream.circuit_break_open_duration = Some(ft);
        }
    }
    upstream.slow_start = slow_start;

    if !addrs.is_empty() {
        upstream.addrs = addrs;
        if !backup_addrs.is_empty() {
            let backup_name =
                unique_name(&config.upstreams, &format!("{name}_backup"));
            config.upstreams.insert(
                backup_name.clone(),
                UpstreamConf {
                    addrs: backup_addrs,
                    algo: upstream.algo.clone(),
                    idle_timeout: upstream.idle_timeout,
                    ..Default::default()
                },
            );
            backup_upstreams.insert(name.clone(), backup_name);
        }
        config.upstreams.insert(name, upstream);
    } else if !backup_addrs.is_empty() {
        upstream.addrs = backup_addrs;
        config.upstreams.insert(name, upstream);
    }
    keepalive
}

pub(in crate::import) fn ensure_proxy_upstream(
    target: &str,
    config: &mut PingapConfig,
) -> (String, Option<String>) {
    let (authority, addr, sni, target_path) =
        split_proxy_target_with_path(target);
    let sanitized = sanitize_id(&authority, "backend");
    if config.upstreams.contains_key(&authority) {
        return (authority, target_path);
    }
    if config.upstreams.contains_key(&sanitized) {
        return (sanitized, target_path);
    }
    config.upstreams.insert(
        sanitized.clone(),
        UpstreamConf {
            addrs: vec![addr],
            sni,
            ..Default::default()
        },
    );
    (sanitized, target_path)
}

pub(super) fn apply_proxy_ssl_to_upstream(
    ssl: &ProxySslSettings,
    up: &mut UpstreamConf,
) {
    if let Some(v) = ssl.verify_cert {
        up.verify_cert = Some(v);
    }
    if let Some(sni) = &ssl.sni {
        up.sni = Some(sni.clone());
    }
    if let Some(ca) = &ssl.ca {
        up.ca = Some(ca.clone());
    }
    if let (Some(cert), Some(key)) = (&ssl.client_cert, &ssl.client_key) {
        up.client_cert = Some(cert.clone());
        up.client_key = Some(key.clone());
    }
}
