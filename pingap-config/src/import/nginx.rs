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

//! Full Nginx-to-Pingap translator supporting `http`, `stream`, `server`,
//! `location`, `upstream`, hierarchical inheritance, plugins, and actionable
//! migration diagnostics.

use super::nginx_load::{
    expand_inline_includes, load_htpasswd, load_nginx_from_files,
    load_nginx_from_path,
};
use super::nginx_parse::{NginxItem, parse_nginx_ast};
use super::nginx_stream::collect_nginx_stream_block;
use super::{
    ImportResult, format_compact_bytesize, format_compact_duration,
    format_import_result, insert_or_merge_server, insert_or_reuse_plugin,
    parse_nginx_duration, parse_nginx_size, sanitize_id,
    split_proxy_target_with_path, unique_name,
};
use crate::{
    CertificateConf, LocationConf, PingapConfig, Result, ServerConf,
    UpstreamConf,
};
use bytesize::ByteSize;
use pingap_util::IpRules;
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;
use toml::Value;

const SUPPORTED_NGINX_HEADER_VARS: &[&str] = &[
    "$hostname",
    "$host",
    "$scheme",
    "$remote_addr",
    "$remote_port",
    "$server_addr",
    "$server_port",
    "$proxy_add_x_forwarded_for",
    "$upstream_addr",
    "$ja4",
    "$client_ip",
    "$forwarded_proto",
    "$forwarded_host",
    "$forwarded_port",
    "$tls_server_name",
    "$tls_client_subject",
    "$tls_client_fingerprint",
    "$tls_client_serial",
    "$tls_client_verified",
    "$proxy_protocol_alpn",
    "$proxy_protocol_authority",
    "$proxy_protocol_unique_id",
    "$proxy_protocol_netns",
    "$proxy_protocol_tls_version",
    "$proxy_protocol_tls_cn",
    "$proxy_protocol_tls_cipher",
    "$proxy_protocol_aws_vpce_id",
    "$llm_model",
];

const BENIGN_HTTP_DIRECTIVES: &[&str] = &[
    "sendfile",
    "tcp_nopush",
    "tcp_nodelay",
    "types_hash_max_size",
    "types_hash_bucket_size",
    "server_names_hash_bucket_size",
    "server_names_hash_max_size",
    "variables_hash_max_size",
    "variables_hash_bucket_size",
    "server_tokens",
    "proxy_http_version",
    "proxy_buffering",
    "proxy_buffers",
    "proxy_buffer_size",
    "proxy_busy_buffers_size",
    "proxy_temp_file_write_size",
    "proxy_request_buffering",
    "proxy_redirect",
    "proxy_cache_key",
    "proxy_cache_valid_min_uses",
    "proxy_cache_revalidate",
    "proxy_ignore_headers",
    "ssl_session_cache",
    "ssl_session_timeout",
    "ssl_session_tickets",
    "ssl_prefer_server_ciphers",
    "ssl_dhparam",
    "ssl_ecdh_curve",
    "ssl_buffer_size",
    "gzip_vary",
    "gzip_proxied",
    "gzip_http_version",
    "gzip_buffers",
    "gzip_disable",
    "open_file_cache",
    "open_file_cache_valid",
    "open_file_cache_min_uses",
    "open_file_cache_errors",
    "reset_timedout_connection",
    "ignore_invalid_headers",
    "underscores_in_headers",
    "merge_slashes",
    "msie_padding",
    "keepalive_timeout",
    "client_body_timeout",
    "client_header_timeout",
    "client_body_buffer_size",
    "client_header_buffer_size",
    "large_client_header_buffers",
    "output_buffers",
    "postpone_output",
    "lingering_close",
    "lingering_time",
    "lingering_timeout",
    "log_not_found",
    "etag",
    "if_modified_since",
    "absolute_redirect",
    "port_in_redirect",
    "server_name_in_redirect",
    "recursive_error_pages",
    "proxy_intercept_errors",
    "proxy_ssl_session_reuse",
];

/// Translates an Nginx configuration string (`nginx.conf` or `conf.d/*.conf`)
/// into a draft Pingap TOML configuration plus conversion warnings.
pub fn convert_nginx_to_toml(input: &str) -> Result<ImportResult> {
    let ast = parse_nginx_ast(input)?;
    let mut warnings = Vec::new();
    let expanded = expand_inline_includes(ast, &mut warnings);
    translate_nginx_ast(expanded, Vec::new(), None, warnings)
}

/// Translates an Nginx root configuration together with an in-memory map of
/// referenced files (`include` targets, `.htpasswd`, etc.).
pub fn convert_nginx_with_files_to_toml(
    input: &str,
    files: &BTreeMap<String, String>,
) -> Result<ImportResult> {
    let loaded = load_nginx_from_files(input, files)?;
    translate_nginx_ast(
        loaded.items,
        Vec::new(),
        Some(&loaded.files),
        loaded.warnings,
    )
}

/// Translates an Nginx configuration file or directory (`nginx.conf`,
/// `conf.d/`, or `sites-enabled/`), recursively resolving `include` globs
/// from disk.
pub fn convert_nginx_path_to_toml(path: &Path) -> Result<ImportResult> {
    let (expanded, base_dirs, warnings) = load_nginx_from_path(path)?;
    translate_nginx_ast(expanded, base_dirs, None, warnings)
}

pub(super) struct NginxListenSpec {
    pub addr: String,
    pub ssl: bool,
    pub http2: bool,
    pub http3: bool,
    pub udp: bool,
    pub proxy_protocol: bool,
    pub reuse_port: bool,
    pub fastopen: Option<usize>,
    pub tcp_idle: Option<Duration>,
    pub tcp_interval: Option<Duration>,
    pub tcp_probe_count: Option<usize>,
}

fn normalize_nginx_listen_addr(raw: &str, ssl: bool) -> String {
    let raw = raw.trim();
    let default_port = if ssl { "443" } else { "80" };
    if raw.is_empty() || raw == "*" {
        return format!("0.0.0.0:{default_port}");
    }
    if raw.starts_with("unix:") {
        return raw.to_string();
    }
    if let Some(port) = raw.strip_prefix("*:") {
        let port = if port.is_empty() { default_port } else { port };
        return format!("0.0.0.0:{port}");
    }
    if raw.chars().all(|c| c.is_ascii_digit()) {
        return format!("0.0.0.0:{raw}");
    }
    if raw.starts_with('[') {
        return if raw.contains("]:") {
            raw.to_string()
        } else {
            format!("{raw}:{default_port}")
        };
    }
    if raw.matches(':').count() > 1 {
        return format!("[{raw}]:{default_port}");
    }
    if raw.contains(':') {
        raw.to_string()
    } else {
        format!("{raw}:{default_port}")
    }
}

fn is_nginx_listen_param(arg: &str) -> bool {
    matches!(
        arg,
        "default_server"
            | "default"
            | "ssl"
            | "http2"
            | "http3"
            | "quic"
            | "udp"
            | "reuseport"
            | "proxy_protocol"
            | "deferred"
            | "bind"
    ) || arg.starts_with("ipv6only=")
        || arg.starts_with("backlog=")
        || arg.starts_with("rcvbuf=")
        || arg.starts_with("sndbuf=")
        || arg.starts_with("so_keepalive=")
        || arg.starts_with("fastopen=")
}

fn parse_so_keepalive(
    val: &str,
) -> (Option<Duration>, Option<Duration>, Option<usize>) {
    let parts: Vec<&str> = val.split(':').collect();
    if parts.len() != 3 {
        return (None, None, None);
    }
    let idle =
        parse_nginx_duration(parts[0]).filter(|d| *d >= Duration::from_secs(1));
    let interval =
        parse_nginx_duration(parts[1]).filter(|d| *d >= Duration::from_secs(1));
    let count = parts[2]
        .parse::<usize>()
        .ok()
        .filter(|c| (1..=16).contains(c));
    (idle, interval, count)
}

pub(super) fn parse_nginx_listen_details(args: &[String]) -> NginxListenSpec {
    let ssl = args.iter().any(|arg| arg == "ssl");
    let http2 = args.iter().any(|arg| arg == "http2");
    let http3 = args
        .iter()
        .any(|arg| matches!(arg.as_str(), "http3" | "quic"));
    let udp = args.iter().any(|arg| arg == "udp");
    let proxy_protocol = args.iter().any(|arg| arg == "proxy_protocol");
    let reuse_port = args.iter().any(|arg| arg == "reuseport");
    let fastopen = args
        .iter()
        .find_map(|arg| arg.strip_prefix("fastopen="))
        .and_then(|v| v.parse::<usize>().ok());
    let (tcp_idle, tcp_interval, tcp_probe_count) = args
        .iter()
        .find_map(|arg| arg.strip_prefix("so_keepalive="))
        .map(parse_so_keepalive)
        .unwrap_or((None, None, None));
    let raw = args
        .iter()
        .map(String::as_str)
        .find(|arg| !is_nginx_listen_param(arg))
        .unwrap_or("");
    NginxListenSpec {
        addr: normalize_nginx_listen_addr(raw, ssl),
        ssl,
        http2,
        http3,
        udp,
        proxy_protocol,
        reuse_port,
        fastopen,
        tcp_idle,
        tcp_interval,
        tcp_probe_count,
    }
}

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

pub(super) fn collect_nginx_upstream_with_backup(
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

pub(super) fn ensure_proxy_upstream(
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

#[derive(Default)]
pub(super) struct NginxIpAcl {
    pub allow_ips: Option<Vec<String>>,
    pub deny_ips: Option<Vec<String>>,
    pub deny_all_only: bool,
}

pub(super) fn compile_nginx_ip_acl(
    rules: &[(bool, String)],
    label: &str,
    warnings: &mut Vec<String>,
) -> NginxIpAcl {
    if rules.is_empty() {
        return NginxIpAcl::default();
    }
    let mut allows = Vec::new();
    let mut denies = Vec::new();
    let mut saw_deny_all = false;
    let mut saw_allow_before_deny = false;
    let mut has_allow_all = false;

    for (is_allow, raw) in rules {
        if raw == "all" {
            if *is_allow {
                has_allow_all = true;
            } else {
                saw_deny_all = true;
            }
            break;
        }
        if IpRules::try_new(&[raw.as_str()]).is_err() {
            warnings.push(format!(
                "nginx {label}: invalid IP/CIDR '{raw}' skipped"
            ));
            continue;
        }
        if *is_allow {
            allows.push(raw.clone());
        } else {
            if !allows.is_empty() {
                saw_allow_before_deny = true;
            }
            denies.push(raw.clone());
        }
    }

    if saw_allow_before_deny {
        warnings.push(format!(
            "nginx {label}: 'allow' rule before 'deny' rule differs from Pingap's deny-wins-over-allow evaluation; verify IP rules"
        ));
    }
    if saw_deny_all && allows.is_empty() && denies.is_empty() {
        return NginxIpAcl {
            allow_ips: None,
            deny_ips: None,
            deny_all_only: true,
        };
    }
    let allow_ips = if saw_deny_all && !has_allow_all && !allows.is_empty() {
        Some(allows)
    } else {
        None
    };
    let deny_ips = (!denies.is_empty()).then_some(denies);
    NginxIpAcl {
        allow_ips,
        deny_ips,
        deny_all_only: false,
    }
}

#[derive(Clone, Default)]
pub(super) struct NginxTlsSpec {
    pub certs: Vec<(String, String)>,
    pending_certs: Vec<String>,
    pending_keys: Vec<String>,
    pub protocols: Vec<String>,
    pub ciphers: Option<String>,
    pub ciphersuites: Option<String>,
    pub stapling: Option<bool>,
    pub client_ca: Option<String>,
    pub verify_client: Option<String>,
    pub client_crl: Option<String>,
}

impl NginxTlsSpec {
    pub fn apply_directive(&mut self, key: &str, args: &[String]) -> bool {
        match key {
            "ssl_certificate" => {
                if let Some(p) = args.first() {
                    self.pending_certs.push(p.clone());
                    self.pair_certs();
                }
                true
            },
            "ssl_certificate_key" => {
                if let Some(p) = args.first() {
                    self.pending_keys.push(p.clone());
                    self.pair_certs();
                }
                true
            },
            "ssl_protocols" => {
                self.protocols = args.to_vec();
                true
            },
            "ssl_ciphers" => {
                if let Some(c) = args.first() {
                    self.ciphers = Some(c.clone());
                }
                true
            },
            "ssl_conf_command" => {
                if args.first().map(String::as_str) == Some("Ciphersuites")
                    && let Some(cs) = args.get(1)
                {
                    self.ciphersuites = Some(cs.clone());
                }
                true
            },
            "ssl_stapling" => {
                if let Some(v) = args.first() {
                    self.stapling = Some(v == "on");
                }
                true
            },
            "ssl_client_certificate" => {
                if let Some(p) = args.first() {
                    self.client_ca = Some(p.clone());
                }
                true
            },
            "ssl_verify_client" => {
                if let Some(v) = args.first() {
                    self.verify_client = Some(v.clone());
                }
                true
            },
            "ssl_crl" => {
                if let Some(p) = args.first() {
                    self.client_crl = Some(p.clone());
                }
                true
            },
            _ => false,
        }
    }

    fn pair_certs(&mut self) {
        while !self.pending_certs.is_empty() && !self.pending_keys.is_empty() {
            let cert = self.pending_certs.remove(0);
            let key = self.pending_keys.remove(0);
            self.certs.push((cert, key));
        }
    }
}

pub(super) fn parse_ssl_protocols_minmax(
    protocols: &[String],
) -> (Option<String>, Option<String>) {
    let mut mapped = Vec::new();
    for proto in protocols {
        let norm = match proto.to_ascii_lowercase().as_str() {
            "tlsv1" => "tlsv1",
            "tlsv1.1" => "tlsv1.1",
            "tlsv1.2" => "tlsv1.2",
            "tlsv1.3" => "tlsv1.3",
            _ => continue,
        };
        if !mapped.contains(&norm) {
            mapped.push(norm);
        }
    }
    if mapped.is_empty() {
        return (None, None);
    }
    let rank = |p: &str| match p {
        "tlsv1" => 1,
        "tlsv1.1" => 2,
        "tlsv1.2" => 3,
        "tlsv1.3" => 4,
        _ => 0,
    };
    mapped.sort_by_key(|p| rank(p));
    let min_v = mapped.first().copied().unwrap_or("tlsv1.2");
    let max_v = mapped.last().copied().unwrap_or("tlsv1.3");
    if min_v == "tlsv1.2" && max_v == "tlsv1.3" {
        return (None, None);
    }
    (Some(min_v.to_string()), Some(max_v.to_string()))
}

pub(super) fn parse_log_format_directive(
    args: &[String],
) -> Option<(String, bool)> {
    let name = args.first()?.clone();
    let mut rest = &args[1..];
    let mut is_json = false;
    if rest.first().is_some_and(|v| v == "escape=json") {
        is_json = true;
        rest = &rest[1..];
    }
    let joined = rest.join(" ");
    if joined.trim_start().starts_with('{') {
        is_json = true;
    }
    Some((name, is_json))
}

pub(super) fn format_access_log_value(
    args: &[String],
    log_formats: &HashMap<String, bool>,
) -> Option<Option<String>> {
    let first = args.first()?.as_str();
    if first == "off" {
        return Some(None);
    }
    let format_name = args.get(1).map(String::as_str).unwrap_or("combined");
    let preset = if log_formats.get(format_name) == Some(&true)
        || format_name.eq_ignore_ascii_case("json")
    {
        "json"
    } else if matches!(
        format_name,
        "combined" | "common" | "short" | "tiny" | "json"
    ) {
        format_name
    } else {
        "combined"
    };
    if matches!(first, "/dev/stdout" | "stdout") {
        Some(Some(format!("stdout {preset}")))
    } else if matches!(first, "/dev/stderr" | "stderr") {
        Some(Some(format!("stderr {preset}")))
    } else {
        Some(Some(format!("{first} {preset}")))
    }
}

#[derive(Clone)]
struct NginxLimitReqZone {
    tag: String,
    key: Option<String>,
    max: i64,
    interval: String,
}

#[derive(Clone)]
struct NginxLimitConnZone {
    tag: String,
    key: Option<String>,
}

#[derive(Clone)]
struct NginxLimitReqApplied {
    zone: String,
    burst: Option<i64>,
}

#[derive(Clone)]
struct NginxLimitConnApplied {
    zone: String,
    max: i64,
}

#[derive(Clone, Default)]
struct NginxResolverConf {
    dns_server: Option<String>,
    update_frequency: Option<Duration>,
    ipv4_only: Option<bool>,
}

struct NginxHttpContext {
    log_formats: HashMap<String, bool>,
    cache_zones: HashMap<String, String>,
    limit_req_zones: HashMap<String, NginxLimitReqZone>,
    limit_conn_zones: HashMap<String, NginxLimitConnZone>,
    resolver: Option<NginxResolverConf>,
    backup_upstreams: HashMap<String, String>,
    total_upstream_keepalive: usize,
    base_dirs: Vec<PathBuf>,
    virtual_files: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Default)]
struct ProxySslSettings {
    verify_cert: Option<bool>,
    sni: Option<String>,
    ca: Option<String>,
    client_cert: Option<String>,
    client_key: Option<String>,
}

#[derive(Clone, Default)]
struct GzipBrotliSettings {
    gzip_enabled: Option<bool>,
    gzip_level: Option<i64>,
    br_enabled: Option<bool>,
    br_level: Option<i64>,
    gunzip: bool,
    min_length: Option<i64>,
    types: Option<Vec<String>>,
    gzip_static: Option<bool>,
    brotli_static: Option<bool>,
}

#[derive(Clone)]
struct NginxScopedSettings {
    client_max_body_size: Option<Option<ByteSize>>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    max_retries: Option<u8>,
    max_retry_window: Option<Duration>,
    retry_status_codes: Option<String>,
    retry_non_idempotent: Option<bool>,
    proxy_set_headers: Vec<(String, String)>,
    add_headers: Vec<(String, String)>,
    add_header_always: bool,
    hide_headers: Vec<String>,
    proxy_ssl: ProxySslSettings,
    root: Option<String>,
    index: Vec<String>,
    autoindex: Option<bool>,
    charset: Option<String>,
    expires: Option<Option<Duration>>,
    default_type: Option<String>,
    compression: GzipBrotliSettings,
    ip_rules: Vec<(bool, String)>,
    auth_basic_realm: Option<Option<String>>,
    auth_basic_user_file: Option<String>,
    auth_request: Option<Option<String>>,
    auth_request_headers: Vec<String>,
    limit_reqs: Vec<NginxLimitReqApplied>,
    limit_req_status: Option<u16>,
    limit_conns: Vec<NginxLimitConnApplied>,
    limit_conn_status: Option<u16>,
    limit_rate: Option<ByteSize>,
    limit_rate_after: Option<ByteSize>,
    cache_zone: Option<Option<String>>,
    cache_default_ttl: Option<Duration>,
    cache_status_ttl: Vec<(u16, Duration)>,
    cache_use_stale: Vec<String>,
    cache_lock: Option<bool>,
    cache_lock_age: Option<Duration>,
    cache_lock_timeout: Option<Duration>,
    cache_min_uses: Option<u16>,
    cache_bypass_headers: Vec<String>,
    cache_bypass_cookies: Vec<String>,
    slice_size: Option<ByteSize>,
    sub_filters: Vec<String>,
    sub_filter_once: bool,
    sub_filter_types: Vec<String>,
    access_log: Option<Option<String>>,
    tls: NginxTlsSpec,
    keepalive_requests: Option<u32>,
    downstream_read_timeout: Option<Duration>,
    downstream_write_timeout: Option<Duration>,
    h2_max_concurrent_streams: Option<u32>,
    error_pages: Vec<(Vec<String>, String)>,
}

impl Default for NginxScopedSettings {
    fn default() -> Self {
        Self {
            client_max_body_size: None,
            connect_timeout: None,
            read_timeout: None,
            write_timeout: None,
            max_retries: None,
            max_retry_window: None,
            retry_status_codes: None,
            retry_non_idempotent: None,
            proxy_set_headers: Vec::new(),
            add_headers: Vec::new(),
            add_header_always: false,
            hide_headers: Vec::new(),
            proxy_ssl: ProxySslSettings::default(),
            root: None,
            index: Vec::new(),
            autoindex: None,
            charset: None,
            expires: None,
            default_type: None,
            compression: GzipBrotliSettings::default(),
            ip_rules: Vec::new(),
            auth_basic_realm: None,
            auth_basic_user_file: None,
            auth_request: None,
            auth_request_headers: Vec::new(),
            limit_reqs: Vec::new(),
            limit_req_status: None,
            limit_conns: Vec::new(),
            limit_conn_status: None,
            limit_rate: None,
            limit_rate_after: None,
            cache_zone: None,
            cache_default_ttl: None,
            cache_status_ttl: Vec::new(),
            cache_use_stale: Vec::new(),
            cache_lock: None,
            cache_lock_age: None,
            cache_lock_timeout: None,
            cache_min_uses: None,
            cache_bypass_headers: Vec::new(),
            cache_bypass_cookies: Vec::new(),
            slice_size: None,
            sub_filters: Vec::new(),
            sub_filter_once: true,
            sub_filter_types: Vec::new(),
            access_log: None,
            tls: NginxTlsSpec::default(),
            keepalive_requests: None,
            downstream_read_timeout: None,
            downstream_write_timeout: None,
            h2_max_concurrent_streams: None,
            error_pages: Vec::new(),
        }
    }
}

#[derive(Default)]
struct ScopeOverrides {
    local_proxy_set_headers: Vec<(String, String)>,
    local_add_headers: Vec<(String, String)>,
    local_add_header_always: bool,
    local_ip_rules: Vec<(bool, String)>,
    local_error_pages: Vec<(Vec<String>, String)>,
    local_sub_filters: Vec<String>,
}

impl ScopeOverrides {
    fn new() -> Self {
        Self {
            local_proxy_set_headers: Vec::new(),
            local_add_headers: Vec::new(),
            local_add_header_always: false,
            local_ip_rules: Vec::new(),
            local_error_pages: Vec::new(),
            local_sub_filters: Vec::new(),
        }
    }

    fn apply_to(&mut self, settings: &mut NginxScopedSettings) {
        if !self.local_proxy_set_headers.is_empty() {
            settings.proxy_set_headers =
                std::mem::take(&mut self.local_proxy_set_headers);
        }
        if !self.local_add_headers.is_empty() {
            settings.add_headers = std::mem::take(&mut self.local_add_headers);
            settings.add_header_always =
                std::mem::take(&mut self.local_add_header_always);
        }
        if !self.local_ip_rules.is_empty() {
            settings.ip_rules = std::mem::take(&mut self.local_ip_rules);
        }
        if !self.local_error_pages.is_empty() {
            settings.error_pages = std::mem::take(&mut self.local_error_pages);
        }
        if !self.local_sub_filters.is_empty() {
            settings.sub_filters = std::mem::take(&mut self.local_sub_filters);
        }
    }
}

fn map_limit_zone_key(
    raw_key: &str,
    zone_name: &str,
    warnings: &mut Vec<String>,
) -> Option<(String, Option<String>)> {
    match raw_key {
        "$binary_remote_addr" | "$remote_addr" | "$client_ip" => {
            Some(("ip".to_string(), None))
        },
        other if other.starts_with("$http_") => {
            let hdr = other.trim_start_matches("$http_").replace('_', "-");
            (!hdr.is_empty()).then(|| ("header".to_string(), Some(hdr)))
        },
        other if other.starts_with("$cookie_") => {
            let ck = other.trim_start_matches("$cookie_").to_string();
            (!ck.is_empty()).then(|| ("cookie".to_string(), Some(ck)))
        },
        other if other.starts_with("$arg_") => {
            let q = other.trim_start_matches("$arg_").to_string();
            (!q.is_empty()).then(|| ("query".to_string(), Some(q)))
        },
        other => {
            warnings.push(format!(
                "nginx limit zone '{zone_name}': key '{other}' mapped to 'ip' (Pingap supports ip, header, cookie, query, ja4, ip_ja4)"
            ));
            Some(("ip".to_string(), None))
        },
    }
}

fn parse_limit_req_zone(
    args: &[String],
    ctx: &mut NginxHttpContext,
    warnings: &mut Vec<String>,
) {
    let Some(raw_key) = args.first() else {
        return;
    };
    let mut zone_name = None;
    let mut rate = None;
    for arg in &args[1..] {
        if let Some(z) = arg.strip_prefix("zone=") {
            let name = z.split(':').next().unwrap_or(z).trim();
            if !name.is_empty() {
                zone_name = Some(name.to_string());
            }
        } else if let Some(r) = arg.strip_prefix("rate=") {
            if let Some(n) = r.strip_suffix("r/s") {
                rate = n.parse::<i64>().ok().map(|v| (v, "1s".to_string()));
            } else if let Some(n) = r.strip_suffix("r/m") {
                rate = n.parse::<i64>().ok().map(|v| (v, "1m".to_string()));
            }
        }
    }
    if let (Some(name), Some((max, interval))) = (zone_name, rate)
        && let Some((tag, key)) = map_limit_zone_key(raw_key, &name, warnings)
    {
        ctx.limit_req_zones.insert(
            name,
            NginxLimitReqZone {
                tag,
                key,
                max,
                interval,
            },
        );
    }
}

fn parse_limit_conn_zone(
    args: &[String],
    ctx: &mut NginxHttpContext,
    warnings: &mut Vec<String>,
) {
    let Some(raw_key) = args.first() else {
        return;
    };
    let Some(zone_name) = args
        .iter()
        .skip(1)
        .find_map(|a| a.strip_prefix("zone="))
        .map(|z| z.split(':').next().unwrap_or(z).trim().to_string())
        .filter(|n| !n.is_empty())
    else {
        return;
    };
    if let Some((tag, key)) = map_limit_zone_key(raw_key, &zone_name, warnings)
    {
        ctx.limit_conn_zones
            .insert(zone_name, NginxLimitConnZone { tag, key });
    }
}

fn parse_proxy_cache_path(
    args: &[String],
    ctx: &mut NginxHttpContext,
    warnings: &mut Vec<String>,
) {
    let Some(dir) = args.first() else {
        return;
    };
    let mut zone_name = None;
    let mut params = Vec::new();
    for arg in &args[1..] {
        if let Some(z) = arg.strip_prefix("keys_zone=") {
            zone_name = z.split(':').next().map(str::to_string);
        } else if let Some(lvl) = arg.strip_prefix("levels=") {
            let valid_parts: Vec<u32> = lvl
                .split(':')
                .filter_map(|p| p.parse::<u32>().ok())
                .filter(|v| (1..=3).contains(v))
                .take(2)
                .collect();
            if lvl.split(':').count() > 2 || valid_parts.is_empty() {
                warnings.push(format!(
                    "nginx proxy_cache_path({dir}): 'levels={lvl}' truncated/adjusted (Pingap file cache supports up to 2 levels of 1..=3)"
                ));
            }
            if !valid_parts.is_empty() {
                let joined: Vec<String> =
                    valid_parts.iter().map(|v| v.to_string()).collect();
                params.push(format!("levels={}", joined.join(":")));
            }
        } else if let Some(inact) = arg.strip_prefix("inactive=")
            && let Some(d) = parse_nginx_duration(inact)
            && !d.is_zero()
        {
            params.push(format!("inactive={}", format_compact_duration(d)));
        } else if let Some(msz) = arg.strip_prefix("max_size=")
            && let Some(sz) = parse_nginx_size(msz)
            && sz.as_u64() > 0
        {
            params.push(format!("max_size={}", format_compact_bytesize(sz)));
        }
    }
    if let Some(name) = zone_name {
        let full = if params.is_empty() {
            dir.clone()
        } else {
            format!("{dir}?{}", params.join("&"))
        };
        ctx.cache_zones.insert(name, full);
    }
}

fn parse_resolver_directive(args: &[String]) -> NginxResolverConf {
    let mut conf = NginxResolverConf::default();
    for arg in args {
        if let Some(v) = arg.strip_prefix("valid=") {
            conf.update_frequency =
                parse_nginx_duration(v).filter(|d| !d.is_zero());
        } else if arg == "ipv6=off" {
            conf.ipv4_only = Some(true);
        } else if arg.starts_with("ipv6=") {
            continue;
        } else if conf.dns_server.is_none() {
            conf.dns_server = Some(arg.clone());
        }
    }
    conf
}

fn parse_log_level(raw: &str) -> Option<String> {
    match raw.to_ascii_lowercase().as_str() {
        "debug" => Some("debug".to_string()),
        "info" | "notice" => Some("info".to_string()),
        "warn" => Some("warn".to_string()),
        "error" | "crit" | "alert" | "emerg" => Some("error".to_string()),
        _ => None,
    }
}

fn apply_top_level_basic_directive(
    args: &[String],
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) -> bool {
    let key = args.first().map(String::as_str).unwrap_or_default();
    match key {
        "pid" => {
            if let Some(p) = args.get(1) {
                config.basic.pid_file = Some(p.clone());
            }
            true
        },
        "user" => {
            if let Some(u) = args.get(1) {
                config.basic.user = Some(u.clone());
            }
            if let Some(g) = args.get(2) {
                config.basic.group = Some(g.clone());
            }
            true
        },
        "working_directory" => {
            if let Some(d) = args.get(1) {
                config.basic.working_directory = Some(d.clone());
            }
            true
        },
        "worker_processes" => {
            if let Some(v) = args.get(1) {
                if let Ok(n) = v.parse::<usize>()
                    && n > 0
                {
                    config.basic.threads = Some(n);
                } else if v == "auto" {
                    warnings.push(
                        "nginx 'worker_processes auto;' noted (Pingap leaves basic.threads unset at 1; tune [basic].threads per workload)"
                            .to_string(),
                    );
                }
            }
            true
        },
        "worker_shutdown_timeout" => {
            if let Some(d) = args.get(1).and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                config.basic.graceful_shutdown_timeout = Some(d);
            }
            true
        },
        "error_log" => {
            if let Some(path) = args.get(1)
                && !matches!(path.as_str(), "off" | "stderr" | "/dev/null")
                && !path.starts_with("syslog:")
            {
                config.basic.error_log = Some(path.clone());
            }
            if let Some(lvl) = args.get(2).and_then(|v| parse_log_level(v)) {
                config.basic.log_level = Some(lvl);
            }
            true
        },
        "worker_rlimit_nofile"
        | "daemon"
        | "master_process"
        | "pcre_jit"
        | "thread_pool"
        | "env" => true,
        _ => false,
    }
}

fn apply_realip_directive(
    key: &str,
    args: &[String],
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) -> bool {
    match key {
        "set_real_ip_from" => {
            if let Some(cidr) = args.first() {
                if IpRules::try_new(&[cidr.as_str()]).is_ok() {
                    let list = config
                        .basic
                        .trusted_proxies
                        .get_or_insert_with(Vec::new);
                    if !list.contains(cidr) {
                        list.push(cidr.clone());
                    }
                } else {
                    warnings.push(format!(
                        "nginx set_real_ip_from '{cidr}' is not a valid IP/CIDR for basic.trusted_proxies; skipped"
                    ));
                }
            }
            true
        },
        "real_ip_header" => {
            if let Some(hdr) = args.first() {
                let lower = hdr.to_ascii_lowercase();
                if !matches!(
                    lower.as_str(),
                    "x-forwarded-for" | "x-real-ip" | "proxy_protocol"
                ) {
                    warnings.push(format!(
                        "nginx 'real_ip_header {hdr}' noted: Pingap resolves $client_ip from X-Forwarded-For / X-Real-IP via basic.trusted_proxies"
                    ));
                }
            }
            true
        },
        "real_ip_recursive" => true,
        _ => false,
    }
}

fn explain_unsupported_nginx_directive(scope: &str, args: &[String]) -> String {
    let joined = args.join(" ");
    let key = args.first().map(String::as_str).unwrap_or_default();
    let hint = match key {
        "fastcgi_pass" | "uwsgi_pass" | "scgi_pass" | "memcached_pass" => {
            "Pingap only proxies HTTP/HTTPS/gRPC/TCP/UDP; expose via an HTTP/TCP sidecar"
        },
        k if k.starts_with("fastcgi_")
            || k.starts_with("uwsgi_")
            || k.starts_with("scgi_") =>
        {
            "CGI/FastCGI/uWSGI parameters have no equivalent in Pingap"
        },
        k if k.contains("lua") || k.starts_with("js_") => {
            "embedded Lua/njs scripts require rewriting as Pingap plugins or an upstream service"
        },
        "geo" | "geoip_country" | "geoip_city" | "geoip2" => {
            "use Pingap 'geo_restriction' plugin (requires geo feature) or 'ip_restriction'"
        },
        "split_clients" => {
            "use Pingap 'traffic_splitting' plugin for weighted traffic splits"
        },
        "image_filter"
        | "image_filter_buffer"
        | "image_filter_jpeg_quality" => {
            "use Pingap 'image_optim' plugin (requires imageoptim feature)"
        },
        "set" => {
            "runtime Nginx variables (`set`) are not evaluated dynamically; use static header/rewrite/match rules"
        },
        "try_files" => {
            "non-SPA try_files requires explicit location routes or directory 'fallback' configuration"
        },
        "if" => {
            "arbitrary Nginx 'if' blocks require manual conversion to location match_* predicates or plugins"
        },
        "proxy_cookie_domain" | "proxy_cookie_path" => {
            "Set-Cookie rewriting is not handled automatically; use 'response_headers' or backend config"
        },
        _ => "no direct Pingap equivalent; review manually",
    };
    format!("nginx {scope}: unsupported directive '{joined}' ({hint})")
}

fn apply_scoped_proxy_and_limits(
    key: &str,
    args: &[String],
    settings: &mut NginxScopedSettings,
    overrides: &mut ScopeOverrides,
) -> bool {
    match key {
        "client_max_body_size" => {
            if let Some(raw) = args.first() {
                if raw == "0" {
                    settings.client_max_body_size = Some(None);
                } else if let Some(sz) = parse_nginx_size(raw) {
                    settings.client_max_body_size = Some(Some(sz));
                }
            }
            true
        },
        "proxy_connect_timeout" => {
            if let Some(d) = args.first().and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                settings.connect_timeout = Some(d);
            }
            true
        },
        "proxy_read_timeout" => {
            if let Some(d) = args.first().and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                settings.read_timeout = Some(d);
            }
            true
        },
        "proxy_send_timeout" => {
            if let Some(d) = args.first().and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                settings.write_timeout = Some(d);
            }
            true
        },
        "proxy_next_upstream_tries" => {
            if let Some(n) = args.first().and_then(|v| v.parse::<u8>().ok()) {
                settings.max_retries = Some(n);
            }
            true
        },
        "proxy_next_upstream_timeout" => {
            if let Some(d) = args.first().and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                settings.max_retry_window = Some(d);
            }
            true
        },
        "proxy_next_upstream" => {
            apply_proxy_next_upstream(args, settings);
            true
        },
        "proxy_set_header" => {
            if let (Some(name), Some(val)) = (args.first(), args.get(1)) {
                overrides
                    .local_proxy_set_headers
                    .push((name.clone(), val.clone()));
            }
            true
        },
        "add_header" => {
            if let (Some(name), Some(val)) = (args.first(), args.get(1)) {
                overrides
                    .local_add_headers
                    .push((name.clone(), val.clone()));
                if args.get(2).map(String::as_str) == Some("always") {
                    overrides.local_add_header_always = true;
                }
            }
            true
        },
        "proxy_hide_header" => {
            if let Some(name) = args.first()
                && !settings
                    .hide_headers
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(name))
            {
                settings.hide_headers.push(name.clone());
            }
            true
        },
        "limit_rate" => {
            if let Some(sz) = args.first().and_then(|v| parse_nginx_size(v))
                && sz.as_u64() > 0
            {
                settings.limit_rate = Some(sz);
            }
            true
        },
        "limit_rate_after" => {
            if let Some(sz) = args.first().and_then(|v| parse_nginx_size(v)) {
                settings.limit_rate_after = Some(sz);
            }
            true
        },
        _ => false,
    }
}

fn apply_proxy_next_upstream(
    args: &[String],
    settings: &mut NginxScopedSettings,
) {
    let mut codes = Vec::new();
    for arg in args {
        match arg.as_str() {
            "off" => {
                settings.max_retries = Some(0);
                return;
            },
            "non_idempotent" => settings.retry_non_idempotent = Some(true),
            "http_500" => codes.push("500"),
            "http_502" => codes.push("502"),
            "http_503" => codes.push("503"),
            "http_504" => codes.push("504"),
            "http_403" => codes.push("403"),
            "http_404" => codes.push("404"),
            "http_429" => codes.push("429"),
            _ => {},
        }
    }
    if !codes.is_empty() {
        settings.retry_status_codes = Some(codes.join(","));
    }
}

fn apply_scoped_compression_and_static(
    key: &str,
    args: &[String],
    settings: &mut NginxScopedSettings,
) -> bool {
    match key {
        "gzip" => {
            if let Some(v) = args.first() {
                settings.compression.gzip_enabled = Some(v == "on");
            }
            true
        },
        "gzip_comp_level" => {
            if let Some(n) = args.first().and_then(|v| v.parse::<i64>().ok()) {
                settings.compression.gzip_level = Some(n.clamp(0, 9));
            }
            true
        },
        "gzip_min_length" => {
            if let Some(n) = args.first().and_then(|v| v.parse::<i64>().ok()) {
                settings.compression.min_length = Some(n.max(0));
            }
            true
        },
        "gzip_types" => {
            let types: Vec<String> = args
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            if !types.is_empty() {
                settings.compression.types = Some(types);
            }
            true
        },
        "gzip_static" => {
            if let Some(v) = args.first() {
                settings.compression.gzip_static = Some(v != "off");
            }
            true
        },
        "gunzip" => {
            if let Some(v) = args.first() {
                settings.compression.gunzip = v == "on";
            }
            true
        },
        "brotli" => {
            if let Some(v) = args.first() {
                settings.compression.br_enabled = Some(v == "on");
            }
            true
        },
        "brotli_comp_level" => {
            if let Some(n) = args.first().and_then(|v| v.parse::<i64>().ok()) {
                settings.compression.br_level = Some(n.clamp(0, 11));
            }
            true
        },
        "brotli_static" => {
            if let Some(v) = args.first() {
                settings.compression.brotli_static = Some(v != "off");
            }
            true
        },
        "brotli_min_length" => {
            if settings.compression.min_length.is_none()
                && let Some(n) =
                    args.first().and_then(|v| v.parse::<i64>().ok())
            {
                settings.compression.min_length = Some(n.max(0));
            }
            true
        },
        "brotli_types" => {
            if settings.compression.types.is_none() {
                let types: Vec<String> = args
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !types.is_empty() {
                    settings.compression.types = Some(types);
                }
            }
            true
        },
        "root" => {
            if let Some(dir) = args.first() {
                settings.root = Some(dir.clone());
            }
            true
        },
        "index" => {
            settings.index = args.to_vec();
            true
        },
        "autoindex" => {
            if let Some(v) = args.first() {
                settings.autoindex = Some(v == "on");
            }
            true
        },
        "charset" => {
            if let Some(c) = args.first()
                && c != "off"
            {
                settings.charset = Some(c.clone());
            }
            true
        },
        "expires" => {
            if let Some(v) = args.first() {
                if v == "off" {
                    settings.expires = Some(None);
                } else if v == "max" {
                    settings.expires =
                        Some(Some(Duration::from_secs(365 * 86_400)));
                } else if let Some(d) =
                    parse_nginx_duration(v.trim_start_matches("modified "))
                    && !d.is_zero()
                {
                    settings.expires = Some(Some(d));
                }
            }
            true
        },
        "default_type" => {
            if let Some(dt) = args.first() {
                settings.default_type = Some(dt.clone());
            }
            true
        },
        _ => false,
    }
}

fn apply_scoped_auth_and_limits(
    key: &str,
    args: &[String],
    settings: &mut NginxScopedSettings,
    overrides: &mut ScopeOverrides,
) -> bool {
    match key {
        "allow" | "deny" => {
            if let Some(ip) = args.first() {
                overrides.local_ip_rules.push((key == "allow", ip.clone()));
            }
            true
        },
        "auth_basic" => {
            if let Some(v) = args.first() {
                if v == "off" {
                    settings.auth_basic_realm = Some(None);
                } else {
                    settings.auth_basic_realm = Some(Some(v.clone()));
                }
            }
            true
        },
        "auth_basic_user_file" => {
            if let Some(p) = args.first() {
                settings.auth_basic_user_file = Some(p.clone());
            }
            true
        },
        "auth_request" => {
            if let Some(v) = args.first() {
                if v == "off" {
                    settings.auth_request = Some(None);
                } else {
                    settings.auth_request = Some(Some(v.clone()));
                }
            }
            true
        },
        "auth_request_set" => {
            if let Some(val) = args.get(1)
                && let Some(hdr) = val.strip_prefix("$upstream_http_")
            {
                let h = hdr.replace('_', "-");
                if !h.is_empty()
                    && !settings
                        .auth_request_headers
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(&h))
                {
                    settings.auth_request_headers.push(h);
                }
            }
            true
        },
        "limit_req" => {
            let mut zone = None;
            let mut burst = None;
            for arg in args {
                if let Some(z) = arg.strip_prefix("zone=") {
                    zone = Some(z.to_string());
                } else if let Some(b) = arg.strip_prefix("burst=") {
                    burst = b.parse::<i64>().ok();
                }
            }
            if let Some(zone) = zone {
                settings
                    .limit_reqs
                    .push(NginxLimitReqApplied { zone, burst });
            }
            true
        },
        "limit_req_status" => {
            if let Some(code) = args.first().and_then(|v| v.parse::<u16>().ok())
                && (400..=599).contains(&code)
            {
                settings.limit_req_status = Some(code);
            }
            true
        },
        "limit_conn" => {
            if let (Some(zone), Some(max)) = (
                args.first(),
                args.get(1).and_then(|v| v.parse::<i64>().ok()),
            ) {
                settings.limit_conns.push(NginxLimitConnApplied {
                    zone: zone.clone(),
                    max,
                });
            }
            true
        },
        "limit_conn_status" => {
            if let Some(code) = args.first().and_then(|v| v.parse::<u16>().ok())
                && (400..=599).contains(&code)
            {
                settings.limit_conn_status = Some(code);
            }
            true
        },
        _ => false,
    }
}

fn apply_scoped_cache_subfilter_and_ssl(
    key: &str,
    args: &[String],
    settings: &mut NginxScopedSettings,
    overrides: &mut ScopeOverrides,
) -> bool {
    match key {
        "proxy_cache" => {
            if let Some(z) = args.first() {
                if z == "off" {
                    settings.cache_zone = Some(None);
                } else {
                    settings.cache_zone = Some(Some(z.clone()));
                }
            }
            true
        },
        "proxy_cache_valid" => {
            apply_proxy_cache_valid(args, settings);
            true
        },
        "proxy_cache_use_stale" => {
            for arg in args {
                if arg != "off" && !settings.cache_use_stale.contains(arg) {
                    settings.cache_use_stale.push(arg.clone());
                }
            }
            true
        },
        "proxy_cache_lock" => {
            if let Some(v) = args.first() {
                settings.cache_lock = Some(v == "on");
            }
            true
        },
        "proxy_cache_lock_age" => {
            if let Some(d) = args.first().and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                settings.cache_lock_age = Some(d);
            }
            true
        },
        "proxy_cache_lock_timeout" => {
            if let Some(d) = args.first().and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                settings.cache_lock_timeout = Some(d);
            }
            true
        },
        "proxy_cache_min_uses" => {
            if let Some(n) = args.first().and_then(|v| v.parse::<u16>().ok())
                && (1..=1000).contains(&n)
            {
                settings.cache_min_uses = Some(n);
            }
            true
        },
        "proxy_cache_bypass" | "proxy_no_cache" => {
            for arg in args {
                if let Some(h) = arg.strip_prefix("$http_") {
                    let hdr = h.replace('_', "-");
                    if !hdr.is_empty()
                        && !settings.cache_bypass_headers.contains(&hdr)
                    {
                        settings.cache_bypass_headers.push(hdr);
                    }
                } else if let Some(c) = arg.strip_prefix("$cookie_")
                    && !c.is_empty()
                    && !settings.cache_bypass_cookies.contains(&c.to_string())
                {
                    settings.cache_bypass_cookies.push(c.to_string());
                }
            }
            true
        },
        "slice" => {
            if let Some(sz) = args.first().and_then(|v| parse_nginx_size(v))
                && sz.as_u64() > 0
            {
                settings.slice_size = Some(sz);
            }
            true
        },
        "sub_filter" | "subs_filter" => {
            if let (Some(pat), Some(rep)) = (args.first(), args.get(1)) {
                let mut flags = String::new();
                if key == "subs_filter" {
                    if let Some(f) = args.get(2) {
                        flags = format!(" {f}");
                    }
                } else if !settings.sub_filter_once {
                    flags = " g".to_string();
                }
                let q = |s: &str| {
                    if !s.contains('\'') {
                        format!("'{s}'")
                    } else {
                        format!("\"{}\"", s.replace('"', "\\\""))
                    }
                };
                overrides.local_sub_filters.push(format!(
                    "{key} {} {}{flags}",
                    q(pat),
                    q(rep)
                ));
            }
            true
        },
        "sub_filter_once" => {
            if let Some(v) = args.first() {
                settings.sub_filter_once = v != "off";
            }
            true
        },
        "sub_filter_types" => {
            settings.sub_filter_types = args
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            true
        },
        "proxy_ssl_verify" => {
            if let Some(v) = args.first() {
                settings.proxy_ssl.verify_cert = Some(v == "on");
            }
            true
        },
        "proxy_ssl_name" => {
            if let Some(s) = args.first()
                && !s.contains('$')
            {
                settings.proxy_ssl.sni = Some(s.clone());
            }
            true
        },
        "proxy_ssl_trusted_certificate" => {
            if let Some(ca) = args.first() {
                settings.proxy_ssl.ca = Some(ca.clone());
            }
            true
        },
        "proxy_ssl_certificate" => {
            if let Some(c) = args.first() {
                settings.proxy_ssl.client_cert = Some(c.clone());
            }
            true
        },
        "proxy_ssl_certificate_key" => {
            if let Some(k) = args.first() {
                settings.proxy_ssl.client_key = Some(k.clone());
            }
            true
        },
        "proxy_ssl_server_name" => true,
        _ => false,
    }
}

fn apply_proxy_cache_valid(
    args: &[String],
    settings: &mut NginxScopedSettings,
) {
    let Some(dur_str) = args.last() else {
        return;
    };
    let Some(dur) = parse_nginx_duration(dur_str) else {
        return;
    };
    if args.len() == 1 || args[..args.len() - 1].iter().any(|s| s == "any") {
        settings.cache_default_ttl = Some(dur);
        return;
    }
    for code_str in &args[..args.len() - 1] {
        if let Ok(code) = code_str.parse::<u16>()
            && (100..=599).contains(&code)
            && code != 304
        {
            if let Some(existing) = settings
                .cache_status_ttl
                .iter_mut()
                .find(|(c, _)| *c == code)
            {
                existing.1 = dur;
            } else {
                settings.cache_status_ttl.push((code, dur));
            }
        }
    }
}

fn apply_scoped_server_runtime_and_logs(
    key: &str,
    args: &[String],
    log_formats: &HashMap<String, bool>,
    settings: &mut NginxScopedSettings,
    overrides: &mut ScopeOverrides,
) -> bool {
    match key {
        "access_log" => {
            if let Some(val) = format_access_log_value(args, log_formats) {
                settings.access_log = Some(val);
            }
            true
        },
        "error_page" => {
            if args.len() >= 2 {
                let page = args[args.len() - 1].clone();
                let codes = args[..args.len() - 1].to_vec();
                overrides.local_error_pages.push((codes, page));
            }
            true
        },
        "keepalive_requests" => {
            if let Some(n) = args.first().and_then(|v| v.parse::<u32>().ok())
                && n > 0
            {
                settings.keepalive_requests = Some(n);
            }
            true
        },
        "send_timeout" => {
            if let Some(d) = args.first().and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                settings.downstream_write_timeout = Some(d);
            }
            true
        },
        "http2_max_concurrent_streams" => {
            if let Some(n) = args.first().and_then(|v| v.parse::<u32>().ok())
                && n > 0
            {
                settings.h2_max_concurrent_streams = Some(n);
            }
            true
        },
        other if settings.tls.apply_directive(other, args) => true,
        _ => false,
    }
}

fn try_apply_scoped_directive(
    args: &[String],
    log_formats: &HashMap<String, bool>,
    settings: &mut NginxScopedSettings,
    overrides: &mut ScopeOverrides,
) -> bool {
    let key = args.first().map(String::as_str).unwrap_or_default();
    let rest = &args[1..];
    BENIGN_HTTP_DIRECTIVES.contains(&key)
        || apply_scoped_proxy_and_limits(key, rest, settings, overrides)
        || apply_scoped_compression_and_static(key, rest, settings)
        || apply_scoped_auth_and_limits(key, rest, settings, overrides)
        || apply_scoped_cache_subfilter_and_ssl(key, rest, settings, overrides)
        || apply_scoped_server_runtime_and_logs(
            key,
            rest,
            log_formats,
            settings,
            overrides,
        )
}

fn collect_http_top_level(
    top_items: Vec<NginxItem>,
    config: &mut PingapConfig,
    ctx: &mut NginxHttpContext,
    warnings: &mut Vec<String>,
) -> (Vec<Vec<NginxItem>>, NginxScopedSettings) {
    let mut http_settings = NginxScopedSettings::default();
    let mut overrides = ScopeOverrides::new();
    let mut server_blocks = Vec::new();

    for item in top_items {
        match item {
            NginxItem::Block(head, body) => {
                match head.first().map(String::as_str) {
                    Some("upstream") => {
                        if let Some(ka) = collect_nginx_upstream_with_backup(
                            &head,
                            &body,
                            config,
                            &mut ctx.backup_upstreams,
                            warnings,
                        ) {
                            ctx.total_upstream_keepalive += ka;
                        }
                    },
                    Some("server") => server_blocks.push(body),
                    Some("types") => {},
                    Some("map") => {
                        let src = head.get(1).map(String::as_str).unwrap_or("");
                        if src != "$http_upgrade" {
                            warnings.push(format!(
                                "nginx map '{}' is not automatically evaluated; use location match_* predicates or plugins if routing depends on it",
                                head.join(" ")
                            ));
                        }
                    },
                    Some("events") => {
                        for ev in body {
                            if let NginxItem::Directive(ev_args) = ev {
                                let k = ev_args
                                    .first()
                                    .map(String::as_str)
                                    .unwrap_or_default();
                                if !matches!(
                                    k,
                                    "worker_connections"
                                        | "use"
                                        | "multi_accept"
                                        | "accept_mutex"
                                        | "accept_mutex_delay"
                                        | "worker_aio_requests"
                                        | "debug_connection"
                                ) {
                                    warnings.push(format!(
                                        "nginx events: skipped directive '{}'",
                                        ev_args.join(" ")
                                    ));
                                }
                            }
                        }
                    },
                    _ => warnings.push(format!(
                        "nginx block '{}' skipped",
                        head.join(" ")
                    )),
                }
            },
            NginxItem::Directive(args) => {
                let key = args.first().map(String::as_str).unwrap_or_default();
                let rest = &args[1..];
                if apply_top_level_basic_directive(&args, config, warnings)
                    || apply_realip_directive(key, rest, config, warnings)
                {
                    continue;
                }
                match key {
                    "log_format" => {
                        if let Some((name, is_json)) =
                            parse_log_format_directive(rest)
                        {
                            ctx.log_formats.insert(name, is_json);
                        }
                    },
                    "proxy_cache_path" => {
                        parse_proxy_cache_path(rest, ctx, warnings);
                    },
                    "limit_req_zone" => {
                        parse_limit_req_zone(rest, ctx, warnings);
                    },
                    "limit_conn_zone" => {
                        parse_limit_conn_zone(rest, ctx, warnings);
                    },
                    "resolver" => {
                        ctx.resolver = Some(parse_resolver_directive(rest));
                    },
                    "resolver_timeout" => {},
                    _ if try_apply_scoped_directive(
                        &args,
                        &ctx.log_formats,
                        &mut http_settings,
                        &mut overrides,
                    ) => {},
                    _ => warnings.push(explain_unsupported_nginx_directive(
                        "http", &args,
                    )),
                }
            },
        }
    }
    overrides.apply_to(&mut http_settings);
    (server_blocks, http_settings)
}

fn translate_nginx_server_names(
    args: &[String],
    server_label: &str,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut hosts = Vec::new();
    for raw in args {
        if raw.is_empty() || raw == "_" {
            continue;
        }
        if let Some(pat) = raw.strip_prefix("~*") {
            let expr = if pat.starts_with("(?i)") {
                format!("~{pat}")
            } else {
                format!("~(?i){pat}")
            };
            push_validated_host_regex(
                &expr,
                raw,
                server_label,
                &mut hosts,
                warnings,
            );
        } else if let Some(pat) = raw.strip_prefix('~') {
            let expr = format!("~{pat}");
            push_validated_host_regex(
                &expr,
                raw,
                server_label,
                &mut hosts,
                warnings,
            );
        } else if let Some(domain) = raw.strip_prefix('.') {
            if !domain.is_empty() {
                push_unique_str(&mut hosts, domain.to_string());
                push_unique_str(&mut hosts, format!("*.{domain}"));
            }
        } else if raw.ends_with(".*") && !raw.starts_with("*.") {
            let prefix = raw.trim_end_matches(".*");
            let expr = format!("~^{}\\..+$", regex::escape(prefix));
            push_unique_str(&mut hosts, expr);
        } else {
            push_unique_str(&mut hosts, raw.clone());
        }
    }
    hosts
}

fn push_validated_host_regex(
    expr: &str,
    raw: &str,
    server_label: &str,
    hosts: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let pat = expr.strip_prefix('~').unwrap_or(expr);
    if Regex::new(pat).is_ok() {
        push_unique_str(hosts, expr.to_string());
    } else {
        warnings.push(format!(
            "nginx server({server_label}): server_name regex '{raw}' failed Rust regex compilation; skipped"
        ));
    }
}

fn push_unique_str(list: &mut Vec<String>, val: String) {
    if !list.contains(&val) {
        list.push(val);
    }
}

fn parse_nginx_location_selector(
    head: &[String],
    loc_name: &str,
    warnings: &mut Vec<String>,
) -> String {
    let selector = match (
        head.get(1).map(String::as_str),
        head.get(2).map(String::as_str),
    ) {
        (Some("="), Some(p)) => format!("={p}"),
        (Some("~"), Some(p)) => format!("~{p}"),
        (Some("~*"), Some(p)) => {
            if p.starts_with("(?i)") {
                format!("~{p}")
            } else {
                format!("~(?i){p}")
            }
        },
        (Some("^~"), Some(p)) => p.to_string(),
        (Some(p), None) => p.to_string(),
        (Some(a), Some(b)) => format!("{a} {b}"),
        _ => "/".to_string(),
    };
    if let Some(pat) = selector.strip_prefix('~')
        && Regex::new(pat).is_err()
    {
        warnings.push(format!(
            "nginx location({loc_name}): regex path '{selector}' may use PCRE features unsupported by Rust regex; review path pattern"
        ));
    }
    selector
}

fn normalize_internal_key(head: &[String]) -> String {
    if head.get(1).map(String::as_str) == Some("=") {
        head.get(2).cloned().unwrap_or_default()
    } else {
        head.get(1).cloned().unwrap_or_default()
    }
}

fn has_internal_directive(body: &[NginxItem]) -> bool {
    body.iter().any(|item| {
        matches!(
            item,
            NginxItem::Directive(args)
                if args.first().map(String::as_str) == Some("internal")
        )
    })
}

fn extract_internal_proxy_target(body: &[NginxItem]) -> Option<String> {
    for item in body {
        if let NginxItem::Directive(args) = item
            && args.first().map(String::as_str) == Some("proxy_pass")
            && let Some(target) = args.get(1)
        {
            return Some(target.clone());
        }
    }
    None
}

struct NginxLocationDraft {
    loc: LocationConf,
    settings: NginxScopedSettings,
    overrides: ScopeOverrides,
    alias_dir: Option<String>,
    try_files_spa_fallback: Option<String>,
    redirect: Option<(u16, String)>,
    rewrite_redirects: Vec<String>,
    rewrite_redirect_status: Option<u16>,
    mock: Option<(u16, Option<String>)>,
    mirror_target: Option<String>,
    stub_status: bool,
    request_id_header: Option<String>,
    remove_req_headers: Vec<String>,
    limit_methods: Option<Vec<String>>,
    valid_referer_rules: Option<(Vec<String>, bool /*allow_none*/)>,
    invalid_referer_block: bool,
    ua_rules: Vec<(bool /*allow*/, String)>,
    is_grpc: bool,
    has_proxy_pass: bool,
    has_redirect_or_mock: bool,
}

impl NginxLocationDraft {
    fn new(settings: NginxScopedSettings) -> Self {
        Self {
            loc: LocationConf::default(),
            settings,
            overrides: ScopeOverrides::new(),
            alias_dir: None,
            try_files_spa_fallback: None,
            redirect: None,
            rewrite_redirects: Vec::new(),
            rewrite_redirect_status: None,
            mock: None,
            mirror_target: None,
            stub_status: false,
            request_id_header: None,
            remove_req_headers: Vec::new(),
            limit_methods: None,
            valid_referer_rules: None,
            invalid_referer_block: false,
            ua_rules: Vec::new(),
            is_grpc: false,
            has_proxy_pass: false,
            has_redirect_or_mock: false,
        }
    }
}

fn translate_nginx_header_var(
    header_name: &str,
    raw_val: &str,
    loc_name: &str,
    warnings: &mut Vec<String>,
) -> String {
    let mapped = match raw_val {
        "$http_host" => "$host",
        "$ssl_server_name" => "$tls_server_name",
        "$ssl_client_s_dn" => "$tls_client_subject",
        "$ssl_client_fingerprint" => "$tls_client_fingerprint",
        "$ssl_client_serial" => "$tls_client_serial",
        "$proxy_protocol_addr" => "$client_ip",
        "$realip_remote_addr" => "$remote_addr",
        other => other,
    };
    if let Some(idx) = mapped.find('$') {
        let valid_single = idx == 0
            && (SUPPORTED_NGINX_HEADER_VARS.contains(&mapped)
                || mapped.starts_with("$http_")
                || mapped.starts_with("$proxy_protocol_tlv_"));
        if !valid_single && mapped != "$request_id" {
            warnings.push(format!(
                "nginx location({loc_name}): header '{header_name}' value '{raw_val}' contains Nginx variable syntax not expanded mid-string or unsupported in Pingap; review header"
            ));
        }
    }
    mapped.to_string()
}

fn compute_prefix_rewrite(loc_path: &str, target_path: &str) -> Option<String> {
    if loc_path.starts_with(['=', '~']) {
        return None;
    }
    if loc_path == "/" && target_path == "/" {
        return None;
    }
    let clean_loc = loc_path.trim_end_matches('/');
    let clean_target = target_path.trim_end_matches('/');
    let escaped_loc = regex::escape(clean_loc);
    if clean_loc.is_empty() {
        return Some(format!("^/(.*)$ {clean_target}/$1"));
    }
    if clean_target.is_empty() {
        Some(format!("^{escaped_loc}/(.*)$ /$1"))
    } else {
        Some(format!("^{escaped_loc}/(.*)$ {clean_target}/$1"))
    }
}

fn apply_proxy_pass_directive(
    target: &str,
    is_grpc: bool,
    loc_name: &str,
    draft: &mut NginxLocationDraft,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) {
    if target.contains('$') {
        warnings.push(format!(
            "nginx location({loc_name}): dynamic proxy_pass '{target}' cannot be mapped statically; define concrete [upstreams.*]"
        ));
        return;
    }
    let (up_name, target_path) = ensure_proxy_upstream(target, config);
    if is_grpc {
        draft.is_grpc = true;
        if let Some(up) = config.upstreams.get_mut(&up_name) {
            up.alpn = Some("H2".to_string());
        }
    }
    draft.has_proxy_pass = true;
    draft.loc.upstream = Some(up_name.clone());
    if let Some(backup) = ctx.backup_upstreams.get(&up_name) {
        draft.loc.fallback_upstream = Some(backup.clone());
        if draft.settings.retry_status_codes.is_some() {
            draft.loc.fallback_on_status = Some(true);
        }
    }
    if let (Some(tp), Some(lp)) = (target_path, draft.loc.path.as_deref())
        && draft.loc.rewrite.is_none()
        && let Some(rw) = compute_prefix_rewrite(lp, &tp)
    {
        draft.loc.rewrite = Some(rw);
    }
}

fn apply_nginx_try_files(
    args: &[String],
    loc_name: &str,
    draft: &mut NginxLocationDraft,
    warnings: &mut Vec<String>,
) {
    let last = args.last().map(String::as_str).unwrap_or("");
    let is_spa = args.len() >= 3
        && args[0] == "$uri"
        && args[1] == "$uri/"
        && last.starts_with('/')
        && !last.contains('$');
    if is_spa {
        draft.try_files_spa_fallback = Some(last.to_string());
    } else {
        warnings.push(format!(
            "nginx location({loc_name}): manual review needed for 'try_files {}'",
            args.join(" ")
        ));
    }
}

fn apply_nginx_rewrite(
    args: &[String],
    loc_name: &str,
    draft: &mut NginxLocationDraft,
    warnings: &mut Vec<String>,
) {
    let (Some(pat), Some(rep)) = (args.first(), args.get(1)) else {
        return;
    };
    let flag = args.get(2).map(String::as_str);
    if Regex::new(pat).is_err() {
        warnings.push(format!(
            "nginx location({loc_name}): rewrite regex '{pat}' is incompatible with Rust regex; review manually"
        ));
        return;
    }
    if matches!(flag, Some("permanent" | "redirect"))
        || rep.starts_with("http://")
        || rep.starts_with("https://")
    {
        let code = if flag == Some("permanent") { 301 } else { 302 };
        let mapped_rep = rep
            .replace("$http_host", "$host")
            .replace("$request_uri", "");
        if can_use_redirect_rule(&mapped_rep) {
            draft
                .rewrite_redirects
                .push(format!("{pat} {mapped_rep} {code}"));
            if draft.rewrite_redirect_status.is_none() {
                draft.rewrite_redirect_status = Some(code);
            }
            draft.has_redirect_or_mock = true;
        } else {
            warnings.push(format!(
                "nginx location({loc_name}): redirect rewrite '{pat} {rep}' uses unsupported host/target syntax; configure redirect plugin manually"
            ));
        }
        return;
    }
    if flag == Some("last") {
        warnings.push(format!(
            "nginx location({loc_name}): 'rewrite ... last' converted to in-place location.rewrite (Pingap does not re-run location selection after rewrite)"
        ));
    }
    draft.loc.rewrite = Some(format!("{pat} {rep}"));
}

fn can_use_redirect_rule(target: &str) -> bool {
    let abs = ["http://", "https://", "$scheme://"]
        .iter()
        .find_map(|s| target.strip_prefix(s));
    let Some(rest) = abs else {
        return target.starts_with('/');
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty() && !authority.replace("$host", "").contains('$')
}

fn apply_nginx_return(
    args: &[String],
    loc_name: &str,
    draft: &mut NginxLocationDraft,
    warnings: &mut Vec<String>,
) {
    let Some(code_raw) = args.first() else {
        return;
    };
    let Ok(raw_code) = code_raw.parse::<u16>() else {
        warnings.push(format!(
            "nginx location({loc_name}): manual review needed for 'return {}'",
            args.join(" ")
        ));
        return;
    };
    let arg = args.get(1).cloned();
    if (300..400).contains(&raw_code)
        && let Some(target) = arg.as_deref()
    {
        draft.redirect = Some((raw_code, target.to_string()));
        draft.has_redirect_or_mock = true;
        return;
    }
    let code = if raw_code == 444 {
        warnings.push(format!(
            "nginx location({loc_name}): 'return 444' (drop connection) mapped to 403 mock response"
        ));
        403
    } else {
        raw_code
    };
    if (100..=599).contains(&code) {
        if let Some(body) = &arg
            && body.contains('$')
        {
            warnings.push(format!(
                "nginx location({loc_name}): 'return {code}' body contains variables ('{body}') which mock plugin sends literally"
            ));
        }
        draft.mock = Some((code, arg));
        draft.has_redirect_or_mock = true;
    } else {
        warnings.push(format!(
            "nginx location({loc_name}): manual review needed for 'return {}'",
            args.join(" ")
        ));
    }
}

fn apply_nginx_if_block(
    head: &[String],
    body: &[NginxItem],
    loc_name: &str,
    draft: &mut NginxLocationDraft,
    warnings: &mut Vec<String>,
) {
    let cond = head[1..].join(" ");
    let trimmed = cond
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    if trimmed == "$invalid_referer" && has_return_403_or_404(body) {
        draft.invalid_referer_block = true;
        return;
    }
    if let Some((var, pat)) = parse_if_regex_condition(trimmed)
        && var == "$http_user_agent"
        && has_return_403_or_404(body)
    {
        let expr = if trimmed.contains("~*") && !pat.starts_with("(?i)") {
            format!("(?i){pat}")
        } else {
            pat.to_string()
        };
        if Regex::new(&expr).is_ok() {
            draft.ua_rules.push((false, expr));
            return;
        }
    }
    if let Some(methods) = parse_if_methods_condition(trimmed, body) {
        draft.limit_methods = Some(methods);
        return;
    }
    warnings.push(format!(
        "nginx location({loc_name}): skipped 'if ({trimmed})' block (arbitrary Nginx 'if' conditions require manual conversion)"
    ));
}

fn has_return_403_or_404(body: &[NginxItem]) -> bool {
    body.iter().any(|item| {
        matches!(
            item,
            NginxItem::Directive(args)
                if args.first().map(String::as_str) == Some("return")
                    && matches!(args.get(1).map(String::as_str), Some("403" | "404" | "444"))
        )
    })
}

fn parse_if_regex_condition(cond: &str) -> Option<(&str, &str)> {
    for op in ["~*", "~"] {
        if let Some((lhs, rhs)) = cond.split_once(op) {
            let var = lhs.trim();
            let pat = rhs.trim().trim_matches(|c| c == '"' || c == '\'');
            if !var.is_empty() && !pat.is_empty() {
                return Some((var, pat));
            }
        }
    }
    None
}

fn parse_if_methods_condition(
    cond: &str,
    body: &[NginxItem],
) -> Option<Vec<String>> {
    if !cond.starts_with("$request_method") {
        return None;
    }
    let has_405 = body.iter().any(|item| {
        matches!(
            item,
            NginxItem::Directive(args)
                if args.first().map(String::as_str) == Some("return")
                    && args.get(1).map(String::as_str) == Some("405")
        )
    });
    if !has_405 {
        return None;
    }
    if let Some((_, rhs)) = cond.split_once("!~") {
        let pat = rhs
            .trim()
            .trim_start_matches('*')
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .trim_start_matches('^')
            .trim_end_matches('$')
            .trim_matches(|c| c == '(' || c == ')');
        let methods: Vec<String> = pat
            .split('|')
            .map(str::trim)
            .filter(|m| {
                !m.is_empty() && http::Method::from_bytes(m.as_bytes()).is_ok()
            })
            .map(|m| m.to_ascii_uppercase())
            .collect();
        return (!methods.is_empty()).then_some(methods);
    }
    None
}

fn apply_nginx_limit_except(
    head: &[String],
    body: &[NginxItem],
    loc_name: &str,
    draft: &mut NginxLocationDraft,
    warnings: &mut Vec<String>,
) {
    let methods: Vec<String> = head[1..]
        .iter()
        .map(|m| m.to_ascii_uppercase())
        .filter(|m| http::Method::from_bytes(m.as_bytes()).is_ok())
        .collect();
    let denies_all = body.iter().any(|item| {
        matches!(
            item,
            NginxItem::Directive(args)
                if args.first().map(String::as_str) == Some("deny")
                    && args.get(1).map(String::as_str) == Some("all")
        )
    });
    if !methods.is_empty() && denies_all {
        draft.limit_methods = Some(methods);
    } else {
        warnings.push(format!(
            "nginx location({loc_name}): skipped complex 'limit_except {}' block; review method/IP rules manually",
            head[1..].join(" ")
        ));
    }
}

fn apply_nginx_location_directive(
    args: &[String],
    loc_name: &str,
    draft: &mut NginxLocationDraft,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) {
    let key = args.first().map(String::as_str).unwrap_or_default();
    match key {
        "proxy_pass" => {
            if let Some(target) = args.get(1) {
                apply_proxy_pass_directive(
                    target, false, loc_name, draft, ctx, config, warnings,
                );
            }
        },
        "grpc_pass" => {
            if let Some(target) = args.get(1) {
                apply_proxy_pass_directive(
                    target, true, loc_name, draft, ctx, config, warnings,
                );
            }
        },
        "alias" => {
            if let Some(dir) = args.get(1) {
                draft.alias_dir = Some(dir.clone());
            }
        },
        "rewrite" => apply_nginx_rewrite(&args[1..], loc_name, draft, warnings),
        "return" => apply_nginx_return(&args[1..], loc_name, draft, warnings),
        "try_files" => {
            apply_nginx_try_files(&args[1..], loc_name, draft, warnings);
        },
        "mirror" => {
            if let Some(target) = args.get(1)
                && target != "off"
            {
                draft.mirror_target = Some(target.clone());
            }
        },
        "stub_status" => draft.stub_status = true,
        // spellchecker:off
        "valid_referers" => {
            // spellchecker:on
            let mut list = Vec::new();
            let mut allow_none = false;
            for item in &args[1..] {
                match item.as_str() {
                    "none" | "blocked" => allow_none = true,
                    "server_names" => {},
                    other if other.starts_with('~') => warnings.push(format!(
                        "nginx location({loc_name}): regex valid_referer '{other}' skipped (Pingap referer_restriction supports host or *.suffix)"
                    )),
                    other => {
                        let clean = other
                            .strip_prefix("http://")
                            .or_else(|| other.strip_prefix("https://"))
                            .unwrap_or(other)
                            .split('/')
                            .next()
                            .unwrap_or(other);
                        if let Some(dom) = clean.strip_prefix('.') {
                            list.push(dom.to_string());
                            list.push(format!("*.{dom}"));
                        } else if !clean.is_empty() {
                            list.push(clean.to_string());
                        }
                    },
                }
            }
            draft.valid_referer_rules = Some((list, allow_none));
        },
        "internal" => {},
        _ if try_apply_scoped_directive(
            args,
            &ctx.log_formats,
            &mut draft.settings,
            &mut draft.overrides,
        ) => {},
        _ => warnings.push(explain_unsupported_nginx_directive(
            &format!("location({loc_name})"),
            args,
        )),
    }
}

fn process_location_headers_and_timeouts(
    loc_name: &str,
    draft: &mut NginxLocationDraft,
    warnings: &mut Vec<String>,
) {
    let mut set_headers = Vec::new();
    let pairs = std::mem::take(&mut draft.settings.proxy_set_headers);
    for (h_name, h_val) in pairs {
        let lower = h_name.to_ascii_lowercase();
        if h_val.is_empty() {
            if lower != "connection" && lower != "host" {
                draft.remove_req_headers.push(h_name);
            }
            continue;
        }
        if matches!(lower.as_str(), "connection" | "upgrade") {
            continue;
        }
        let mapped =
            translate_nginx_header_var(&h_name, &h_val, loc_name, warnings);
        if mapped == "$request_id" {
            draft.request_id_header = Some(h_name);
            continue;
        }
        if lower == "host" {
            if matches!(mapped.as_str(), "$host" | "$http_host") {
                continue;
            }
            if mapped == "$proxy_host" {
                warnings.push(format!(
                    "nginx location({loc_name}): 'proxy_set_header Host $proxy_host' noted; configure [upstreams.*].host if upstream requires a specific Host header"
                ));
                continue;
            }
            set_headers.push(format!("{h_name}: {mapped}"));
            continue;
        }
        if is_standard_reverse_proxy_header(&lower, &mapped) {
            draft.loc.enable_reverse_proxy_headers = Some(true);
            continue;
        }
        set_headers.push(format!("{h_name}: {mapped}"));
    }
    if !set_headers.is_empty() {
        draft.loc.proxy_set_headers = Some(set_headers);
    }
    if let Some(Some(sz)) = draft.settings.client_max_body_size {
        draft.loc.client_max_body_size = Some(sz);
    }
    draft.loc.connection_timeout = draft.settings.connect_timeout;
    draft.loc.read_timeout = draft.settings.read_timeout;
    draft.loc.write_timeout = draft.settings.write_timeout;
    draft.loc.max_retries = draft.settings.max_retries;
    draft.loc.max_retry_window = draft.settings.max_retry_window;
    draft.loc.retry_status_codes = draft.settings.retry_status_codes.clone();
    draft.loc.retry_non_idempotent = draft.settings.retry_non_idempotent;
    if draft.loc.fallback_upstream.is_some()
        && draft.loc.retry_status_codes.is_some()
    {
        draft.loc.fallback_on_status = Some(true);
    }
}

fn is_standard_reverse_proxy_header(
    lower_name: &str,
    mapped_val: &str,
) -> bool {
    matches!(
        (lower_name, mapped_val),
        ("x-real-ip", "$remote_addr" | "$client_ip")
            | ("x-forwarded-for", "$proxy_add_x_forwarded_for")
            | ("x-forwarded-proto", "$scheme")
            | ("x-forwarded-host", "$host")
            | ("x-forwarded-port", "$server_port")
    )
}

fn build_redirect_plugin(
    loc_name: &str,
    status: u16,
    target: &str,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let valid_status = match status {
        301 | 302 | 303 | 307 | 308 => status,
        _ => {
            warnings.push(format!(
                "nginx location({loc_name}): redirect status {status} mapped to 302"
            ));
            302
        },
    };
    let mut entries = vec![
        ("category", Value::String("redirect".to_string())),
        ("status", Value::Integer(i64::from(valid_status))),
    ];
    if matches!(
        target,
        "https://$host$request_uri"
            | "https://$http_host$request_uri"
            | "https://$server_name$request_uri"
            | "https://$host$uri$is_args$args"
    ) {
        entries.push(("http_to_https", Value::Boolean(true)));
    } else if let Some(host_part) = target
        .strip_prefix("https://")
        .and_then(|r| r.strip_suffix("$request_uri"))
        .filter(|h| !h.is_empty() && !h.contains('/') && !h.contains('$'))
    {
        entries.push(("http_to_https", Value::Boolean(true)));
        entries.push(("host", Value::String(host_part.to_string())));
    } else if let Some(host_part) = target
        .strip_prefix("http://")
        .and_then(|r| r.strip_suffix("$request_uri"))
        .filter(|h| !h.is_empty() && !h.contains('/') && !h.contains('$'))
    {
        entries.push(("host", Value::String(host_part.to_string())));
    } else if let Some(base) = target
        .strip_suffix("$request_uri")
        .or_else(|| target.strip_suffix("$uri"))
    {
        let clean = base.trim_end_matches('/');
        if can_use_redirect_rule(&format!("{clean}/")) {
            entries.push((
                "rules",
                Value::Array(vec![Value::String(format!(
                    "^/(.*)$ {clean}/$1"
                ))]),
            ));
        } else {
            warnings.push(format!(
                "nginx location({loc_name}): redirect target '{target}' needs manual review"
            ));
            return None;
        }
    } else if can_use_redirect_rule(target) {
        entries.push((
            "rules",
            Value::Array(vec![Value::String(format!("^.*$ {target}"))]),
        ));
    } else {
        warnings.push(format!(
            "nginx location({loc_name}): redirect target '{target}' contains unsupported variables; review redirect plugin manually"
        ));
        return None;
    }
    Some(insert_or_reuse_plugin(
        &mut config.plugins,
        &format!("{loc_name}_redirect"),
        entries,
    ))
}

fn attach_security_and_auth_plugins(
    loc_name: &str,
    draft: &mut NginxLocationDraft,
    internal_targets: &HashMap<String, String>,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    plugins: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if let Some(hdr) = draft.request_id_header.take() {
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_request_id"),
            vec![
                ("category", Value::String("request_id".to_string())),
                ("algorithm", Value::String("uuid".to_string())),
                ("header_name", Value::String(hdr)),
            ],
        ));
    }
    let acl = compile_nginx_ip_acl(
        &draft.settings.ip_rules,
        &format!("location({loc_name})"),
        warnings,
    );
    if acl.deny_all_only && draft.mock.is_none() && draft.redirect.is_none() {
        draft.mock = Some((403, Some("Forbidden".to_string())));
        draft.has_redirect_or_mock = true;
    } else {
        if let Some(allow) = acl.allow_ips {
            plugins.push(insert_or_reuse_plugin(
                &mut config.plugins,
                &format!("{loc_name}_ip_allow"),
                vec![
                    ("category", Value::String("ip_restriction".to_string())),
                    ("type", Value::String("allow".to_string())),
                    (
                        "ip_list",
                        Value::Array(
                            allow.into_iter().map(Value::String).collect(),
                        ),
                    ),
                ],
            ));
        }
        if let Some(deny) = acl.deny_ips {
            plugins.push(insert_or_reuse_plugin(
                &mut config.plugins,
                &format!("{loc_name}_ip_deny"),
                vec![
                    ("category", Value::String("ip_restriction".to_string())),
                    ("type", Value::String("deny".to_string())),
                    (
                        "ip_list",
                        Value::Array(
                            deny.into_iter().map(Value::String).collect(),
                        ),
                    ),
                ],
            ));
        }
    }
    if let Some(methods) = draft.limit_methods.take() {
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_methods"),
            vec![
                ("category", Value::String("uri_block".to_string())),
                (
                    "methods",
                    Value::Array(
                        methods.into_iter().map(Value::String).collect(),
                    ),
                ),
                ("status", Value::Integer(405)),
            ],
        ));
    }
    if !draft.ua_rules.is_empty() {
        let pats: Vec<Value> = draft
            .ua_rules
            .iter()
            .map(|(_, p)| Value::String(p.clone()))
            .collect();
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_ua"),
            vec![
                ("category", Value::String("ua_restriction".to_string())),
                ("type", Value::String("deny".to_string())),
                ("ua_list", Value::Array(pats)),
            ],
        ));
    }
    if draft.invalid_referer_block
        && let Some((list, allow_none)) = draft.valid_referer_rules.take()
        && !list.is_empty()
    {
        if allow_none {
            warnings.push(format!(
                "nginx location({loc_name}): 'valid_referers none ...' noted; Pingap referer_restriction(allow) blocks requests without Referer" // spellchecker:disable-line
            ));
        }
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_referer"),
            vec![
                ("category", Value::String("referer_restriction".to_string())),
                ("type", Value::String("allow".to_string())),
                (
                    "referer_list",
                    Value::Array(list.into_iter().map(Value::String).collect()),
                ),
            ],
        ));
    }
    attach_auth_plugins(
        loc_name,
        draft,
        internal_targets,
        ctx,
        config,
        plugins,
        warnings,
    );
}

fn attach_auth_plugins(
    loc_name: &str,
    draft: &NginxLocationDraft,
    internal_targets: &HashMap<String, String>,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    plugins: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if let Some(Some(realm)) = &draft.settings.auth_basic_realm {
        if let Some(file_path) = &draft.settings.auth_basic_user_file {
            let loaded = load_htpasswd(
                file_path,
                &ctx.base_dirs,
                ctx.virtual_files.as_ref(),
            );
            if let Some(w) = loaded.warning {
                warnings.push(format!("nginx location({loc_name}): {w}"));
            }
            if !loaded.entries.is_empty() {
                plugins.push(insert_or_reuse_plugin(
                    &mut config.plugins,
                    &format!("{loc_name}_basic_auth"),
                    vec![
                        ("category", Value::String("basic_auth".to_string())),
                        ("realm", Value::String(realm.clone())),
                        (
                            "htpasswd",
                            Value::Array(
                                loaded
                                    .entries
                                    .into_iter()
                                    .map(Value::String)
                                    .collect(),
                            ),
                        ),
                    ],
                ));
            }
        } else {
            warnings.push(format!(
                "nginx location({loc_name}): auth_basic '{realm}' lacks auth_basic_user_file; configure basic_auth manually"
            ));
        }
    }
    if let Some(Some(auth_path)) = &draft.settings.auth_request {
        let auth_url = if auth_path.starts_with("http://")
            || auth_path.starts_with("https://")
        {
            Some(auth_path.clone())
        } else {
            internal_targets
                .get(auth_path)
                .map(|target| normalize_internal_http_url(target, auth_path))
        };
        if let Some(url) = auth_url {
            let mut entries = vec![
                ("category", Value::String("forward_auth".to_string())),
                ("auth_url", Value::String(url)),
            ];
            if !draft.settings.auth_request_headers.is_empty() {
                entries.push((
                    "add_headers",
                    Value::Array(
                        draft
                            .settings
                            .auth_request_headers
                            .iter()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                ));
            }
            plugins.push(insert_or_reuse_plugin(
                &mut config.plugins,
                &format!("{loc_name}_forward_auth"),
                entries,
            ));
        } else {
            warnings.push(format!(
                "nginx location({loc_name}): auth_request '{auth_path}' could not resolve internal proxy_pass URL; configure forward_auth manually"
            ));
        }
    }
}

fn normalize_internal_http_url(target: &str, subpath: &str) -> String {
    let trimmed = target.trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let has_path = trimmed
            .split_once("://")
            .is_some_and(|(_, r)| r.contains('/'));
        if has_path {
            trimmed.to_string()
        } else {
            format!("{trimmed}{subpath}")
        }
    } else {
        format!("http://{trimmed}{subpath}")
    }
}

fn attach_rate_cache_and_traffic_plugins(
    loc_name: &str,
    draft: &NginxLocationDraft,
    internal_targets: &HashMap<String, String>,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    plugins: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    for req_lim in &draft.settings.limit_reqs {
        if let Some(zone) = ctx.limit_req_zones.get(&req_lim.zone) {
            let max = zone.max.saturating_add(req_lim.burst.unwrap_or(0));
            let mut entries = vec![
                ("category", Value::String("limit".to_string())),
                ("type", Value::String("rate".to_string())),
                ("tag", Value::String(zone.tag.clone())),
                ("max", Value::Integer(max.max(1))),
                ("interval", Value::String(zone.interval.clone())),
            ];
            if let Some(k) = &zone.key {
                entries.push(("key", Value::String(k.clone())));
            }
            if let Some(status) = draft.settings.limit_req_status {
                entries.push(("status", Value::Integer(i64::from(status))));
            }
            plugins.push(insert_or_reuse_plugin(
                &mut config.plugins,
                &format!("{loc_name}_limit"),
                entries,
            ));
        } else {
            warnings.push(format!(
                "nginx location({loc_name}): limit_req zone '{}' not defined in http block",
                req_lim.zone
            ));
        }
    }
    for conn_lim in &draft.settings.limit_conns {
        if let Some(zone) = ctx.limit_conn_zones.get(&conn_lim.zone) {
            let mut entries = vec![
                ("category", Value::String("limit".to_string())),
                ("type", Value::String("inflight".to_string())),
                ("tag", Value::String(zone.tag.clone())),
                ("max", Value::Integer(conn_lim.max.max(1))),
            ];
            if let Some(k) = &zone.key {
                entries.push(("key", Value::String(k.clone())));
            }
            if let Some(status) = draft.settings.limit_conn_status {
                entries.push(("status", Value::Integer(i64::from(status))));
            }
            plugins.push(insert_or_reuse_plugin(
                &mut config.plugins,
                &format!("{loc_name}_inflight"),
                entries,
            ));
        } else {
            warnings.push(format!(
                "nginx location({loc_name}): limit_conn zone '{}' not defined in http block",
                conn_lim.zone
            ));
        }
    }
    if let Some(rate) = draft.settings.limit_rate {
        let mut entries = vec![
            ("category", Value::String("bandwidth_limit".to_string())),
            ("rate", Value::String(format_compact_bytesize(rate))),
        ];
        if let Some(after) = draft.settings.limit_rate_after
            && after.as_u64() > 0
        {
            entries
                .push(("after", Value::String(format_compact_bytesize(after))));
        }
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_bw"),
            entries,
        ));
    }
    if let Some(mirror_path) = &draft.mirror_target {
        let mirror_url = if mirror_path.starts_with("http://")
            || mirror_path.starts_with("https://")
        {
            Some(mirror_path.clone())
        } else {
            internal_targets
                .get(mirror_path)
                .map(|t| normalize_internal_http_url(t, ""))
        };
        if let Some(url) = mirror_url {
            plugins.push(insert_or_reuse_plugin(
                &mut config.plugins,
                &format!("{loc_name}_mirror"),
                vec![
                    ("category", Value::String("mirror".to_string())),
                    ("target", Value::String(url)),
                ],
            ));
        } else {
            warnings.push(format!(
                "nginx location({loc_name}): mirror '{mirror_path}' could not resolve internal proxy_pass target; configure mirror plugin manually"
            ));
        }
    }
    attach_cache_plugin(loc_name, draft, ctx, config, plugins, warnings);
}

fn attach_cache_plugin(
    loc_name: &str,
    draft: &NginxLocationDraft,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    plugins: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let Some(Some(zone_name)) = &draft.settings.cache_zone else {
        return;
    };
    let dir = ctx
        .cache_zones
        .get(zone_name)
        .cloned()
        .unwrap_or_else(|| format!("memory://{zone_name}"));
    if !ctx.cache_zones.contains_key(zone_name) {
        warnings.push(format!(
            "nginx location({loc_name}): proxy_cache '{zone_name}' had no proxy_cache_path; defaulted cache directory to 'memory://{zone_name}'"
        ));
    }
    let mut entries = vec![
        ("category", Value::String("cache".to_string())),
        ("directory", Value::String(dir)),
        ("namespace", Value::String(zone_name.clone())),
    ];
    if let Some(d) = draft.settings.cache_default_ttl {
        entries
            .push(("default_ttl", Value::String(format_compact_duration(d))));
    }
    if !draft.settings.cache_status_ttl.is_empty() {
        let items: Vec<Value> = draft
            .settings
            .cache_status_ttl
            .iter()
            .map(|(code, dur)| {
                Value::String(format!(
                    "{code}:{}",
                    format_compact_duration(*dur)
                ))
            })
            .collect();
        entries.push(("status_ttl", Value::Array(items)));
    }
    if let Some(lock) = draft.settings.cache_lock
        && !lock
    {
        entries.push(("lock", Value::String("0s".to_string())));
    }
    if let Some(d) = draft.settings.cache_lock_age {
        entries.push(("lock_age", Value::String(format_compact_duration(d))));
    }
    if let Some(d) = draft.settings.cache_lock_timeout {
        entries
            .push(("lock_timeout", Value::String(format_compact_duration(d))));
    }
    if !draft.settings.cache_use_stale.is_empty() {
        let valid: Vec<Value> = draft
            .settings
            .cache_use_stale
            .iter()
            .filter(|t| {
                matches!(
                    t.to_ascii_lowercase().as_str(),
                    "error"
                        | "timeout"
                        | "updating"
                        | "http_403"
                        | "http_404"
                        | "http_429"
                        | "http_500"
                        | "http_502"
                        | "http_503"
                        | "http_504"
                )
            })
            .cloned()
            .map(Value::String)
            .collect();
        if !valid.is_empty() {
            entries.push(("use_stale", Value::Array(valid)));
        }
    }
    if let Some(mu) = draft.settings.cache_min_uses {
        entries.push(("min_uses", Value::Integer(i64::from(mu))));
    }
    if !draft.settings.cache_bypass_headers.is_empty() {
        entries.push((
            "bypass_headers",
            Value::Array(
                draft
                    .settings
                    .cache_bypass_headers
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        ));
    }
    if !draft.settings.cache_bypass_cookies.is_empty() {
        entries.push((
            "bypass_cookies",
            Value::Array(
                draft
                    .settings
                    .cache_bypass_cookies
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        ));
    }
    if let Some(ss) = draft.settings.slice_size {
        entries
            .push(("slice_size", Value::String(format_compact_bytesize(ss))));
    }
    plugins.push(insert_or_reuse_plugin(
        &mut config.plugins,
        &format!("{loc_name}_cache"),
        entries,
    ));
}

fn attach_content_and_response_plugins(
    loc_name: &str,
    draft: &NginxLocationDraft,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    plugins: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let comp = &draft.settings.compression;
    let gzip_on = comp.gzip_enabled == Some(true);
    let br_on = comp.br_enabled == Some(true);
    let can_compress = !draft.has_redirect_or_mock && !draft.stub_status;
    if can_compress && (gzip_on || br_on || comp.gunzip) {
        let mut entries =
            vec![("category", Value::String("compression".to_string()))];
        if gzip_on {
            entries.push((
                "gzip_level",
                Value::Integer(comp.gzip_level.unwrap_or(6).max(1)),
            ));
        }
        if br_on {
            entries.push((
                "br_level",
                Value::Integer(comp.br_level.unwrap_or(6).max(1)),
            ));
        }
        if comp.gunzip {
            entries.push(("decompression", Value::Boolean(true)));
        }
        if let Some(ml) = comp.min_length {
            entries.push(("min_length", Value::Integer(ml)));
        }
        if let Some(types) = &comp.types {
            entries.push((
                "types",
                Value::Array(
                    types.iter().cloned().map(Value::String).collect(),
                ),
            ));
        }
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_compression"),
            entries,
        ));
    }

    if !draft.remove_req_headers.is_empty() {
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_req_headers"),
            vec![
                ("category", Value::String("request_headers".to_string())),
                (
                    "remove_headers",
                    Value::Array(
                        draft
                            .remove_req_headers
                            .iter()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                ),
            ],
        ));
    }

    if !draft.settings.sub_filters.is_empty() {
        let mut entries = vec![
            ("category", Value::String("sub_filter".to_string())),
            (
                "filters",
                Value::Array(
                    draft
                        .settings
                        .sub_filters
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            ),
        ];
        if !draft.settings.sub_filter_types.is_empty()
            && !draft.settings.sub_filter_types.iter().any(|t| t == "*")
        {
            entries.push((
                "types",
                Value::Array(
                    draft
                        .settings
                        .sub_filter_types
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            ));
        }
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_sub_filter"),
            entries,
        ));
    }

    attach_response_headers_and_terminal_plugins(
        loc_name, draft, ctx, config, plugins, warnings,
    );
}

fn attach_response_headers_and_terminal_plugins(
    loc_name: &str,
    draft: &NginxLocationDraft,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    plugins: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let mut add_headers = Vec::new();
    for (h_name, h_val) in &draft.settings.add_headers {
        let mapped =
            translate_nginx_header_var(h_name, h_val, loc_name, warnings);
        add_headers.push(format!("{h_name}: {mapped}"));
    }
    let has_static_dir = !draft.has_proxy_pass
        && !draft.has_redirect_or_mock
        && !draft.stub_status
        && (draft.alias_dir.is_some() || draft.settings.root.is_some());
    if !has_static_dir && let Some(Some(exp)) = draft.settings.expires {
        add_headers
            .push(format!("Cache-Control: public, max-age={}", exp.as_secs()));
    }
    if !add_headers.is_empty() || !draft.settings.hide_headers.is_empty() {
        let mut entries =
            vec![("category", Value::String("response_headers".to_string()))];
        if !add_headers.is_empty() {
            entries.push((
                "set_headers",
                Value::Array(
                    add_headers.into_iter().map(Value::String).collect(),
                ),
            ));
        }
        if !draft.settings.hide_headers.is_empty() {
            entries.push((
                "remove_headers",
                Value::Array(
                    draft
                        .settings
                        .hide_headers
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            ));
        }
        if draft.settings.add_header_always {
            entries.push(("always", Value::Boolean(true)));
        }
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_headers"),
            entries,
        ));
    }

    attach_terminal_plugin(
        loc_name,
        draft,
        has_static_dir,
        ctx,
        config,
        plugins,
        warnings,
    );
}

fn attach_terminal_plugin(
    loc_name: &str,
    draft: &NginxLocationDraft,
    has_static_dir: bool,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    plugins: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if draft.stub_status {
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_stats"),
            vec![("category", Value::String("stats".to_string()))],
        ));
        return;
    }
    if let Some((status, target)) = &draft.redirect
        && let Some(p) =
            build_redirect_plugin(loc_name, *status, target, config, warnings)
    {
        plugins.push(p);
        return;
    }
    if !draft.rewrite_redirects.is_empty() {
        let status = draft.rewrite_redirect_status.unwrap_or(302);
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_redirect"),
            vec![
                ("category", Value::String("redirect".to_string())),
                ("status", Value::Integer(i64::from(status))),
                (
                    "rules",
                    Value::Array(
                        draft
                            .rewrite_redirects
                            .iter()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                ),
            ],
        ));
        return;
    }
    if let Some((status, data)) = &draft.mock {
        let mut entries = vec![
            ("category", Value::String("mock".to_string())),
            ("status", Value::Integer(i64::from(*status))),
        ];
        if let Some(body) = data {
            entries.push(("data", Value::String(body.clone())));
        }
        if let Some(dt) = &draft.settings.default_type {
            entries.push((
                "headers",
                Value::Array(vec![Value::String(format!(
                    "Content-Type: {dt}"
                ))]),
            ));
        }
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_mock"),
            entries,
        ));
        return;
    }
    if has_static_dir {
        attach_directory_plugin(loc_name, draft, config, plugins, warnings);
    }
    attach_error_page_plugin(loc_name, draft, ctx, config, plugins, warnings);
}

fn attach_directory_plugin(
    loc_name: &str,
    draft: &NginxLocationDraft,
    config: &mut PingapConfig,
    plugins: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let Some(dir) = draft.alias_dir.as_ref().or(draft.settings.root.as_ref())
    else {
        return;
    };
    let mut entries = vec![
        ("category", Value::String("directory".to_string())),
        ("path", Value::String(dir.clone())),
    ];
    if let Some(idx) = draft.settings.index.first() {
        entries.push(("index", Value::String(idx.clone())));
        if draft.settings.index.len() > 1 {
            warnings.push(format!(
                "nginx location({loc_name}): directory plugin uses single 'index' ('{idx}'); extra index files ignored"
            ));
        }
    }
    if draft.settings.autoindex == Some(true) {
        entries.push(("autoindex", Value::Boolean(true)));
    }
    if let Some(cs) = &draft.settings.charset {
        entries.push(("charset", Value::String(cs.clone())));
    }
    if let Some(Some(exp)) = draft.settings.expires {
        entries.push(("max_age", Value::String(format_compact_duration(exp))));
    }
    if let Some(fb) = &draft.try_files_spa_fallback {
        entries.push(("fallback", Value::String(fb.clone())));
    }
    let mut precompressed = Vec::new();
    if draft.settings.compression.brotli_static == Some(true) {
        precompressed.push(Value::String("br".to_string()));
    }
    if draft.settings.compression.gzip_static == Some(true) {
        precompressed.push(Value::String("gzip".to_string()));
    }
    if !precompressed.is_empty() {
        entries.push(("precompressed", Value::Array(precompressed)));
    }
    plugins.push(insert_or_reuse_plugin(
        &mut config.plugins,
        &format!("{loc_name}_static"),
        entries,
    ));
}

fn attach_error_page_plugin(
    loc_name: &str,
    draft: &NginxLocationDraft,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    plugins: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if draft.settings.error_pages.is_empty() {
        return;
    }
    let mut pages = Vec::new();
    for (codes, target) in &draft.settings.error_pages {
        if target.starts_with('@') || target.starts_with('=') {
            warnings.push(format!(
                "nginx location({loc_name}): error_page '{target}' skipped (Pingap error_page expects a file path or inline template)"
            ));
            continue;
        }
        let resolved = resolve_error_page_file(
            target,
            draft.settings.root.as_deref(),
            &ctx.base_dirs,
        );
        if let Some(file_path) = resolved {
            for c in codes {
                if let Ok(code) = c.parse::<u16>()
                    && (400..=599).contains(&code)
                {
                    pages.push(Value::String(format!("{code}:{file_path}")));
                }
            }
        } else {
            warnings.push(format!(
                "nginx location({loc_name}): error_page '{} {target}' skipped (Pingap error_page requires an existing local file path or inline template)",
                codes.join(" ")
            ));
        }
    }
    if !pages.is_empty() {
        plugins.push(insert_or_reuse_plugin(
            &mut config.plugins,
            &format!("{loc_name}_error_page"),
            vec![
                ("category", Value::String("error_page".to_string())),
                ("pages", Value::Array(pages)),
            ],
        ));
    }
}

fn resolve_error_page_file(
    target: &str,
    root: Option<&str>,
    base_dirs: &[PathBuf],
) -> Option<String> {
    if let Some(r) = root {
        let joined = Path::new(r).join(target.trim_start_matches('/'));
        if joined.is_file() {
            return Some(joined.to_string_lossy().into_owned());
        }
    }
    let direct = Path::new(target);
    if direct.is_absolute() && direct.is_file() {
        return Some(target.to_string());
    }
    for base in base_dirs {
        let cand = base.join(target.trim_start_matches('/'));
        if cand.is_file() {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

fn finalize_nginx_location(
    base_name: &str,
    mut draft: NginxLocationDraft,
    internal_targets: &HashMap<String, String>,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) -> String {
    let loc_name = unique_name(&config.locations, base_name);
    draft.overrides.apply_to(&mut draft.settings);

    if let Some(up_name) = draft.loc.upstream.as_deref()
        && let Some(up) = config.upstreams.get_mut(up_name)
    {
        apply_proxy_ssl_to_upstream(&draft.settings.proxy_ssl, up);
    }

    if draft.alias_dir.is_some()
        && draft.loc.rewrite.is_none()
        && let Some(lp) = draft.loc.path.as_deref()
    {
        if lp.starts_with(['=', '~']) {
            warnings.push(format!(
                "nginx location({loc_name}): 'alias' on exact/regex location '{lp}' cannot auto-strip prefix; review rewrite"
            ));
        } else if lp != "/" {
            let clean = lp.trim_end_matches('/');
            draft.loc.rewrite =
                Some(format!("^{}(?:/(.*))?$ /$1", regex::escape(clean)));
        }
    }

    process_location_headers_and_timeouts(&loc_name, &mut draft, warnings);

    let mut plugins = Vec::new();
    attach_security_and_auth_plugins(
        &loc_name,
        &mut draft,
        internal_targets,
        ctx,
        config,
        &mut plugins,
        warnings,
    );
    attach_rate_cache_and_traffic_plugins(
        &loc_name,
        &draft,
        internal_targets,
        ctx,
        config,
        &mut plugins,
        warnings,
    );
    attach_content_and_response_plugins(
        &loc_name,
        &draft,
        ctx,
        config,
        &mut plugins,
        warnings,
    );
    if !plugins.is_empty() {
        draft.loc.plugins = Some(plugins);
    }
    config.locations.insert(loc_name.clone(), draft.loc);
    loc_name
}

fn apply_proxy_ssl_to_upstream(ssl: &ProxySslSettings, up: &mut UpstreamConf) {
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

struct ServerLocationEnv<'a> {
    server_name: &'a str,
    host_filter: Option<&'a str>,
    default_upstream: Option<&'a str>,
    internal_targets: &'a HashMap<String, String>,
    ctx: &'a NginxHttpContext,
}

struct LocationOutput<'a> {
    config: &'a mut PingapConfig,
    server_locations: &'a mut Vec<String>,
    warnings: &'a mut Vec<String>,
}

fn collect_location_block_recursive(
    head: &[String],
    body: &[NginxItem],
    parent_selector: Option<&str>,
    inherited_settings: &NginxScopedSettings,
    env: &ServerLocationEnv<'_>,
    out: &mut LocationOutput<'_>,
) {
    let raw_sel = head.get(1).map(String::as_str).unwrap_or("");
    if raw_sel.starts_with('@') {
        out.warnings.push(format!(
            "nginx server({}): named location '{raw_sel}' skipped (use fallback_upstream, directory.fallback, or error_page)",
            env.server_name
        ));
        return;
    }
    if has_internal_directive(body) {
        return;
    }
    let idx = out.server_locations.len();
    let candidate_base = format!(
        "{}_{}",
        env.server_name,
        sanitize_id(raw_sel, &format!("loc_{idx}"))
    );
    let selector =
        parse_nginx_location_selector(head, &candidate_base, out.warnings);
    if let Some(parent) = parent_selector
        && !parent.starts_with(['=', '~'])
        && parent != "/"
        && selector.starts_with('~')
        && !selector.contains(parent.trim_end_matches('/'))
    {
        out.warnings.push(format!(
            "nginx location({candidate_base}): nested regex '{selector}' inside '{parent}' flattened to top-level Pingap location (evaluated by priority weight); review path"
        ));
    }

    let mut draft = NginxLocationDraft::new(inherited_settings.clone());
    draft.loc.path = Some(selector.clone());
    draft.loc.host = env.host_filter.map(str::to_string);
    draft.loc.upstream = env.default_upstream.map(str::to_string);

    let mut nested_locs = Vec::new();
    for item in body {
        match item {
            NginxItem::Directive(args) => apply_nginx_location_directive(
                args,
                &candidate_base,
                &mut draft,
                env.ctx,
                out.config,
                out.warnings,
            ),
            NginxItem::Block(sub_head, sub_body) => {
                match sub_head.first().map(String::as_str) {
                    Some("location") => {
                        nested_locs.push((sub_head.clone(), sub_body.clone()));
                    },
                    Some("if") => apply_nginx_if_block(
                        sub_head,
                        sub_body,
                        &candidate_base,
                        &mut draft,
                        out.warnings,
                    ),
                    Some("limit_except") => apply_nginx_limit_except(
                        sub_head,
                        sub_body,
                        &candidate_base,
                        &mut draft,
                        out.warnings,
                    ),
                    _ => out.warnings.push(format!(
                        "nginx location({candidate_base}): skipped block '{}'",
                        sub_head.join(" ")
                    )),
                }
            },
        }
    }

    let mut child_settings = draft.settings.clone();
    draft.overrides.clone_into_settings(&mut child_settings);
    for (sub_head, sub_body) in nested_locs {
        collect_location_block_recursive(
            &sub_head,
            &sub_body,
            Some(&selector),
            &child_settings,
            env,
            out,
        );
    }

    out.server_locations.push(finalize_nginx_location(
        &candidate_base,
        draft,
        env.internal_targets,
        env.ctx,
        out.config,
        out.warnings,
    ));
}

impl ScopeOverrides {
    fn clone_into_settings(&self, settings: &mut NginxScopedSettings) {
        if !self.local_proxy_set_headers.is_empty() {
            settings
                .proxy_set_headers
                .clone_from(&self.local_proxy_set_headers);
        }
        if !self.local_add_headers.is_empty() {
            settings.add_headers.clone_from(&self.local_add_headers);
            settings.add_header_always = self.local_add_header_always;
        }
        if !self.local_ip_rules.is_empty() {
            settings.ip_rules.clone_from(&self.local_ip_rules);
        }
        if !self.local_error_pages.is_empty() {
            settings.error_pages.clone_from(&self.local_error_pages);
        }
        if !self.local_sub_filters.is_empty() {
            settings.sub_filters.clone_from(&self.local_sub_filters);
        }
    }
}

fn collect_nginx_server(
    body: &[NginxItem],
    server_idx: usize,
    http_settings: &NginxScopedSettings,
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) {
    let mut addrs = Vec::new();
    let mut raw_server_names = Vec::new();
    let mut enable_ssl = false;
    let mut enable_h2 = false;
    let mut proxy_protocol = false;
    let mut reuse_port = false;
    let mut fastopen = None;
    let mut tcp_idle = None;
    let mut tcp_interval = None;
    let mut tcp_probe_count = None;
    let mut loc_blocks = Vec::new();
    let mut default_upstream: Option<String> = None;
    let mut root_return: Option<Vec<String>> = None;
    let mut settings = http_settings.clone();
    let mut overrides = ScopeOverrides::new();

    for item in body {
        match item {
            NginxItem::Directive(args) => {
                let key = args.first().map(String::as_str).unwrap_or_default();
                match key {
                    "listen" => {
                        let spec = parse_nginx_listen_details(&args[1..]);
                        enable_ssl |= spec.ssl;
                        enable_h2 |= spec.http2;
                        proxy_protocol |= spec.proxy_protocol;
                        reuse_port |= spec.reuse_port;
                        if fastopen.is_none() {
                            fastopen = spec.fastopen;
                        }
                        if tcp_idle.is_none() {
                            tcp_idle = spec.tcp_idle;
                        }
                        if tcp_interval.is_none() {
                            tcp_interval = spec.tcp_interval;
                        }
                        if tcp_probe_count.is_none() {
                            tcp_probe_count = spec.tcp_probe_count;
                        }
                        if spec.http3 {
                            warnings.push(format!(
                                "nginx server[{server_idx}]: 'listen ... http3/quic' is not supported by Pingap (HTTP/1.1 and HTTP/2 only)"
                            ));
                        }
                        if !addrs.contains(&spec.addr) {
                            addrs.push(spec.addr);
                        }
                    },
                    "http2" => {
                        if args.get(1).is_some_and(|v| v == "on") {
                            enable_h2 = true;
                        }
                    },
                    "server_name" => {
                        raw_server_names.extend(args[1..].iter().cloned());
                    },
                    "return" => root_return = Some(args.clone()),
                    "proxy_pass" => {
                        if let Some(t) = args.get(1) {
                            default_upstream =
                                Some(ensure_proxy_upstream(t, config).0);
                        }
                    },
                    _ if try_apply_scoped_directive(
                        args,
                        &ctx.log_formats,
                        &mut settings,
                        &mut overrides,
                    ) => {},
                    _ => warnings.push(explain_unsupported_nginx_directive(
                        &format!("server[{server_idx}]"),
                        args,
                    )),
                }
            },
            NginxItem::Block(head, sub) => {
                match head.first().map(String::as_str) {
                    Some("location") => {
                        loc_blocks.push((head.clone(), sub.clone()));
                    },
                    Some("if") => {
                        warnings.push(format!(
                            "nginx server[{server_idx}]: skipped server-level 'if' block '{}'",
                            head.join(" ")
                        ));
                    },
                    _ => warnings.push(format!(
                        "nginx server[{server_idx}]: skipped block '{}'",
                        head.join(" ")
                    )),
                }
            },
        }
    }
    overrides.apply_to(&mut settings);

    let first_label = raw_server_names
        .iter()
        .find(|n| !n.is_empty() && n.as_str() != "_")
        .map(|h| sanitize_id(h, "server"))
        .unwrap_or_else(|| format!("server_{server_idx}"));
    let server_name = unique_name(&config.servers, &first_label);
    let hosts =
        translate_nginx_server_names(&raw_server_names, &server_name, warnings);
    let host_filter = (!hosts.is_empty()).then(|| hosts.join(","));

    let mut internal_targets = HashMap::new();
    for (head, sub) in &loc_blocks {
        if has_internal_directive(sub)
            && let Some(target) = extract_internal_proxy_target(sub)
        {
            let key = normalize_internal_key(head);
            if !key.is_empty() {
                internal_targets.insert(key, target);
            }
        }
    }

    let has_tls = attach_server_certs(
        &server_name,
        &hosts,
        &settings.tls,
        enable_ssl,
        config,
        warnings,
    );

    let mut server_locations = Vec::new();
    if let Some(ret_args) = root_return {
        let mut draft = NginxLocationDraft::new(settings.clone());
        draft.loc.path = Some("/".to_string());
        draft.loc.host.clone_from(&host_filter);
        apply_nginx_return(
            &ret_args[1..],
            &format!("{server_name}_root"),
            &mut draft,
            warnings,
        );
        if draft.redirect.is_some() || draft.mock.is_some() {
            server_locations.push(finalize_nginx_location(
                &format!("{server_name}_root"),
                draft,
                &internal_targets,
                ctx,
                config,
                warnings,
            ));
        }
    }

    let loc_env = ServerLocationEnv {
        server_name: &server_name,
        host_filter: host_filter.as_deref(),
        default_upstream: default_upstream.as_deref(),
        internal_targets: &internal_targets,
        ctx,
    };
    let mut loc_out = LocationOutput {
        config,
        server_locations: &mut server_locations,
        warnings,
    };
    for (head, sub) in &loc_blocks {
        collect_location_block_recursive(
            head,
            sub,
            None,
            &settings,
            &loc_env,
            &mut loc_out,
        );
    }

    if server_locations.is_empty()
        && (default_upstream.is_some() || settings.root.is_some())
    {
        let mut draft = NginxLocationDraft::new(settings.clone());
        draft.loc.path = Some("/".to_string());
        draft.loc.host = host_filter;
        draft.loc.upstream = default_upstream;
        server_locations.push(finalize_nginx_location(
            &format!("{server_name}_root"),
            draft,
            &internal_targets,
            ctx,
            config,
            warnings,
        ));
    }

    let listen_addr = if addrs.is_empty() {
        if has_tls {
            "0.0.0.0:443".to_string()
        } else {
            "0.0.0.0:80".to_string()
        }
    } else {
        addrs.join(",")
    };
    let mut server_conf = ServerConf {
        addr: listen_addr,
        locations: (!server_locations.is_empty()).then_some(server_locations),
        global_certificates: has_tls.then_some(true),
        enabled_h2: enable_h2.then_some(true),
        proxy_protocol: proxy_protocol.then_some(true),
        reuse_port: reuse_port.then_some(true),
        tcp_fastopen: fastopen,
        tcp_idle,
        tcp_interval,
        tcp_probe_count,
        access_log: settings.access_log.flatten(),
        keepalive_request_limit: settings.keepalive_requests,
        downstream_read_timeout: settings.downstream_read_timeout,
        downstream_write_timeout: settings.downstream_write_timeout,
        h2_max_concurrent_streams: settings.h2_max_concurrent_streams,
        ..Default::default()
    };
    if has_tls {
        let (min_v, max_v) =
            parse_ssl_protocols_minmax(&settings.tls.protocols);
        server_conf.tls_min_version = min_v;
        server_conf.tls_max_version = max_v;
        server_conf.tls_cipher_list = settings.tls.ciphers;
        server_conf.tls_ciphersuites = settings.tls.ciphersuites;
        if let Some(ca) = settings.tls.client_ca
            && settings.tls.verify_client.as_deref() != Some("off")
        {
            server_conf.tls_client_ca = Some(ca);
            server_conf.tls_client_auth = Some(
                if settings.tls.verify_client.as_deref() == Some("optional") {
                    "optional".to_string()
                } else {
                    "require".to_string()
                },
            );
            server_conf.tls_client_crl = settings.tls.client_crl;
        }
    }
    insert_or_merge_server(config, server_name, server_conf, "nginx", warnings);
}

fn attach_server_certs(
    server_name: &str,
    hosts: &[String],
    tls: &NginxTlsSpec,
    enable_ssl: bool,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) -> bool {
    if tls.certs.is_empty() {
        if enable_ssl {
            warnings.push(format!(
                "nginx server({server_name}): `listen ... ssl` lacks ssl_certificate / ssl_certificate_key"
            ));
        }
        return false;
    }
    let cert_domains: Vec<String> = hosts
        .iter()
        .filter(|h| !h.starts_with('~'))
        .cloned()
        .collect();
    let domains = (!cert_domains.is_empty()).then(|| cert_domains.join(","));
    for (idx, (cert, key)) in tls.certs.iter().enumerate() {
        let base = if idx == 0 {
            server_name.to_string()
        } else {
            format!("{server_name}_{}", idx + 1)
        };
        let cert_name = unique_name(&config.certificates, &base);
        config.certificates.insert(
            cert_name,
            CertificateConf {
                domains: domains.clone(),
                tls_cert: Some(cert.clone()),
                tls_key: Some(key.clone()),
                ocsp_stapling: tls.stapling,
                ..Default::default()
            },
        );
    }
    true
}

fn apply_resolver_and_keepalive_postpass(
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) {
    if ctx.total_upstream_keepalive > 0 {
        config.basic.upstream_keepalive_pool_size =
            Some(ctx.total_upstream_keepalive);
    }
    if let Some(res) = &ctx.resolver {
        for up in config.upstreams.values_mut() {
            if up.guess_discovery() == "dns" {
                if up.dns_server.is_none() {
                    up.dns_server.clone_from(&res.dns_server);
                }
                if up.update_frequency.is_none() {
                    up.update_frequency = res.update_frequency;
                }
                if up.ipv4_only.is_none() {
                    up.ipv4_only = res.ipv4_only;
                }
            }
        }
    }
    let needs_trusted = config
        .servers
        .values()
        .any(|s| s.proxy_protocol == Some(true))
        || config
            .streams
            .values()
            .any(|s| s.proxy_protocol == Some(true));
    if needs_trusted
        && config
            .basic
            .trusted_proxies
            .as_ref()
            .is_none_or(Vec::is_empty)
    {
        config.basic.trusted_proxies = Some(vec![
            "127.0.0.1/32".to_string(),
            "::1/128".to_string(),
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
        ]);
        warnings.push(
            "nginx 'proxy_protocol' listener lacks 'set_real_ip_from': defaulted basic.trusted_proxies to loopback/private CIDRs; update basic.trusted_proxies to your load balancer addresses"
                .to_string(),
        );
    }
}

fn translate_nginx_ast(
    ast: Vec<NginxItem>,
    base_dirs: Vec<PathBuf>,
    virtual_files: Option<&BTreeMap<String, String>>,
    mut warnings: Vec<String>,
) -> Result<ImportResult> {
    let mut top_items = Vec::new();
    let mut stream_blocks = Vec::new();
    for item in ast {
        match item {
            NginxItem::Block(head, body)
                if head.first().map(String::as_str) == Some("http") =>
            {
                top_items.extend(body);
            },
            NginxItem::Block(head, body)
                if head.first().map(String::as_str) == Some("stream") =>
            {
                stream_blocks.push(body);
            },
            other => top_items.push(other),
        }
    }

    let mut config = PingapConfig::default();
    let mut ctx = NginxHttpContext {
        log_formats: HashMap::new(),
        cache_zones: HashMap::new(),
        limit_req_zones: HashMap::new(),
        limit_conn_zones: HashMap::new(),
        resolver: None,
        backup_upstreams: HashMap::new(),
        total_upstream_keepalive: 0,
        base_dirs,
        virtual_files: virtual_files.cloned(),
    };

    let (server_blocks, http_settings) =
        collect_http_top_level(top_items, &mut config, &mut ctx, &mut warnings);
    for (idx, body) in server_blocks.iter().enumerate() {
        collect_nginx_server(
            body,
            idx + 1,
            &http_settings,
            &ctx,
            &mut config,
            &mut warnings,
        );
    }
    for body in &stream_blocks {
        collect_nginx_stream_block(
            body,
            &mut config,
            &mut ctx.backup_upstreams,
            &mut warnings,
        );
    }
    apply_resolver_and_keepalive_postpass(&ctx, &mut config, &mut warnings);
    format_import_result(config, warnings)
}
