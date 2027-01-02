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
    format_compact_bytesize, format_compact_duration, parse_nginx_duration,
    parse_nginx_size,
};
use super::NginxHttpContext;
use super::listen_tls::{
    NginxTlsSpec, format_access_log_value, parse_log_format_directive,
};
use super::upstream::collect_nginx_upstream_with_backup;
use crate::PingapConfig;
use bytesize::ByteSize;
use pingap_util::IpRules;
use std::collections::HashMap;
use std::time::Duration;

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

#[derive(Clone)]
pub(super) struct NginxLimitReqZone {
    pub tag: String,
    pub key: Option<String>,
    pub max: i64,
    pub interval: String,
}

#[derive(Clone)]
pub(super) struct NginxLimitConnZone {
    pub tag: String,
    pub key: Option<String>,
}

#[derive(Clone)]
pub(super) struct NginxLimitReqApplied {
    pub zone: String,
    pub burst: Option<i64>,
}

#[derive(Clone)]
pub(super) struct NginxLimitConnApplied {
    pub zone: String,
    pub max: i64,
}

#[derive(Clone, Default)]
pub(super) struct NginxResolverConf {
    pub dns_server: Option<String>,
    pub update_frequency: Option<Duration>,
    pub ipv4_only: Option<bool>,
}

#[derive(Clone, Default)]
pub(super) struct ProxySslSettings {
    pub verify_cert: Option<bool>,
    pub sni: Option<String>,
    pub ca: Option<String>,
    pub client_cert: Option<String>,
    pub client_key: Option<String>,
}

#[derive(Clone, Default)]
pub(super) struct GzipBrotliSettings {
    pub gzip_enabled: Option<bool>,
    pub gzip_level: Option<i64>,
    pub br_enabled: Option<bool>,
    pub br_level: Option<i64>,
    pub gunzip: bool,
    pub min_length: Option<i64>,
    pub types: Option<Vec<String>>,
    pub gzip_static: Option<bool>,
    pub brotli_static: Option<bool>,
}

#[derive(Clone)]
pub(super) struct NginxScopedSettings {
    pub client_max_body_size: Option<Option<ByteSize>>,
    pub connect_timeout: Option<Duration>,
    pub read_timeout: Option<Duration>,
    pub write_timeout: Option<Duration>,
    pub max_retries: Option<u8>,
    pub max_retry_window: Option<Duration>,
    pub retry_status_codes: Option<String>,
    pub retry_non_idempotent: Option<bool>,
    pub proxy_set_headers: Vec<(String, String)>,
    pub add_headers: Vec<(String, String)>,
    pub add_header_always: bool,
    pub hide_headers: Vec<String>,
    pub proxy_ssl: ProxySslSettings,
    pub root: Option<String>,
    pub index: Vec<String>,
    pub autoindex: Option<bool>,
    pub charset: Option<String>,
    pub expires: Option<Option<Duration>>,
    pub default_type: Option<String>,
    pub compression: GzipBrotliSettings,
    pub ip_rules: Vec<(bool, String)>,
    pub auth_basic_realm: Option<Option<String>>,
    pub auth_basic_user_file: Option<String>,
    pub auth_request: Option<Option<String>>,
    pub auth_request_headers: Vec<String>,
    pub limit_reqs: Vec<NginxLimitReqApplied>,
    pub limit_req_status: Option<u16>,
    pub limit_conns: Vec<NginxLimitConnApplied>,
    pub limit_conn_status: Option<u16>,
    pub limit_rate: Option<ByteSize>,
    pub limit_rate_after: Option<ByteSize>,
    pub cache_zone: Option<Option<String>>,
    pub cache_default_ttl: Option<Duration>,
    pub cache_status_ttl: Vec<(u16, Duration)>,
    pub cache_use_stale: Vec<String>,
    pub cache_lock: Option<bool>,
    pub cache_lock_age: Option<Duration>,
    pub cache_lock_timeout: Option<Duration>,
    pub cache_min_uses: Option<u16>,
    pub cache_bypass_headers: Vec<String>,
    pub cache_bypass_cookies: Vec<String>,
    pub slice_size: Option<ByteSize>,
    pub sub_filters: Vec<String>,
    pub sub_filter_once: bool,
    pub sub_filter_types: Vec<String>,
    pub access_log: Option<Option<String>>,
    pub tls: NginxTlsSpec,
    pub keepalive_requests: Option<u32>,
    pub downstream_read_timeout: Option<Duration>,
    pub downstream_write_timeout: Option<Duration>,
    pub h2_max_concurrent_streams: Option<u32>,
    pub error_pages: Vec<(Vec<String>, String)>,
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
pub(super) struct ScopeOverrides {
    local_proxy_set_headers: Vec<(String, String)>,
    local_add_headers: Vec<(String, String)>,
    local_add_header_always: bool,
    local_ip_rules: Vec<(bool, String)>,
    local_error_pages: Vec<(Vec<String>, String)>,
    local_sub_filters: Vec<String>,
}

impl ScopeOverrides {
    pub(super) fn new() -> Self {
        Self {
            local_proxy_set_headers: Vec::new(),
            local_add_headers: Vec::new(),
            local_add_header_always: false,
            local_ip_rules: Vec::new(),
            local_error_pages: Vec::new(),
            local_sub_filters: Vec::new(),
        }
    }

    pub(super) fn apply_to(&mut self, settings: &mut NginxScopedSettings) {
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

    pub(super) fn clone_into_settings(
        &self,
        settings: &mut NginxScopedSettings,
    ) {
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

pub(super) fn explain_unsupported_nginx_directive(
    scope: &str,
    args: &[String],
) -> String {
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

pub(super) fn try_apply_scoped_directive(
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

pub(super) fn collect_http_top_level(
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
