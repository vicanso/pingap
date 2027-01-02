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

use super::super::parse_nginx_duration;
use pingap_util::IpRules;
use std::collections::HashMap;
use std::time::Duration;

pub(in crate::import) struct NginxListenSpec {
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

pub(in crate::import) fn parse_nginx_listen_details(
    args: &[String],
) -> NginxListenSpec {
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

#[derive(Default)]
pub(in crate::import) struct NginxIpAcl {
    pub allow_ips: Option<Vec<String>>,
    pub deny_ips: Option<Vec<String>>,
    pub deny_all_only: bool,
}

pub(in crate::import) fn compile_nginx_ip_acl(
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
pub(in crate::import) struct NginxTlsSpec {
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

pub(in crate::import) fn parse_ssl_protocols_minmax(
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

pub(in crate::import) fn parse_log_format_directive(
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

pub(in crate::import) fn format_access_log_value(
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
