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

//! Translator for Nginx Layer-4 `stream { ... }` blocks (TCP, UDP, TLS SNI
//! passthrough via `map $ssl_preread_server_name`, and TLS termination).

use super::nginx::{
    NginxTlsSpec, collect_nginx_upstream_with_backup, compile_nginx_ip_acl,
    ensure_proxy_upstream, format_access_log_value, parse_log_format_directive,
    parse_nginx_listen_details, parse_ssl_protocols_minmax,
};
use super::nginx_parse::NginxItem;
use super::{parse_nginx_duration, sanitize_id, unique_name};
use crate::{CertificateConf, PingapConfig, StreamConf};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

#[derive(Default)]
struct SniMapTable {
    default_upstream: Option<String>,
    routes: BTreeMap<String, String>,
}

fn is_valid_sni_host(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    let host = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    if host.is_empty() || host.contains('*') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn parse_stream_sni_map(
    var_name: &str,
    body: &[NginxItem],
    warnings: &mut Vec<String>,
) -> SniMapTable {
    let mut table = SniMapTable::default();
    for item in body {
        let NginxItem::Directive(args) = item else {
            continue;
        };
        let Some(key) = args.first().map(String::as_str) else {
            continue;
        };
        if key == "hostnames" || key == "volatile" {
            continue;
        }
        let Some(val) = args.get(1).map(String::as_str) else {
            continue;
        };
        let target = sanitize_id(val, "upstream");
        if key == "default" {
            table.default_upstream = Some(target);
            continue;
        }
        if key.starts_with('~') {
            warnings.push(format!(
                "nginx stream map({var_name}): regex SNI pattern '{key}' is not supported by Pingap sni_routes (only exact hosts and *.domain wildcards); skipped"
            ));
            continue;
        }
        if let Some(domain) = key.strip_prefix('.') {
            if is_valid_sni_host(domain) {
                table.routes.insert(domain.to_string(), target.clone());
                table.routes.insert(format!("*.{domain}"), target);
            } else {
                warnings.push(format!(
                    "nginx stream map({var_name}): invalid SNI pattern '{key}'; skipped"
                ));
            }
            continue;
        }
        if is_valid_sni_host(key) {
            table.routes.insert(key.to_string(), target);
        } else {
            warnings.push(format!(
                "nginx stream map({var_name}): invalid SNI pattern '{key}'; skipped"
            ));
        }
    }
    table
}

#[derive(Default)]
struct StreamServerDraft {
    addrs: Vec<String>,
    is_udp: bool,
    enable_ssl: bool,
    proxy_protocol: bool,
    reuse_port: bool,
    fastopen: Option<usize>,
    tcp_idle: Option<Duration>,
    tcp_interval: Option<Duration>,
    tcp_probe_count: Option<usize>,
    proxy_pass: Option<String>,
    connect_timeout: Option<Duration>,
    idle_timeout: Option<Duration>,
    sni_read_timeout: Option<Duration>,
    udp_responses: Option<u32>,
    send_proxy_protocol: Option<String>,
    ip_rules: Vec<(bool, String)>,
    access_log: Option<String>,
    tls: NginxTlsSpec,
}

fn apply_stream_listen(
    args: &[String],
    draft: &mut StreamServerDraft,
    warnings: &mut Vec<String>,
) {
    let spec = parse_nginx_listen_details(args);
    if !draft.addrs.contains(&spec.addr) {
        draft.addrs.push(spec.addr);
    }
    if spec.udp {
        draft.is_udp = true;
    }
    draft.enable_ssl |= spec.ssl;
    if spec.proxy_protocol {
        draft.proxy_protocol = true;
    }
    if spec.reuse_port {
        draft.reuse_port = true;
    }
    if draft.fastopen.is_none() {
        draft.fastopen = spec.fastopen;
    }
    if draft.tcp_idle.is_none() {
        draft.tcp_idle = spec.tcp_idle;
    }
    if draft.tcp_interval.is_none() {
        draft.tcp_interval = spec.tcp_interval;
    }
    if draft.tcp_probe_count.is_none() {
        draft.tcp_probe_count = spec.tcp_probe_count;
    }
    if spec.http3 {
        warnings.push(
            "nginx stream listen: 'http3/quic' is ignored on Layer-4 stream"
                .to_string(),
        );
    }
}

fn apply_stream_directive(
    args: &[String],
    stream_label: &str,
    log_formats: &HashMap<String, bool>,
    draft: &mut StreamServerDraft,
    warnings: &mut Vec<String>,
) {
    let key = args.first().map(String::as_str).unwrap_or_default();
    match key {
        "listen" => apply_stream_listen(&args[1..], draft, warnings),
        "proxy_pass" => draft.proxy_pass = args.get(1).cloned(),
        "proxy_connect_timeout" => {
            if let Some(d) = args.get(1).and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                draft.connect_timeout = Some(d);
            }
        },
        "proxy_timeout" => {
            if let Some(d) = args.get(1).and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                draft.idle_timeout = Some(d);
            }
        },
        "ssl_handshake_timeout" => {
            if let Some(d) = args.get(1).and_then(|v| parse_nginx_duration(v))
                && !d.is_zero()
            {
                draft.sni_read_timeout = Some(d);
            }
        },
        "proxy_responses" => {
            if let Some(n) = args.get(1).and_then(|v| v.parse::<u32>().ok()) {
                draft.udp_responses = Some(n);
            }
        },
        "proxy_protocol" => {
            if args.get(1).map(String::as_str) == Some("on") {
                draft.send_proxy_protocol = Some("on".to_string());
            }
        },
        "allow" | "deny" => {
            if let Some(ip) = args.get(1) {
                draft.ip_rules.push((key == "allow", ip.clone()));
            }
        },
        "access_log" => {
            if let Some(val) = format_access_log_value(&args[1..], log_formats)
            {
                draft.access_log = val;
            }
        },
        "ssl_preread" | "proxy_buffer_size" | "tcp_nodelay" => {},
        other if draft.tls.apply_directive(other, &args[1..]) => {},
        other => warnings.push(format!(
            "nginx stream({stream_label}): skipped directive '{other}'"
        )),
    }
}

struct ResolvedStreamTarget {
    upstream: Option<String>,
    fallback_upstream: Option<String>,
    sni_routes: Option<BTreeMap<String, String>>,
}

fn resolve_stream_target(
    target: &str,
    stream_name: &str,
    is_udp: bool,
    sni_maps: &HashMap<String, SniMapTable>,
    backup_upstreams: &HashMap<String, String>,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) -> Option<ResolvedStreamTarget> {
    if let Some(var_raw) = target.strip_prefix('$') {
        let var_name = var_raw.trim_matches(|c| c == '{' || c == '}');
        let Some(table) = sni_maps.get(var_name) else {
            warnings.push(format!(
                "nginx stream({stream_name}): dynamic proxy_pass '{target}' could not be resolved from a '$ssl_preread_server_name' map; skipped"
            ));
            return None;
        };
        if is_udp {
            warnings.push(format!(
                "nginx stream({stream_name}): UDP stream does not support SNI routing '{target}'; skipped"
            ));
            return None;
        }
        if table.routes.is_empty() && table.default_upstream.is_none() {
            warnings.push(format!(
                "nginx stream({stream_name}): SNI map '{var_name}' has no valid routes or default upstream; skipped"
            ));
            return None;
        }
        let fallback = table
            .default_upstream
            .as_deref()
            .and_then(|u| backup_upstreams.get(u))
            .cloned();
        let sni_routes =
            (!table.routes.is_empty()).then(|| table.routes.clone());
        return Some(ResolvedStreamTarget {
            upstream: table.default_upstream.clone(),
            fallback_upstream: fallback,
            sni_routes,
        });
    }
    let (up_name, _) = ensure_proxy_upstream(target, config);
    let fallback = backup_upstreams.get(&up_name).cloned();
    Some(ResolvedStreamTarget {
        upstream: Some(up_name),
        fallback_upstream: fallback,
        sni_routes: None,
    })
}

fn attach_stream_tls(
    draft: &StreamServerDraft,
    stream_name: &str,
    config: &mut PingapConfig,
    stream: &mut StreamConf,
    warnings: &mut Vec<String>,
) {
    if draft.is_udp {
        if draft.enable_ssl || !draft.tls.certs.is_empty() {
            warnings.push(format!(
                "nginx stream({stream_name}): UDP stream does not support TLS options; skipped"
            ));
        }
        return;
    }
    if draft.tls.certs.is_empty() {
        if draft.enable_ssl {
            warnings.push(format!(
                "nginx stream({stream_name}): `listen ... ssl` lacks ssl_certificate / ssl_certificate_key"
            ));
        }
        return;
    }
    for (idx, (cert, key)) in draft.tls.certs.iter().enumerate() {
        let base = if idx == 0 {
            stream_name.to_string()
        } else {
            format!("{stream_name}_{}", idx + 1)
        };
        let cert_name = unique_name(&config.certificates, &base);
        config.certificates.insert(
            cert_name,
            CertificateConf {
                tls_cert: Some(cert.clone()),
                tls_key: Some(key.clone()),
                is_default: (idx == 0).then_some(true),
                ocsp_stapling: draft.tls.stapling,
                ..Default::default()
            },
        );
    }
    stream.global_certificates = Some(true);
    let (min_v, max_v) = parse_ssl_protocols_minmax(&draft.tls.protocols);
    stream.tls_min_version = min_v;
    stream.tls_max_version = max_v;
    stream.tls_cipher_list.clone_from(&draft.tls.ciphers);
    stream.tls_ciphersuites.clone_from(&draft.tls.ciphersuites);
    if let Some(ca) = &draft.tls.client_ca
        && draft.tls.verify_client.as_deref() != Some("off")
    {
        stream.tls_client_ca = Some(ca.clone());
        stream.tls_client_auth =
            Some(if draft.tls.verify_client.as_deref() == Some("optional") {
                "optional".to_string()
            } else {
                "require".to_string()
            });
        stream.tls_client_crl.clone_from(&draft.tls.client_crl);
    }
}

fn finalize_stream_server(
    body: &[NginxItem],
    idx: usize,
    log_formats: &HashMap<String, bool>,
    sni_maps: &HashMap<String, SniMapTable>,
    backup_upstreams: &HashMap<String, String>,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) {
    let stream_name = unique_name(&config.streams, &format!("stream_{idx}"));
    let mut draft = StreamServerDraft::default();
    for item in body {
        match item {
            NginxItem::Directive(args) => apply_stream_directive(
                args,
                &stream_name,
                log_formats,
                &mut draft,
                warnings,
            ),
            NginxItem::Block(head, _) => warnings.push(format!(
                "nginx stream({stream_name}): skipped block '{}'",
                head.join(" ")
            )),
        }
    }
    let Some(proxy_pass) = draft.proxy_pass.clone() else {
        warnings.push(format!(
            "nginx stream({stream_name}): missing proxy_pass; skipped"
        ));
        return;
    };
    let Some(resolved) = resolve_stream_target(
        &proxy_pass,
        &stream_name,
        draft.is_udp,
        sni_maps,
        backup_upstreams,
        config,
        warnings,
    ) else {
        return;
    };
    let upstream = resolved.upstream;
    let fallback_upstream = resolved.fallback_upstream;
    let sni_routes = resolved.sni_routes;
    if draft.addrs.is_empty() {
        warnings.push(format!(
            "nginx stream({stream_name}): missing listen address; skipped"
        ));
        return;
    }
    if draft.is_udp && draft.addrs.iter().any(|a| a.starts_with("unix:")) {
        warnings.push(format!(
            "nginx stream({stream_name}): UDP stream does not support unix socket addresses; skipped"
        ));
        return;
    }
    let acl = compile_nginx_ip_acl(
        &draft.ip_rules,
        &format!("stream({stream_name})"),
        warnings,
    );
    let send_pp = draft
        .send_proxy_protocol
        .as_ref()
        .map(|_| if draft.is_udp { "v2" } else { "v1" }.to_string());
    if draft.is_udp && draft.proxy_protocol {
        warnings.push(format!(
            "nginx stream({stream_name}): UDP stream does not support inbound proxy_protocol; skipped"
        ));
    }
    let mut stream = StreamConf {
        addr: draft.addrs.join(","),
        protocol: draft.is_udp.then(|| "udp".to_string()),
        upstream,
        fallback_upstream,
        sni_routes,
        proxy_protocol: (!draft.is_udp && draft.proxy_protocol).then_some(true),
        send_proxy_protocol: send_pp,
        access_log: draft.access_log.clone(),
        connect_timeout: (!draft.is_udp)
            .then_some(draft.connect_timeout)
            .flatten(),
        idle_timeout: draft.idle_timeout,
        sni_read_timeout: (!draft.is_udp)
            .then_some(draft.sni_read_timeout)
            .flatten(),
        udp_responses: draft.is_udp.then_some(draft.udp_responses).flatten(),
        allow_ips: acl.allow_ips,
        deny_ips: acl.deny_ips,
        reuse_port: draft.reuse_port.then_some(true),
        tcp_fastopen: (!draft.is_udp).then_some(draft.fastopen).flatten(),
        tcp_idle: (!draft.is_udp).then_some(draft.tcp_idle).flatten(),
        tcp_interval: (!draft.is_udp).then_some(draft.tcp_interval).flatten(),
        tcp_probe_count: (!draft.is_udp)
            .then_some(draft.tcp_probe_count)
            .flatten(),
        ..Default::default()
    };
    attach_stream_tls(&draft, &stream_name, config, &mut stream, warnings);
    config.streams.insert(stream_name, stream);
}

/// Translates an Nginx top-level `stream { ... }` block into `[streams.*]`
/// and `[upstreams.*]` entries.
pub(super) fn collect_nginx_stream_block(
    body: &[NginxItem],
    config: &mut PingapConfig,
    backup_upstreams: &mut HashMap<String, String>,
    warnings: &mut Vec<String>,
) {
    let mut log_formats = HashMap::new();
    let mut sni_maps = HashMap::new();
    let mut servers = Vec::new();
    for item in body {
        match item {
            NginxItem::Block(head, sub) => {
                match head.first().map(String::as_str) {
                    Some("upstream") => {
                        collect_nginx_upstream_with_backup(
                            head,
                            sub,
                            config,
                            backup_upstreams,
                            warnings,
                        );
                    },
                    Some("map") => {
                        if let (Some(src), Some(var)) =
                            (head.get(1), head.get(2))
                        {
                            let var_name = var.trim_start_matches('$');
                            if src == "$ssl_preread_server_name" {
                                sni_maps.insert(
                                    var_name.to_string(),
                                    parse_stream_sni_map(
                                        var_name, sub, warnings,
                                    ),
                                );
                            } else {
                                warnings.push(format!(
                                    "nginx stream map '{src} {var}' is not supported automatically (only $ssl_preread_server_name maps translate to sni_routes)"
                                ));
                            }
                        }
                    },
                    Some("server") => servers.push(sub.clone()),
                    _ => warnings.push(format!(
                        "nginx stream: skipped block '{}'",
                        head.join(" ")
                    )),
                }
            },
            NginxItem::Directive(args) => {
                if args.first().map(String::as_str) == Some("log_format") {
                    if let Some((name, is_json)) =
                        parse_log_format_directive(&args[1..])
                    {
                        log_formats.insert(name, is_json);
                    }
                } else {
                    let key =
                        args.first().map(String::as_str).unwrap_or_default();
                    if !matches!(
                        key,
                        "ssl_preread"
                            | "proxy_protocol"
                            | "proxy_connect_timeout"
                            | "proxy_timeout"
                            | "tcp_nodelay"
                    ) {
                        warnings.push(format!(
                            "nginx stream: skipped directive '{}'",
                            args.join(" ")
                        ));
                    }
                }
            },
        }
    }
    for (idx, srv_body) in servers.iter().enumerate() {
        finalize_stream_server(
            srv_body,
            idx + 1,
            &log_formats,
            &sni_maps,
            backup_upstreams,
            config,
            warnings,
        );
    }
}
