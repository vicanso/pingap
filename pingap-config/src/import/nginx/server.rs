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
use super::super::{insert_or_merge_server, sanitize_id, unique_name};
use super::NginxHttpContext;
use super::listen_tls::{
    NginxTlsSpec, parse_nginx_listen_details, parse_ssl_protocols_minmax,
};
use super::location::{
    LocationOutput, NginxLocationDraft, ServerLocationEnv, apply_nginx_return,
    collect_location_block_recursive, extract_internal_proxy_target,
    has_internal_directive, normalize_internal_key,
};
use super::plugins::finalize_nginx_location;
use super::scoped::{
    NginxScopedSettings, ScopeOverrides, explain_unsupported_nginx_directive,
    try_apply_scoped_directive,
};
use super::upstream::ensure_proxy_upstream;
use crate::{CertificateConf, PingapConfig, ServerConf};
use regex::Regex;
use std::collections::HashMap;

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

pub(super) fn collect_nginx_server(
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
