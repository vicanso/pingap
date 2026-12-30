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

//! Static translators converting common Nginx (`nginx.conf`) and Caddy
//! (`Caddyfile`) configurations into draft Pingap TOML configurations.
//!
//! Supported directives produce ready-to-validate `[servers.*]`,
//! `[locations.*]`, `[upstreams.*]`, `[certificates.*]`, and `[plugins.*]`
//! sections, while unrecognized directives are recorded in both structured
//! `warnings` and `# TODO(...)` header comments so operators know exactly
//! what requires manual review.

use crate::{
    CertificateConf, Error, LocationConf, PingapConfig, PingapTomlConfig,
    Result, ServerConf, UpstreamConf,
};
use bytesize::ByteSize;
use serde::Serialize;
use std::collections::HashMap;
use std::str::FromStr;
use toml::Value;
use toml::map::Map;

/// Output of translating an Nginx or Caddy configuration to Pingap TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportResult {
    /// Generated Pingap TOML document (prefixed with `# TODO` comments when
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum NginxItem {
    Directive(Vec<String>),
    Block(Vec<String>, Vec<NginxItem>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NginxTok {
    Word(String),
    LBrace,
    RBrace,
    Semi,
}

fn push_escaped_quoted_char(word: &mut String, quote: char, c: char) {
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

fn read_quoted_word(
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

fn tokenize_nginx(input: &str) -> Result<Vec<NginxTok>> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == '#' {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
            continue;
        }
        match ch {
            '{' => {
                chars.next();
                tokens.push(NginxTok::LBrace);
            },
            '}' => {
                chars.next();
                tokens.push(NginxTok::RBrace);
            },
            ';' => {
                chars.next();
                tokens.push(NginxTok::Semi);
            },
            '\'' | '"' => {
                let quote = chars.next().unwrap_or(ch);
                let (word, closed) = read_quoted_word(&mut chars, quote, true);
                if !closed {
                    return Err(Error::Invalid {
                        message: "unterminated quoted string in nginx config"
                            .to_string(),
                    });
                }
                tokens.push(NginxTok::Word(word));
            },
            _ => {
                let mut word = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() || matches!(c, '{' | '}' | ';' | '#') {
                        break;
                    }
                    word.push(c);
                    chars.next();
                }
                tokens.push(NginxTok::Word(word));
            },
        }
    }
    Ok(tokens)
}

fn parse_nginx_items(
    tokens: &[NginxTok],
    pos: &mut usize,
    stop_at_rbrace: bool,
) -> Result<Vec<NginxItem>> {
    let mut items = Vec::new();
    let mut current: Vec<String> = Vec::new();
    while *pos < tokens.len() {
        match &tokens[*pos] {
            NginxTok::Word(word) => {
                current.push(word.clone());
                *pos += 1;
            },
            NginxTok::Semi => {
                *pos += 1;
                if !current.is_empty() {
                    items.push(NginxItem::Directive(std::mem::take(
                        &mut current,
                    )));
                }
            },
            NginxTok::LBrace => {
                *pos += 1;
                let head = std::mem::take(&mut current);
                let body = parse_nginx_items(tokens, pos, true)?;
                items.push(NginxItem::Block(head, body));
            },
            NginxTok::RBrace => {
                if !stop_at_rbrace {
                    return Err(Error::Invalid {
                        message: "unexpected '}' in nginx config".to_string(),
                    });
                }
                if !current.is_empty() {
                    items.push(NginxItem::Directive(std::mem::take(
                        &mut current,
                    )));
                }
                *pos += 1;
                return Ok(items);
            },
        }
    }
    if stop_at_rbrace {
        return Err(Error::Invalid {
            message: "unclosed '{' block in nginx config".to_string(),
        });
    }
    if !current.is_empty() {
        items.push(NginxItem::Directive(current));
    }
    Ok(items)
}

fn sanitize_id(raw: &str, fallback: &str) -> String {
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

fn unique_name(existing: &HashMap<String, impl Sized>, base: &str) -> String {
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

fn insert_plugin(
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

fn parse_nginx_listen(args: &[String]) -> (String, bool, bool) {
    let ssl = args.iter().any(|arg| arg == "ssl");
    let http2 = args.iter().any(|arg| arg == "http2");
    let raw = args
        .iter()
        .map(String::as_str)
        .find(|arg| !is_nginx_listen_param(arg))
        .unwrap_or("");
    (normalize_nginx_listen_addr(raw, ssl), ssl, http2)
}

fn parse_nginx_upstream_server(args: &[String]) -> Option<String> {
    let addr = args.first()?.trim();
    if addr.is_empty() {
        return None;
    }
    let mut weight = None;
    for arg in args.iter().skip(1) {
        if let Some(w) = arg.strip_prefix("weight=") {
            weight = w.parse::<usize>().ok();
        }
    }
    let formatted = match weight {
        Some(w) if w != 1 => format!("{addr} {w}"),
        _ => addr.to_string(),
    };
    Some(formatted)
}

fn collect_nginx_upstream(
    head: &[String],
    body: &[NginxItem],
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) {
    let raw_name = head.get(1).map(String::as_str).unwrap_or("upstream");
    let name = sanitize_id(raw_name, "upstream");
    let mut addrs = Vec::new();
    for item in body {
        match item {
            NginxItem::Directive(args) => {
                match args.first().map(String::as_str) {
                    Some("server") => {
                        if let Some(addr) =
                            parse_nginx_upstream_server(&args[1..])
                        {
                            addrs.push(addr);
                        }
                    },
                    Some("least_conn" | "ip_hash" | "keepalive") => {
                        warnings.push(format!(
                        "nginx upstream({name}): directive '{}' noted; review upstream algo/keepalive settings",
                        args.join(" ")
                    ));
                    },
                    _ => warnings.push(format!(
                        "nginx upstream({name}): skipped directive '{}'",
                        args.join(" ")
                    )),
                }
            },
            NginxItem::Block(sub_head, _) => warnings.push(format!(
                "nginx upstream({name}): skipped block '{}'",
                sub_head.join(" ")
            )),
        }
    }
    if !addrs.is_empty() {
        config.upstreams.insert(
            name,
            UpstreamConf {
                addrs,
                ..Default::default()
            },
        );
    }
}

fn parse_nginx_location_selector(head: &[String]) -> String {
    match (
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
    }
}

fn parse_nginx_size(raw: &str) -> Option<ByteSize> {
    let trimmed = raw.trim();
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

fn normalize_proxy_target(target: &str) -> (String, String, Option<String>) {
    let is_https = target.starts_with("https://");
    let stripped = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))
        .unwrap_or(target);
    let authority = stripped.split('/').next().unwrap_or(stripped);
    let (host, has_port) = if let Some(rest) = authority.strip_prefix('[') {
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
    };
    let addr = if has_port {
        authority.to_string()
    } else {
        let default_port = if is_https { 443 } else { 80 };
        if host.contains(':') && !authority.starts_with('[') {
            format!("[{authority}]:{default_port}")
        } else {
            format!("{authority}:{default_port}")
        }
    };
    (authority.to_string(), addr, is_https.then_some(host))
}

fn ensure_proxy_upstream(
    target: &str,
    config: &mut PingapConfig,
) -> (String, bool) {
    let is_https = target.starts_with("https://");
    let (authority, addr, sni) = normalize_proxy_target(target);
    let sanitized = sanitize_id(&authority, "backend");
    if config.upstreams.contains_key(&authority) {
        return (authority, is_https);
    }
    if config.upstreams.contains_key(&sanitized) {
        return (sanitized, is_https);
    }
    config.upstreams.insert(
        sanitized.clone(),
        UpstreamConf {
            addrs: vec![addr],
            sni,
            ..Default::default()
        },
    );
    (sanitized, is_https)
}

#[derive(Default)]
struct NginxLocationDraft {
    loc: LocationConf,
    add_headers: Vec<String>,
    redirect: Option<(u16, String)>,
}

fn apply_nginx_location_directive(
    args: &[String],
    loc_name: &str,
    draft: &mut NginxLocationDraft,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) {
    let key = args.first().map(String::as_str).unwrap_or_default();
    match key {
        "proxy_pass" => {
            if let Some(target) = args.get(1) {
                let (upstream_name, _) = ensure_proxy_upstream(target, config);
                draft.loc.upstream = Some(upstream_name);
            }
        },
        "proxy_set_header" => {
            if let (Some(h_name), Some(h_val)) = (args.get(1), args.get(2)) {
                let lower = h_name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "x-real-ip"
                        | "x-forwarded-for"
                        | "x-forwarded-proto"
                        | "x-forwarded-host"
                        | "x-forwarded-port"
                ) {
                    draft.loc.enable_reverse_proxy_headers = Some(true);
                } else if lower != "host" && lower != "connection" {
                    draft
                        .loc
                        .proxy_set_headers
                        .get_or_insert_with(Vec::new)
                        .push(format!("{h_name}: {h_val}"));
                }
            }
        },
        "add_header" => {
            if let (Some(h_name), Some(h_val)) = (args.get(1), args.get(2)) {
                draft.add_headers.push(format!("{h_name}: {h_val}"));
            }
        },
        "rewrite" => {
            if let (Some(pat), Some(rep)) = (args.get(1), args.get(2)) {
                draft.loc.rewrite = Some(format!("{pat} {rep}"));
            }
        },
        "return" => {
            if let (Some(code_str), Some(target)) = (args.get(1), args.get(2))
                && let Ok(code) = code_str.parse::<u16>()
                && (300..400).contains(&code)
            {
                draft.redirect = Some((code, target.clone()));
            } else {
                warnings.push(format!(
                    "nginx location({loc_name}): manual review needed for '{}'",
                    args.join(" ")
                ));
            }
        },
        "client_max_body_size" => {
            if let Some(sz) = args.get(1).and_then(|v| parse_nginx_size(v)) {
                draft.loc.client_max_body_size = Some(sz);
            }
        },
        "proxy_http_version" | "proxy_buffering" => {},
        _ => warnings.push(format!(
            "nginx location({loc_name}): skipped directive '{}'",
            args.join(" ")
        )),
    }
}

fn finalize_nginx_location(
    base_name: &str,
    mut draft: NginxLocationDraft,
    config: &mut PingapConfig,
) -> String {
    let loc_name = unique_name(&config.locations, base_name);
    let mut plugins = Vec::new();
    if !draft.add_headers.is_empty() {
        let plugin_name = insert_plugin(
            &mut config.plugins,
            &format!("{loc_name}_headers"),
            vec![
                ("category", Value::String("response_headers".to_string())),
                (
                    "set_headers",
                    Value::Array(
                        draft
                            .add_headers
                            .into_iter()
                            .map(Value::String)
                            .collect(),
                    ),
                ),
            ],
        );
        plugins.push(plugin_name);
    }
    if let Some((_status, target)) = draft.redirect {
        let http_to_https = target.starts_with("https://$host");
        let mut entries =
            vec![("category", Value::String("redirect".to_string()))];
        if http_to_https {
            entries.push(("http_to_https", Value::Boolean(true)));
        } else {
            entries.push(("prefix", Value::String(target)));
        }
        let plugin_name = insert_plugin(
            &mut config.plugins,
            &format!("{loc_name}_redirect"),
            entries,
        );
        plugins.push(plugin_name);
    }
    if !plugins.is_empty() {
        draft.loc.plugins = Some(plugins);
    }
    config.locations.insert(loc_name.clone(), draft.loc);
    loc_name
}

fn addrs_overlap(a: &str, b: &str) -> bool {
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
    if let Some(new_locs) = incoming.locations {
        let locs = existing.locations.get_or_insert_with(Vec::new);
        for loc in new_locs {
            if !locs.contains(&loc) {
                locs.push(loc);
            }
        }
    }
}

fn insert_or_merge_server(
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

fn collect_nginx_server(
    body: &[NginxItem],
    server_idx: usize,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) {
    let mut addrs = Vec::new();
    let mut hosts = Vec::new();
    let mut ssl_cert = None;
    let mut ssl_key = None;
    let mut enable_ssl = false;
    let mut enable_h2 = false;
    let mut loc_blocks = Vec::new();
    let mut default_upstream: Option<String> = None;

    for item in body {
        match item {
            NginxItem::Directive(args) => {
                match args.first().map(String::as_str) {
                    Some("listen") => {
                        let (addr, ssl, h2) = parse_nginx_listen(&args[1..]);
                        enable_ssl |= ssl;
                        enable_h2 |= h2;
                        if !addrs.contains(&addr) {
                            addrs.push(addr);
                        }
                    },
                    Some("http2") => {
                        if args.get(1).is_some_and(|v| v == "on") {
                            enable_h2 = true;
                        }
                    },
                    Some("server_name") => {
                        for host in &args[1..] {
                            if host != "_" && !host.is_empty() {
                                hosts.push(host.clone());
                            }
                        }
                    },
                    Some("ssl_certificate") => ssl_cert = args.get(1).cloned(),
                    Some("ssl_certificate_key") => {
                        ssl_key = args.get(1).cloned()
                    },
                    Some("return") => {
                        let mut draft = NginxLocationDraft::default();
                        draft.loc.path = Some("/".to_string());
                        apply_nginx_location_directive(
                            args,
                            "root_return",
                            &mut draft,
                            config,
                            warnings,
                        );
                        if draft.redirect.is_some() {
                            loc_blocks.push((
                                vec!["location".to_string(), "/".to_string()],
                                vec![NginxItem::Directive(args.clone())],
                            ));
                        }
                    },
                    Some("proxy_pass") => {
                        if let Some(t) = args.get(1) {
                            default_upstream =
                                Some(ensure_proxy_upstream(t, config).0);
                        }
                    },
                    _ => warnings.push(format!(
                        "nginx server[{server_idx}]: skipped directive '{}'",
                        args.join(" ")
                    )),
                }
            },
            NginxItem::Block(head, sub)
                if head.first().map(String::as_str) == Some("location") =>
            {
                loc_blocks.push((head.clone(), sub.clone()));
            },
            NginxItem::Block(head, _) => warnings.push(format!(
                "nginx server[{server_idx}]: skipped block '{}'",
                head.join(" ")
            )),
        }
    }

    let base_server = hosts
        .first()
        .map(|h| sanitize_id(h, "server"))
        .unwrap_or_else(|| format!("server_{server_idx}"));
    let server_name = unique_name(&config.servers, &base_server);
    let host_filter = (!hosts.is_empty()).then(|| hosts.join(","));

    let mut has_tls = false;
    if let (Some(cert), Some(key)) = (ssl_cert, ssl_key) {
        let cert_name = unique_name(&config.certificates, &server_name);
        config.certificates.insert(
            cert_name,
            CertificateConf {
                domains: host_filter.clone(),
                tls_cert: Some(cert),
                tls_key: Some(key),
                ..Default::default()
            },
        );
        has_tls = true;
    } else if enable_ssl {
        warnings.push(format!(
            "nginx server({server_name}): `listen ... ssl` lacks ssl_certificate / ssl_certificate_key"
        ));
    }

    let mut server_locations = Vec::new();
    for (idx, (head, sub)) in loc_blocks.into_iter().enumerate() {
        let selector = parse_nginx_location_selector(&head);
        let mut draft = NginxLocationDraft::default();
        draft.loc.path = Some(selector.clone());
        draft.loc.host.clone_from(&host_filter);
        draft.loc.upstream.clone_from(&default_upstream);
        let candidate_name = format!(
            "{server_name}_{}",
            sanitize_id(&selector, &format!("loc_{idx}"))
        );
        for item in sub {
            match item {
                NginxItem::Directive(args) => apply_nginx_location_directive(
                    &args,
                    &candidate_name,
                    &mut draft,
                    config,
                    warnings,
                ),
                NginxItem::Block(sub_head, _) => warnings.push(format!(
                    "nginx location({candidate_name}): skipped block '{}'",
                    sub_head.join(" ")
                )),
            }
        }
        server_locations.push(finalize_nginx_location(
            &candidate_name,
            draft,
            config,
        ));
    }

    if server_locations.is_empty() && default_upstream.is_some() {
        let mut draft = NginxLocationDraft::default();
        draft.loc.path = Some("/".to_string());
        draft.loc.host = host_filter;
        draft.loc.upstream = default_upstream;
        server_locations.push(finalize_nginx_location(
            &format!("{server_name}_root"),
            draft,
            config,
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
    insert_or_merge_server(
        config,
        server_name,
        ServerConf {
            addr: listen_addr,
            locations: (!server_locations.is_empty())
                .then_some(server_locations),
            global_certificates: has_tls.then_some(true),
            enabled_h2: enable_h2.then_some(true),
            ..Default::default()
        },
        "nginx",
        warnings,
    );
}

fn format_import_result(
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
        let header: String =
            warnings.iter().map(|w| format!("# TODO: {w}\n")).collect();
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

/// Translates an Nginx configuration (`nginx.conf` or `conf.d/*.conf`) into a
/// draft Pingap TOML configuration plus conversion warnings.
pub fn convert_nginx_to_toml(input: &str) -> Result<ImportResult> {
    let tokens = tokenize_nginx(input)?;
    let mut pos = 0;
    let ast = parse_nginx_items(&tokens, &mut pos, false)?;

    let mut top_items = Vec::new();
    let mut warnings = Vec::new();
    for item in ast {
        match item {
            NginxItem::Block(head, body)
                if head.first().map(String::as_str) == Some("http") =>
            {
                top_items.extend(body);
            },
            NginxItem::Block(head, _)
                if matches!(
                    head.first().map(String::as_str),
                    Some("events" | "stream")
                ) =>
            {
                warnings.push(format!(
                    "nginx top-level block '{}' skipped",
                    head.join(" ")
                ));
            },
            other => top_items.push(other),
        }
    }

    let mut config = PingapConfig::default();
    let mut server_blocks = Vec::new();
    for item in top_items {
        match item {
            NginxItem::Block(head, body)
                if head.first().map(String::as_str) == Some("upstream") =>
            {
                collect_nginx_upstream(
                    &head,
                    &body,
                    &mut config,
                    &mut warnings,
                );
            },
            NginxItem::Block(head, body)
                if head.first().map(String::as_str) == Some("server") =>
            {
                server_blocks.push(body);
            },
            NginxItem::Block(head, _) => warnings
                .push(format!("nginx block '{}' skipped", head.join(" "))),
            NginxItem::Directive(args) => warnings
                .push(format!("nginx directive '{}' skipped", args.join(" "))),
        }
    }

    for (idx, body) in server_blocks.iter().enumerate() {
        collect_nginx_server(body, idx + 1, &mut config, &mut warnings);
    }

    format_import_result(config, warnings)
}

#[derive(Debug, Clone)]
struct CaddyLine {
    tokens: Vec<String>,
    block: Option<Vec<CaddyLine>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CaddyTok {
    Word(String),
    LBrace,
    RBrace,
    Newline,
}

fn push_caddy_line_tokens(
    line: &str,
    tokens: &mut Vec<CaddyTok>,
) -> Result<()> {
    let mut chars = line.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == '#' {
            break;
        }
        if ch == '"' || ch == '\'' || ch == '`' {
            let quote = chars.next().unwrap_or(ch);
            let (val, closed) =
                read_quoted_word(&mut chars, quote, quote != '`');
            if !closed {
                return Err(Error::Invalid {
                    message: "unterminated quoted string in Caddyfile"
                        .to_string(),
                });
            }
            tokens.push(CaddyTok::Word(val));
            continue;
        }
        if ch == '{' {
            chars.next();
            tokens.push(CaddyTok::LBrace);
            continue;
        }
        if ch == '}' {
            chars.next();
            tokens.push(CaddyTok::RBrace);
            continue;
        }
        let mut word = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() || matches!(c, '#' | '{' | '}') {
                break;
            }
            word.push(c);
            chars.next();
        }
        if !word.is_empty() {
            tokens.push(CaddyTok::Word(word));
        }
    }
    Ok(())
}

fn tokenize_caddy(input: &str) -> Result<Vec<CaddyTok>> {
    let mut tokens = Vec::new();
    for line in input.lines() {
        push_caddy_line_tokens(line, &mut tokens)?;
        tokens.push(CaddyTok::Newline);
    }
    Ok(tokens)
}

fn parse_caddy_items(
    tokens: &[CaddyTok],
    pos: &mut usize,
    stop_at_rbrace: bool,
) -> Result<Vec<CaddyLine>> {
    let mut result = Vec::new();
    let mut current: Vec<String> = Vec::new();
    while *pos < tokens.len() {
        match &tokens[*pos] {
            CaddyTok::Word(word) => {
                current.push(word.clone());
                *pos += 1;
            },
            CaddyTok::Newline => {
                *pos += 1;
                if !current.is_empty()
                    && !current.last().is_some_and(|w| w.ends_with(','))
                {
                    result.push(CaddyLine {
                        tokens: std::mem::take(&mut current),
                        block: None,
                    });
                }
            },
            CaddyTok::LBrace => {
                *pos += 1;
                let head = std::mem::take(&mut current);
                let block = parse_caddy_items(tokens, pos, true)?;
                result.push(CaddyLine {
                    tokens: head,
                    block: Some(block),
                });
            },
            CaddyTok::RBrace => {
                if !stop_at_rbrace {
                    return Err(Error::Invalid {
                        message: "unexpected '}' in Caddyfile".to_string(),
                    });
                }
                if !current.is_empty() {
                    result.push(CaddyLine {
                        tokens: std::mem::take(&mut current),
                        block: None,
                    });
                }
                *pos += 1;
                return Ok(result);
            },
        }
    }
    if stop_at_rbrace {
        return Err(Error::Invalid {
            message: "unclosed '{' block in Caddyfile".to_string(),
        });
    }
    if !current.is_empty() {
        result.push(CaddyLine {
            tokens: current,
            block: None,
        });
    }
    Ok(result)
}

struct CaddySiteAddr {
    host: Option<String>,
    port: Option<u16>,
    wants_tls: bool,
    explicit_http: bool,
}

fn parse_caddy_site_addr(site: &str) -> CaddySiteAddr {
    let trimmed = site.trim().trim_end_matches(',');
    let (scheme_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (Some(true), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (Some(false), r)
    } else {
        (None, trimmed)
    };
    let explicit_http = scheme_tls == Some(false);
    let host_port = rest.split('/').next().unwrap_or(rest);

    if let Some(after_open) = host_port.strip_prefix('[')
        && let Some((inner, after)) = after_open.split_once(']')
    {
        let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        let wants_tls = scheme_tls.unwrap_or_else(|| port != Some(80));
        let host = (!inner.is_empty()).then(|| format!("[{inner}]"));
        return CaddySiteAddr {
            host,
            port,
            wants_tls,
            explicit_http,
        };
    }

    if host_port.matches(':').count() > 1 {
        let wants_tls = scheme_tls.unwrap_or(true);
        return CaddySiteAddr {
            host: Some(host_port.to_string()),
            port: None,
            wants_tls,
            explicit_http,
        };
    }

    if let Some(port_only) = host_port.strip_prefix(':') {
        return CaddySiteAddr {
            host: None,
            port: port_only.parse().ok(),
            wants_tls: scheme_tls == Some(true),
            explicit_http,
        };
    }

    if let Some((host, port)) = host_port.split_once(':')
        && let Ok(p) = port.parse::<u16>()
    {
        let wants_tls = scheme_tls.unwrap_or(p != 80);
        return CaddySiteAddr {
            host: (!host.is_empty()).then(|| host.to_string()),
            port: Some(p),
            wants_tls,
            explicit_http,
        };
    }

    let wants_tls = scheme_tls.unwrap_or(true);
    let host = (!host_port.is_empty()).then(|| host_port.to_string());
    CaddySiteAddr {
        host,
        port: None,
        wants_tls,
        explicit_http,
    }
}

#[derive(Default)]
struct CaddySiteDirectives {
    headers: Vec<String>,
    encode: bool,
    redirect: Option<String>,
    static_dir: Option<String>,
    tls_files: Option<(String, String)>,
    tls_off: bool,
    routes: Vec<(String, Option<String>, Vec<String>)>,
}

fn collect_caddy_directive(
    line: &CaddyLine,
    site_name: &str,
    draft: &mut CaddySiteDirectives,
    warnings: &mut Vec<String>,
) {
    let cmd = line.tokens.first().map(String::as_str).unwrap_or_default();
    match cmd {
        "reverse_proxy" => {
            let mut rest = &line.tokens[1..];
            let matcher = rest.first().filter(|t| t.starts_with('/')).cloned();
            if matcher.is_some() {
                rest = &rest[1..];
            }
            let upstreams: Vec<String> = rest
                .iter()
                .filter(|t| !t.starts_with('@'))
                .cloned()
                .collect();
            if !upstreams.is_empty() {
                draft.routes.push((
                    matcher.unwrap_or_else(|| "/".to_string()),
                    None,
                    upstreams,
                ));
            }
        },
        "handle" | "handle_path" => {
            let prefix = line
                .tokens
                .get(1)
                .map(|p| p.trim_end_matches('*').to_string())
                .unwrap_or_else(|| "/".to_string());
            let rewrite = (cmd == "handle_path" && prefix != "/").then(|| {
                let clean = prefix.trim_end_matches('/');
                format!("^{clean}(.*)$ $1")
            });
            if let Some(sub) = &line.block {
                for inner in sub {
                    if inner.tokens.first().map(String::as_str)
                        == Some("reverse_proxy")
                    {
                        let addrs: Vec<String> = inner.tokens[1..]
                            .iter()
                            .filter(|t| !t.starts_with('@'))
                            .cloned()
                            .collect();
                        if !addrs.is_empty() {
                            draft.routes.push((
                                prefix.clone(),
                                rewrite.clone(),
                                addrs,
                            ));
                        }
                    } else {
                        collect_caddy_directive(inner, site_name, draft, warnings);
                    }
                }
            }
        },
        "encode" => draft.encode = true,
        "header" => {
            let args: Vec<&str> = line
                .tokens
                .iter()
                .skip(1)
                .filter(|t| !t.starts_with('@'))
                .map(String::as_str)
                .collect();
            if args.len() >= 2 && !args[0].starts_with(['+', '-']) {
                draft.headers.push(format!("{}: {}", args[0], args[1]));
            } else {
                warnings.push(format!(
                    "caddy site({site_name}): review header '{}'",
                    line.tokens.join(" ")
                ));
            }
        },
        "redir" => {
            if let Some(target) = line.tokens.iter().skip(1).find(|t| !t.starts_with('@')) {
                draft.redirect = Some(target.clone());
            }
        },
        "root" => {
            if let Some(dir) = line.tokens.last() {
                draft.static_dir = Some(dir.clone());
            }
        },
        "file_server" => {},
        "tls" => match (line.tokens.get(1).map(String::as_str), line.tokens.get(2).map(String::as_str)) {
            (Some("off"), _) => draft.tls_off = true,
            (Some("internal"), _) => warnings.push(format!(
                "caddy site({site_name}): `tls internal` skipped (configure custom cert or CA)"
            )),
            (Some(cert), Some(key)) => {
                draft.tls_files = Some((cert.to_string(), key.to_string()));
            },
            _ => {},
        },
        other => warnings.push(format!(
            "caddy site({site_name}): skipped directive '{other}'"
        )),
    }
}

struct CaddyListenerGroup {
    port: u16,
    tls_enabled: bool,
    hosts: Vec<String>,
    catch_all: bool,
}

fn push_caddy_group_addr(
    groups: &mut Vec<CaddyListenerGroup>,
    port: u16,
    tls_enabled: bool,
    host: Option<String>,
) {
    let group = match groups
        .iter_mut()
        .find(|g| g.port == port && g.tls_enabled == tls_enabled)
    {
        Some(existing) => existing,
        None => {
            groups.push(CaddyListenerGroup {
                port,
                tls_enabled,
                hosts: Vec::new(),
                catch_all: false,
            });
            groups.last_mut().expect("group just pushed")
        },
    };
    match host {
        Some(h) if !group.hosts.contains(&h) => group.hosts.push(h),
        Some(_) => {},
        None => group.catch_all = true,
    }
}

fn group_caddy_site_addrs(
    addrs: Vec<CaddySiteAddr>,
    draft: &CaddySiteDirectives,
) -> Vec<CaddyListenerGroup> {
    let mut groups = Vec::new();
    for addr in addrs {
        let tls_enabled = if draft.tls_off || addr.explicit_http {
            false
        } else if draft.tls_files.is_some() && addr.port != Some(80) {
            true
        } else {
            addr.wants_tls
        };
        let port = addr.port.unwrap_or(if tls_enabled { 443 } else { 80 });
        push_caddy_group_addr(&mut groups, port, tls_enabled, addr.host);
    }
    groups
}

fn caddy_group_host_filter(group: &CaddyListenerGroup) -> Option<String> {
    if group.catch_all || group.hosts.is_empty() {
        None
    } else {
        Some(group.hosts.join(","))
    }
}

fn attach_caddy_group_cert(
    config: &mut PingapConfig,
    cert_base: &str,
    host_filter: Option<&str>,
    tls_enabled: bool,
    tls_files: Option<&(String, String)>,
) -> bool {
    if !tls_enabled {
        return false;
    }
    let domains = host_filter.map(str::to_string);
    if let Some((cert, key)) = tls_files {
        let cert_name = unique_name(&config.certificates, cert_base);
        config.certificates.insert(
            cert_name,
            CertificateConf {
                domains,
                tls_cert: Some(cert.clone()),
                tls_key: Some(key.clone()),
                ..Default::default()
            },
        );
        return true;
    }
    if domains.is_some() {
        let cert_name = unique_name(&config.certificates, cert_base);
        config.certificates.insert(
            cert_name,
            CertificateConf {
                domains,
                acme: Some("lets_encrypt".to_string()),
                ..Default::default()
            },
        );
        return true;
    }
    false
}

fn create_caddy_shared_plugins(
    base_name: &str,
    draft: &mut CaddySiteDirectives,
    config: &mut PingapConfig,
) -> Vec<String> {
    let mut shared_plugins = Vec::new();
    if draft.encode {
        shared_plugins.push(insert_plugin(
            &mut config.plugins,
            &format!("{base_name}_compression"),
            vec![
                ("category", Value::String("compression".to_string())),
                ("gzip_level", Value::Integer(6)),
                ("br_level", Value::Integer(6)),
                ("zstd_level", Value::Integer(3)),
            ],
        ));
    }
    if !draft.headers.is_empty() {
        let headers = std::mem::take(&mut draft.headers);
        shared_plugins.push(insert_plugin(
            &mut config.plugins,
            &format!("{base_name}_headers"),
            vec![
                ("category", Value::String("response_headers".to_string())),
                (
                    "set_headers",
                    Value::Array(
                        headers.into_iter().map(Value::String).collect(),
                    ),
                ),
            ],
        ));
    }
    if let Some(target) = draft.redirect.take() {
        let mut entries =
            vec![("category", Value::String("redirect".to_string()))];
        if target.starts_with("https://") {
            entries.push(("http_to_https", Value::Boolean(true)));
        } else {
            entries.push(("prefix", Value::String(target)));
        }
        shared_plugins.push(insert_plugin(
            &mut config.plugins,
            &format!("{base_name}_redirect"),
            entries,
        ));
    }
    if draft.routes.is_empty()
        && let Some(dir) = draft.static_dir.take()
    {
        shared_plugins.push(insert_plugin(
            &mut config.plugins,
            &format!("{base_name}_static"),
            vec![
                ("category", Value::String("directory".to_string())),
                ("path", Value::String(dir)),
            ],
        ));
    }
    shared_plugins
}

fn create_caddy_route_upstreams(
    base_name: &str,
    routes: Vec<(String, Option<String>, Vec<String>)>,
    config: &mut PingapConfig,
) -> Vec<(String, Option<String>, String)> {
    let mut created = Vec::with_capacity(routes.len());
    for (r_idx, (path, rewrite, addrs)) in routes.into_iter().enumerate() {
        let up_name =
            unique_name(&config.upstreams, &format!("{base_name}_{r_idx}"));
        let mut sni = None;
        let mut formatted_addrs = Vec::with_capacity(addrs.len());
        for raw in addrs {
            let (_, addr, target_sni) = normalize_proxy_target(&raw);
            if sni.is_none() {
                sni = target_sni;
            }
            formatted_addrs.push(addr);
        }
        config.upstreams.insert(
            up_name.clone(),
            UpstreamConf {
                addrs: formatted_addrs,
                sni,
                ..Default::default()
            },
        );
        created.push((path, rewrite, up_name));
    }
    created
}

fn caddy_group_locations(
    config: &mut PingapConfig,
    loc_cache: &mut HashMap<Option<String>, Vec<String>>,
    loc_base: &str,
    host_filter: Option<String>,
    route_upstreams: &[(String, Option<String>, String)],
    shared_plugins: &[String],
) -> Vec<String> {
    if let Some(existing) = loc_cache.get(&host_filter) {
        return existing.clone();
    }
    let mut locs = Vec::new();
    for (path, rewrite, up_name) in route_upstreams {
        let loc_name = unique_name(
            &config.locations,
            &format!("{loc_base}_{}", sanitize_id(path, "loc")),
        );
        config.locations.insert(
            loc_name.clone(),
            LocationConf {
                path: Some(path.clone()),
                host: host_filter.clone(),
                upstream: Some(up_name.clone()),
                rewrite: rewrite.clone(),
                enable_reverse_proxy_headers: Some(true),
                plugins: (!shared_plugins.is_empty())
                    .then(|| shared_plugins.to_vec()),
                ..Default::default()
            },
        );
        locs.push(loc_name);
    }
    if locs.is_empty() && !shared_plugins.is_empty() {
        let loc_name = unique_name(&config.locations, loc_base);
        config.locations.insert(
            loc_name.clone(),
            LocationConf {
                path: Some("/".to_string()),
                host: host_filter.clone(),
                plugins: Some(shared_plugins.to_vec()),
                ..Default::default()
            },
        );
        locs.push(loc_name);
    }
    loc_cache.insert(host_filter, locs.clone());
    locs
}

fn build_caddy_site(
    site: &CaddyLine,
    idx: usize,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) {
    let mut parsed_addrs = Vec::new();
    for tok in &site.tokens {
        for part in tok.split(',').filter(|p| !p.trim().is_empty()) {
            parsed_addrs.push(parse_caddy_site_addr(part));
        }
    }
    let site_label = parsed_addrs
        .iter()
        .find_map(|addr| addr.host.as_deref())
        .unwrap_or("site")
        .to_string();

    let mut draft = CaddySiteDirectives::default();
    if let Some(block) = &site.block {
        for inner in block {
            collect_caddy_directive(inner, &site_label, &mut draft, warnings);
        }
    }

    let groups = group_caddy_site_addrs(parsed_addrs, &draft);
    let site_base = if site_label == "site" {
        format!("site_{}", idx + 1)
    } else {
        sanitize_id(&site_label, "site")
    };
    let tls_files = draft.tls_files.take();
    let shared_plugins =
        create_caddy_shared_plugins(&site_base, &mut draft, config);
    let route_upstreams =
        create_caddy_route_upstreams(&site_base, draft.routes, config);
    let mut loc_cache = HashMap::new();

    for group in groups {
        let group_base = group
            .hosts
            .first()
            .map(|h| sanitize_id(h, "site"))
            .unwrap_or_else(|| format!("site_{}", idx + 1));
        let server_name = unique_name(&config.servers, &group_base);
        let host_filter = caddy_group_host_filter(&group);
        let has_tls = attach_caddy_group_cert(
            config,
            &server_name,
            host_filter.as_deref(),
            group.tls_enabled,
            tls_files.as_ref(),
        );
        let server_locations = caddy_group_locations(
            config,
            &mut loc_cache,
            &server_name,
            host_filter,
            &route_upstreams,
            &shared_plugins,
        );
        insert_or_merge_server(
            config,
            server_name,
            ServerConf {
                addr: format!("0.0.0.0:{}", group.port),
                locations: (!server_locations.is_empty())
                    .then_some(server_locations),
                global_certificates: has_tls.then_some(true),
                enabled_h2: has_tls.then_some(true),
                ..Default::default()
            },
            "caddy",
            warnings,
        );
    }
}

/// Translates a `Caddyfile` into a draft Pingap TOML configuration plus
/// conversion warnings.
pub fn convert_caddy_to_toml(input: &str) -> Result<ImportResult> {
    let tokens = tokenize_caddy(input)?;
    let mut pos = 0;
    let items = parse_caddy_items(&tokens, &mut pos, false)?;

    let mut config = PingapConfig::default();
    let mut warnings = Vec::new();
    for (site_idx, item) in items.iter().enumerate() {
        if item.tokens.is_empty() {
            warnings.push(
                "caddy global options block `{ ... }` skipped".to_string(),
            );
            continue;
        }
        build_caddy_site(item, site_idx, &mut config, &mut warnings);
    }

    format_import_result(config, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_convert_nginx_multi_server_and_warnings() {
        let nginx_conf = r#"
        events { worker_connections 1024; }
        http {
            upstream app_pool {
                server 10.0.0.1:8080 weight=3;
                server 10.0.0.2:8080;
                keepalive 64;
            }
            server {
                listen 443 ssl http2;
                server_name api.example.com www.example.com;
                ssl_certificate /etc/ssl/fullchain.pem;
                ssl_certificate_key /etc/ssl/privkey.pem;

                location = /healthz {
                    proxy_pass http://app_pool;
                    proxy_set_header X-Real-IP $remote_addr;
                    add_header X-Env prod;
                }
                location ^~ /static/ {
                    try_files $uri =404;
                    proxy_pass http://127.0.0.1:9000;
                    client_max_body_size 16m;
                }
            }
        }
        "#;

        let res = convert_nginx_to_toml(nginx_conf).unwrap();
        assert_eq!(1, res.servers);
        assert_eq!(2, res.locations);
        assert_eq!(2, res.upstreams);
        assert_eq!(1, res.certificates);
        assert!(res.warnings.iter().any(|w| w.contains("try_files")));
        assert!(res.toml.contains("# TODO:"));

        let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
        let cfg = parsed.to_pingap_config(false).unwrap();
        assert_eq!(
            vec!["10.0.0.1:8080 3".to_string(), "10.0.0.2:8080".to_string()],
            cfg.upstreams["app_pool"].addrs
        );
        let srv = cfg.servers.values().next().unwrap();
        assert_eq!("0.0.0.0:443", srv.addr);
        assert_eq!(Some(true), srv.enabled_h2);
        assert_eq!(Some(true), srv.global_certificates);
    }

    #[test]
    fn test_convert_caddy_site_blocks_and_warnings() {
        let caddy = r#"
        {
            email ops@example.com
        }
        app.example.com, www.example.com {
            encode gzip zstd
            header Strict-Transport-Security "max-age=31536000"
            handle_path /api* {
                reverse_proxy 127.0.0.1:3000 127.0.0.1:3001
            }
            handle /web {
                reverse_proxy http://127.0.0.1:4000
            }
            log
        }
        http://legacy.example.com {
            redir https://{host}{uri} permanent
        }
        "#;

        let res = convert_caddy_to_toml(caddy).unwrap();
        assert_eq!(2, res.servers);
        assert_eq!(3, res.locations);
        assert_eq!(2, res.upstreams);
        assert_eq!(1, res.certificates);
        assert!(res.warnings.iter().any(|w| w.contains("global options")));
        assert!(res.warnings.iter().any(|w| w.contains("log")));

        let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
        let cfg = parsed.to_pingap_config(false).unwrap();
        assert_eq!(
            Some("lets_encrypt".to_string()),
            cfg.certificates.values().next().unwrap().acme
        );
        assert!(
            cfg.locations
                .values()
                .any(|l| { l.rewrite.as_deref() == Some("^/api(.*)$ $1") })
        );
    }

    #[test]
    fn test_convert_nginx_merges_same_addr_vhosts_and_preserves_case_insensitive_regex()
     {
        let nginx_conf = r#"
        http {
            server {
                listen 80;
                server_name alpha.example.com;
                location ~* \.(png|jpg)$ {
                    proxy_pass http://127.0.0.1:8001;
                }
            }
            server {
                listen 80;
                server_name beta.example.com;
                location ~* (?i)\.(gif|webp)$ {
                    proxy_pass http://127.0.0.1:8002;
                }
                location ~ /ExactCase$ {
                    proxy_pass http://127.0.0.1:8002;
                }
            }
        }
        "#;

        let res = convert_nginx_to_toml(nginx_conf).unwrap();
        assert_eq!(1, res.servers);
        assert_eq!(3, res.locations);
        assert_eq!(2, res.upstreams);
        assert!(res.warnings.is_empty(), "{:?}", res.warnings);

        let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
        let cfg = parsed.to_pingap_config(false).unwrap();
        cfg.validate().unwrap();

        let srv = cfg.servers.values().next().unwrap();
        assert_eq!("0.0.0.0:80", srv.addr);
        assert_eq!(3, srv.locations.as_ref().unwrap().len());

        let paths: Vec<&str> = cfg
            .locations
            .values()
            .filter_map(|l| l.path.as_deref())
            .collect();
        assert!(paths.contains(&r"~(?i)\.(png|jpg)$"), "{paths:?}");
        assert!(paths.contains(&r"~(?i)\.(gif|webp)$"), "{paths:?}");
        assert!(paths.contains(&"~/ExactCase$"), "{paths:?}");

        // Colliding TLS and non-TLS servers on the same address still merge
        // and emit a collision warning.
        let mixed_nginx = r#"
        http {
            server {
                listen 8080;
                server_name plain.example.com;
                location / { proxy_pass http://127.0.0.1:9001; }
            }
            server {
                listen 8080 ssl http2;
                server_name tls.example.com;
                ssl_certificate /tmp/cert.pem;
                ssl_certificate_key /tmp/key.pem;
                location / { proxy_pass http://127.0.0.1:9002; }
            }
        }
        "#;
        let mixed = convert_nginx_to_toml(mixed_nginx).unwrap();
        assert_eq!(1, mixed.servers);
        assert!(
            mixed
                .warnings
                .iter()
                .any(|w| w.contains("colliding TLS and non-TLS")),
            "{:?}",
            mixed.warnings
        );
        let mixed_cfg = toml::from_str::<PingapTomlConfig>(&mixed.toml)
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        let mixed_srv = mixed_cfg.servers.values().next().unwrap();
        assert_eq!(Some(true), mixed_srv.global_certificates);
        assert_eq!(Some(true), mixed_srv.enabled_h2);
    }

    #[test]
    fn test_convert_caddy_merges_same_addr_sites_and_validates() {
        let caddy = r#"
        api.example.com {
            reverse_proxy 127.0.0.1:3001
        }
        admin.example.com {
            reverse_proxy 127.0.0.1:3002
        }
        "#;

        let res = convert_caddy_to_toml(caddy).unwrap();
        assert_eq!(1, res.servers);
        assert_eq!(2, res.locations);
        assert_eq!(2, res.upstreams);
        assert_eq!(2, res.certificates);
        assert!(res.warnings.is_empty(), "{:?}", res.warnings);

        let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
        let cfg = parsed.to_pingap_config(false).unwrap();
        cfg.validate().unwrap();

        let srv = cfg.servers.values().next().unwrap();
        assert_eq!("0.0.0.0:443", srv.addr);
        assert_eq!(Some(true), srv.global_certificates);
        assert_eq!(Some(true), srv.enabled_h2);
        assert_eq!(2, srv.locations.as_ref().unwrap().len());
    }

    #[test]
    fn test_nginx_and_caddy_syntax_errors_and_rewrites() {
        // Unclosed quote and unclosed brace trigger parse errors in nginx.
        assert_eq!(
            true,
            convert_nginx_to_toml("server { server_name \"unclosed; }")
                .is_err()
        );
        assert_eq!(
            true,
            convert_nginx_to_toml("http { server { listen 80; }").is_err()
        );
        assert_eq!(true, convert_nginx_to_toml("http { } }").is_err());

        // Unmatched braces in Caddyfile return errors.
        assert_eq!(
            true,
            convert_caddy_to_toml("example.com {\n }\n }").is_err()
        );
        assert_eq!(true, convert_caddy_to_toml("example.com {\n}").is_ok());
        assert_eq!(
            true,
            convert_caddy_to_toml("example.com {\n handle /a {\n}").is_err()
        );

        // Redirect/rewrite/compression directives
        let nginx_extra = r#"
        server {
            listen 8080;
            gzip on;
            location /old {
                return 301 https://example.com$request_uri;
            }
            location /app {
                rewrite ^/app(.*)$ /$1 break;
                proxy_pass https://127.0.0.1:8443;
            }
        }
        "#;
        let out = convert_nginx_to_toml(nginx_extra).unwrap();
        let cfg = toml::from_str::<PingapTomlConfig>(&out.toml)
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        assert_eq!(true, cfg.locations.len() >= 2);
        assert_eq!(1, cfg.plugins.len());
        assert_eq!(true, cfg.locations.values().any(|l| l.rewrite.is_some()));
    }

    #[test]
    fn test_nginx_quoted_regex_backslashes_and_listen_normalization() {
        let nginx_conf = r#"
        server {
            listen *:80;
            listen [::];
            listen localhost;
            server_name re.example.com;

            location ~ '^/api/v\d+\.(json|txt)$' {
                add_header X-Single 'a\'b\\c\n';
                proxy_pass http://127.0.0.1:8001;
            }
            location ~ "^/items/\[0-9\]+\.(png|jpg)$" {
                add_header X-Double "a\"b\\c\nd\te";
                proxy_pass http://127.0.0.1:8002;
            }
        }
        server {
            listen *:8443 ssl;
            listen [::] ssl;
            listen localhost ssl;
            server_name tls.example.com;
            location / {
                proxy_pass http://127.0.0.1:8003;
            }
        }
        "#;

        let res = convert_nginx_to_toml(nginx_conf).unwrap();
        let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
        let cfg = parsed.to_pingap_config(false).unwrap();
        cfg.validate().unwrap();

        let paths: Vec<&str> = cfg
            .locations
            .values()
            .filter_map(|l| l.path.as_deref())
            .collect();
        assert_eq!(
            true,
            paths.contains(&r"~^/api/v\d+\.(json|txt)$"),
            "{paths:?}"
        );
        assert_eq!(
            true,
            paths.contains(&r"~^/items/\[0-9\]+\.(png|jpg)$"),
            "{paths:?}"
        );

        // Verify quoted escapes inside Nginx header values.
        let mut all_headers = Vec::new();
        for p in cfg.plugins.values() {
            if let Some(arr) = p.get("set_headers").and_then(|v| v.as_array()) {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        all_headers.push(s.to_string());
                    }
                }
            }
        }
        assert_eq!(
            true,
            all_headers.contains(&r"X-Single: a'b\c\n".to_string()),
            "{all_headers:?}"
        );
        assert_eq!(
            true,
            all_headers.contains(&"X-Double: a\"b\\c\nd\te".to_string()),
            "{all_headers:?}"
        );

        let plain_srv = &cfg.servers["re_example_com"];
        assert_eq!("0.0.0.0:80,[::]:80,localhost:80", plain_srv.addr);
        let tls_srv = &cfg.servers["tls_example_com"];
        assert_eq!("0.0.0.0:8443,[::]:443,localhost:443", tls_srv.addr);
    }

    #[test]
    fn test_caddy_https_upstreams_and_unclosed_quote_errors() {
        let caddy = r#"
        api.example.com {
            handle /v1* {
                reverse_proxy https://backend.internal
            }
            handle /v2* {
                reverse_proxy https://custom.internal:8443
            }
        }
        "#;
        let res = convert_caddy_to_toml(caddy).unwrap();
        let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        cfg.validate().unwrap();

        let v1 = cfg
            .upstreams
            .values()
            .find(|u| u.addrs == vec!["backend.internal:443".to_string()])
            .expect("default :443 upstream");
        assert_eq!(Some("backend.internal"), v1.sni.as_deref());

        let v2 = cfg
            .upstreams
            .values()
            .find(|u| u.addrs == vec!["custom.internal:8443".to_string()])
            .expect("explicit :8443 https upstream");
        assert_eq!(Some("custom.internal"), v2.sni.as_deref());

        for bad in [
            "example.com {\n  reverse_proxy \"unclosed\n}",
            "example.com {\n  header X-Foo 'unclosed\n}",
            "example.com {\n  header X-Foo `unclosed\n}",
        ] {
            assert_eq!(true, convert_caddy_to_toml(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_caddy_single_line_multi_scheme_port_and_ipv6_edge_cases() {
        let caddy = r#"
        https://c.test { reverse_proxy 127.0.0.1:8081 }

        http://a.com, https://a.com, http://a.com {
            reverse_proxy 127.0.0.1:8082
        }

        b.com:8080, d.com:8443 {
            reverse_proxy 127.0.0.1:8083
        }

        [::1]:8084, http://[::1]:8085, ::1 {
            reverse_proxy 127.0.0.1:8086
        }
        "#;
        let res = convert_caddy_to_toml(caddy).unwrap();
        let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        cfg.validate().unwrap();

        // Single-line site block created a 443 server routing c.test to 127.0.0.1:8081.
        assert!(cfg.locations.values().any(|l| {
            l.host.as_deref() == Some("c.test")
                && l.upstream
                    .as_deref()
                    .and_then(|u| cfg.upstreams.get(u))
                    .is_some_and(|up| {
                        up.addrs == vec!["127.0.0.1:8081".to_string()]
                    })
        }));

        // http://a.com + https://a.com produced separate :80 (no TLS) and :443 (TLS)
        // servers sharing deduplicated host "a.com".
        let a_http = cfg
            .servers
            .values()
            .find(|s| s.addr == "0.0.0.0:80")
            .expect("HTTP :80 server for http://a.com");
        assert_eq!(None, a_http.global_certificates);
        assert_eq!(None, a_http.enabled_h2);
        let a_https = cfg
            .servers
            .values()
            .find(|s| s.addr == "0.0.0.0:443")
            .expect("HTTPS :443 server");
        assert_eq!(Some(true), a_https.global_certificates);
        let a_locs: Vec<&LocationConf> = cfg
            .locations
            .values()
            .filter(|l| l.host.as_deref() == Some("a.com"))
            .collect();
        assert_eq!(1, a_locs.len(), "{:?}", cfg.locations);

        // Multi-port b.com:8080, d.com:8443 created distinct listeners for 8080 and 8443.
        assert!(cfg.servers.values().any(|s| s.addr == "0.0.0.0:8080"));
        assert!(cfg.servers.values().any(|s| s.addr == "0.0.0.0:8443"));
        assert!(
            cfg.locations
                .values()
                .any(|l| l.host.as_deref() == Some("b.com"))
        );
        assert!(
            cfg.locations
                .values()
                .any(|l| l.host.as_deref() == Some("d.com"))
        );

        // Bracketed IPv6 with ports and bare ::1 did not get mangled by rfind(':').
        let s8084 = cfg
            .servers
            .values()
            .find(|s| s.addr == "0.0.0.0:8084")
            .expect("server :8084");
        assert_eq!(Some(true), s8084.global_certificates);
        let s8085 = cfg
            .servers
            .values()
            .find(|s| s.addr == "0.0.0.0:8085")
            .expect("server :8085");
        assert_eq!(None, s8085.global_certificates);
        assert!(
            cfg.locations
                .values()
                .any(|l| l.host.as_deref() == Some("[::1]"))
        );
        assert!(
            cfg.locations
                .values()
                .any(|l| l.host.as_deref() == Some("::1"))
        );
    }

    #[test]
    fn test_nginx_parameter_only_listen_directives() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        // spellchecker:off
        std::fs::write(
            &cert_path,
            r#"-----BEGIN CERTIFICATE-----
MIIEljCCAv6gAwIBAgIQeYUdeFj3gpzhQes3aGaMZTANBgkqhkiG9w0BAQsFADCB
pTEeMBwGA1UEChMVbWtjZXJ0IGRldmVsb3BtZW50IENBMT0wOwYDVQQLDDR4aWVz
aHV6aG91QHhpZXNodXpob3VzLU1hY0Jvb2stQWlyLmxvY2FsICjosKLmoJHmtLIp
MUQwQgYDVQQDDDtta2NlcnQgeGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29r
LUFpci5sb2NhbCAo6LCi5qCR5rSyKTAeFw0yMzA5MjQxMzA1MjdaFw0yNTEyMjQx
MzA1MjdaMGgxJzAlBgNVBAoTHm1rY2VydCBkZXZlbG9wbWVudCBjZXJ0aWZpY2F0
ZTE9MDsGA1UECww0eGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29rLUFpci5s
b2NhbCAo6LCi5qCR5rSyKTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB
ALuJ8lYEj9uf4iE9hguASq7re87Np+zJc2x/eqr1cR/SgXRStBsjxqI7i3xwMRqX
AuhAnM6ktlGuqidl7D9y6AN/UchqgX8AetslRJTpCcEDfL/q24zy0MqOS0FlYEgh
s4PIjWsSNoglBDeaIdUpN9cM/64IkAAtHndNt2p2vPfjrPeixLjese096SKEnZM/
xBdWF491hx06IyzjtWKqLm9OUmYZB9d/gDGnDsKpqClw8m95opKD4TBHAoE//WvI
m1mZnjNTNR27vVbmnc57d2Lx2Ib2eqJG5zMsP2hPBoqS8CKEwMRFLHAcclNkI67U
kcSEGaWgr15QGHJPN/FtjDsCAwEAAaN+MHwwDgYDVR0PAQH/BAQDAgWgMBMGA1Ud
JQQMMAoGCCsGAQUFBwMBMB8GA1UdIwQYMBaAFJo0y9bYUM/OuenDjsJ1RyHJfL3n
MDQGA1UdEQQtMCuCBm1lLmRldoIJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAA
AAAAAAABMA0GCSqGSIb3DQEBCwUAA4IBgQAlQbow3+4UyQx+E+J0RwmHBltU6i+K
soFfza6FWRfAbTyv+4KEWl2mx51IfHhJHYZvsZqPqGWxm5UvBecskegDExFMNFVm
O5QixydQzHHY2krmBwmDZ6Ao88oW/qw4xmMUhzKAZbsqeQyE/uiUdyI4pfDcduLB
rol31g9OFsgwZrZr0d1ZiezeYEhemnSlh9xRZW3veKx9axgFttzCMmWdpGTCvnav
ZVc3rB+KBMjdCwsS37zmrNm9syCjW1O5a1qphwuMpqSnDHBgKWNpbsgqyZM0oyOc
9Bkja+BV5wFO+4zH5WtestcrNMeoQ83a5lI0m42u/bUEJ/T/5BQBSFidNuvS7Ylw
IZpXa00xvlnm1BOHOfRI4Ehlfa5jmfcdnrGkQLGjiyygQtKcc7rOXGK+mSeyxwhs
sIARwslSQd4q0dbYTPKvvUHxTYiCv78vQBAsE15T2GGS80pAFDBW9vOf3upANvOf
EHjKf0Dweb4ppL4ddgeAKU5V0qn76K2fFaE=
-----END CERTIFICATE-----"#,
        )
        .unwrap();
        std::fs::write(
            &key_path,
            r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7ifJWBI/bn+Ih
PYYLgEqu63vOzafsyXNsf3qq9XEf0oF0UrQbI8aiO4t8cDEalwLoQJzOpLZRrqon
Zew/cugDf1HIaoF/AHrbJUSU6QnBA3y/6tuM8tDKjktBZWBIIbODyI1rEjaIJQQ3
miHVKTfXDP+uCJAALR53Tbdqdrz346z3osS43rHtPekihJ2TP8QXVhePdYcdOiMs
47Viqi5vTlJmGQfXf4Axpw7CqagpcPJveaKSg+EwRwKBP/1ryJtZmZ4zUzUdu71W
5p3Oe3di8diG9nqiRuczLD9oTwaKkvAihMDERSxwHHJTZCOu1JHEhBmloK9eUBhy
TzfxbYw7AgMBAAECggEALjed0FMJfO+XE+gMm9L/FMKV3W5TXwh6eJemDHG2ckg3
fQpQtouHjT2tb3par5ndro0V19tBzzmDV3hH048m3I3JAuI0ja75l/5EO4p+y+Fn
IgjoGIFSsUiGBVTNeJlNm0GWkHeJlt3Af09t3RFuYIIklKgpjNGRu4ccl5ExmslF
WHv7/1dwzeJCi8iOY2gJZz6N7qHD95VkgVyDj/EtLltONAtIGVdorgq70CYmtwSM
9XgXszqOTtSJxle+UBmeQTL4ZkUR0W+h6JSpcTn0P9c3fiNDrHSKFZbbpAhO/wHd
Ab4IK8IksVyg+tem3m5W9QiXn3WbgcvjJTi83Y3syQKBgQD5IsaSbqwEG3ruttQe
yfMeq9NUGVfmj7qkj2JiF4niqXwTpvoaSq/5gM/p7lAtSMzhCKtlekP8VLuwx8ih
n4hJAr8pGfyu/9IUghXsvP2DXsCKyypbhzY/F2m4WNIjtyLmed62Nt1PwWWUlo9Q
igHI6pieT45vJTBICsRyqC/a/wKBgQDAtLXUsCABQDTPHdy/M/dHZA/QQ/xU8NOs
ul5UMJCkSfFNk7b2etQG/iLlMSNup3bY3OPvaCGwwEy/gZ31tTSymgooXQMFxJ7G
1S/DF45yKD6xJEmAUhwz/Hzor1cM95g78UpZFCEVMnEmkBNb9pmrXRLDuWb0vLE6
B6YgiEP6xQKBgBOXuooVjg2co6RWWIQ7WZVV6f65J4KIVyNN62zPcRaUQZ/CB/U9
Xm1+xdsd1Mxa51HjPqdyYBpeB4y1iX+8bhlfz+zJkGeq0riuKk895aoJL5c6txAP
qCJ6EuReh9grNOFvQCaQVgNJsFVpKcgpsk48tNfuZcMz54Ii5qQlue29AoGAA2Sr
Nv2K8rqws1zxQCSoHAe1B5PK46wB7i6x7oWUZnAu4ZDSTfDHvv/GmYaN+yrTuunY
0aRhw3z/XPfpUiRIs0RnHWLV5MobiaDDYIoPpg7zW6cp7CqF+JxfjrFXtRC/C38q
MftawcbLm0Q6MwpallvjMrMXDwQrkrwDvtrnZ4kCgYEA0oSvmSK5ADD0nqYFdaro
K+hM90AVD1xmU7mxy3EDPwzjK1wZTj7u0fvcAtZJztIfL+lmVpkvK8KDLQ9wCWE7
SGToOzVHYX7VazxioA9nhNne9kaixvnIUg3iowAz07J7o6EU8tfYsnHxsvjlIkBU
ai02RHnemmqJaNepfmCdyec=
-----END PRIVATE KEY-----"#,
        )
        .unwrap();
        // spellchecker:on

        let nginx_conf = format!(
            r#"
        http {{
            server {{
                listen default_server;
                server_name p1.example.com;
                location / {{ proxy_pass http://127.0.0.1:7001; }}
            }}
            server {{
                listen reuseport;
                server_name p2.example.com;
                location / {{ proxy_pass http://127.0.0.1:7002; }}
            }}
            server {{
                listen ssl http2;
                server_name s1.example.com;
                ssl_certificate "{cert}";
                ssl_certificate_key "{key}";
                location / {{ proxy_pass http://127.0.0.1:7003; }}
            }}
            server {{
                listen ipv6only=on [::]:8443 ssl;
                server_name s2.example.com;
                ssl_certificate "{cert}";
                ssl_certificate_key "{key}";
                location / {{ proxy_pass http://127.0.0.1:7004; }}
            }}
        }}
        "#,
            cert = cert_path.display(),
            key = key_path.display(),
        );

        let res = convert_nginx_to_toml(&nginx_conf).unwrap();
        let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        cfg.validate().unwrap();

        assert!(cfg.servers.values().any(|s| s.addr == "0.0.0.0:80"));
        assert!(cfg.servers.values().any(|s| s.addr == "0.0.0.0:443"
            && s.global_certificates == Some(true)
            && s.enabled_h2 == Some(true)));
        assert!(
            cfg.servers.values().any(|s| s.addr == "[::]:8443"
                && s.global_certificates == Some(true))
        );
    }
}
