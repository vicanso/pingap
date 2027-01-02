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

//! Caddyfile static translator supporting single files, directories, and
//! virtual file maps (`import <pattern>`).

use super::{
    ImportResult, format_import_result, insert_or_merge_server, insert_plugin,
    normalize_proxy_target, read_quoted_word, sanitize_id, unique_name,
};
use crate::{
    CertificateConf, Error, LocationConf, PingapConfig, Result, ServerConf,
};
use pingap_util::resolve_path;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use toml::Value;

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

fn parse_caddy_ast(input: &str) -> Result<Vec<CaddyLine>> {
    let tokens = tokenize_caddy(input)?;
    let mut pos = 0;
    parse_caddy_items(&tokens, &mut pos, false)
}

fn is_caddy_glob(pat: &str) -> bool {
    pat.contains('*') || pat.contains('?') || pat.contains('[')
}

fn expand_caddy_fs(
    lines: Vec<CaddyLine>,
    current_dir: &Path,
    active: &mut HashSet<PathBuf>,
    warnings: &mut Vec<String>,
) -> Result<Vec<CaddyLine>> {
    let mut out = Vec::with_capacity(lines.len());
    for mut line in lines {
        if line.tokens.first().map(String::as_str) == Some("import")
            && line.block.is_none()
            && let Some(pat) = line.tokens.get(1)
        {
            let full = current_dir.join(pat).to_string_lossy().into_owned();
            let mut matched: Vec<PathBuf> = glob::glob(&full)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|p| p.is_file())
                .collect();
            matched.sort();
            if matched.is_empty() {
                warnings.push(format!(
                    "caddy import '{pat}' could not be resolved; skipped"
                ));
                continue;
            }
            for inc in matched {
                out.extend(load_caddy_fs_file(&inc, active, warnings)?);
            }
            continue;
        }
        if let Some(sub) = line.block {
            line.block =
                Some(expand_caddy_fs(sub, current_dir, active, warnings)?);
        }
        out.push(line);
    }
    Ok(out)
}

fn load_caddy_fs_file(
    path: &Path,
    active: &mut HashSet<PathBuf>,
    warnings: &mut Vec<String>,
) -> Result<Vec<CaddyLine>> {
    let canon =
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !active.insert(canon.clone()) {
        warnings.push(format!(
            "caddy circular import '{}' skipped",
            path.display()
        ));
        return Ok(Vec::new());
    }
    let res = (|| -> Result<Vec<CaddyLine>> {
        let content = std::fs::read_to_string(path).map_err(|e| Error::Io {
            source: e,
            file: path.display().to_string(),
        })?;
        let ast = parse_caddy_ast(&content)?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        expand_caddy_fs(ast, dir, active, warnings)
    })();
    active.remove(&canon);
    res
}

fn expand_caddy_virtual(
    lines: Vec<CaddyLine>,
    current_dir: &str,
    files: &BTreeMap<String, String>,
    active: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) -> Result<Vec<CaddyLine>> {
    let mut out = Vec::with_capacity(lines.len());
    for mut line in lines {
        if line.tokens.first().map(String::as_str) == Some("import")
            && line.block.is_none()
            && let Some(pat) = line.tokens.get(1)
        {
            let joined = if current_dir.is_empty() || pat.starts_with('/') {
                pat.trim_start_matches('/').to_string()
            } else {
                format!("{current_dir}/{pat}")
            };
            let matched: Vec<String> = glob::Pattern::new(&joined)
                .map(|g| {
                    files.keys().filter(|k| g.matches(k)).cloned().collect()
                })
                .unwrap_or_default();
            if matched.is_empty() {
                if !is_caddy_glob(pat) {
                    warnings.push(format!(
                        "caddy import '{pat}' not found in uploaded files; skipped"
                    ));
                }
                continue;
            }
            for key in matched {
                if !active.insert(key.clone()) {
                    warnings
                        .push(format!("caddy circular import '{key}' skipped"));
                    continue;
                }
                if let Some(content) = files.get(&key) {
                    let ast = parse_caddy_ast(content)?;
                    let next_dir = key.rsplit_once('/').map_or("", |(d, _)| d);
                    out.extend(expand_caddy_virtual(
                        ast, next_dir, files, active, warnings,
                    )?);
                }
                active.remove(&key);
            }
            continue;
        }
        if let Some(sub) = line.block {
            line.block = Some(expand_caddy_virtual(
                sub,
                current_dir,
                files,
                active,
                warnings,
            )?);
        }
        out.push(line);
    }
    Ok(out)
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
                        collect_caddy_directive(
                            inner, site_name, draft, warnings,
                        );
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
            if let Some(target) =
                line.tokens.iter().skip(1).find(|t| !t.starts_with('@'))
            {
                draft.redirect = Some(target.clone());
            }
        },
        "root" => {
            if let Some(dir) = line.tokens.last() {
                draft.static_dir = Some(dir.clone());
            }
        },
        "file_server" => {},
        "tls" => match (
            line.tokens.get(1).map(String::as_str),
            line.tokens.get(2).map(String::as_str),
        ) {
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
    if let Some(existing) = groups
        .iter_mut()
        .find(|g| g.port == port && g.tls_enabled == tls_enabled)
    {
        match host {
            Some(h) if !existing.hosts.contains(&h) => existing.hosts.push(h),
            Some(_) => {},
            None => existing.catch_all = true,
        }
        return;
    }
    let (hosts, catch_all) = match host {
        Some(h) => (vec![h], false),
        None => (Vec::new(), true),
    };
    groups.push(CaddyListenerGroup {
        port,
        tls_enabled,
        hosts,
        catch_all,
    });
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
            crate::UpstreamConf {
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

fn translate_caddy_items(
    items: &[CaddyLine],
    mut warnings: Vec<String>,
) -> Result<ImportResult> {
    let mut config = PingapConfig::default();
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

/// Translates a `Caddyfile` into a draft Pingap TOML configuration plus
/// conversion warnings.
pub fn convert_caddy_to_toml(input: &str) -> Result<ImportResult> {
    let items = parse_caddy_ast(input)?;
    translate_caddy_items(&items, Vec::new())
}

/// Translates a `Caddyfile` alongside an in-memory map of referenced files.
pub fn convert_caddy_with_files_to_toml(
    input: &str,
    files: &BTreeMap<String, String>,
) -> Result<ImportResult> {
    let mut normalized = BTreeMap::new();
    for (k, v) in files {
        let key = super::nginx_load::normalize_virtual_path(k);
        if !key.is_empty() {
            normalized.insert(key, v.clone());
        }
    }
    let mut warnings = Vec::new();
    let mut active = HashSet::new();
    let ast = parse_caddy_ast(input)?;
    let expanded =
        expand_caddy_virtual(ast, "", &normalized, &mut active, &mut warnings)?;
    translate_caddy_items(&expanded, warnings)
}

/// Translates a `Caddyfile` or directory containing Caddy configs into a draft
/// Pingap TOML configuration, expanding `import` directives from disk.
pub fn convert_caddy_path_to_toml(path: &Path) -> Result<ImportResult> {
    let resolved = PathBuf::from(resolve_path(&path.to_string_lossy()));
    if !resolved.exists() {
        return Err(Error::Invalid {
            message: format!(
                "caddy config path '{}' does not exist",
                resolved.display()
            ),
        });
    }
    let mut warnings = Vec::new();
    let mut active = HashSet::new();
    if resolved.is_file() {
        let ast = load_caddy_fs_file(&resolved, &mut active, &mut warnings)?;
        return translate_caddy_items(&ast, warnings);
    }
    let main = resolved.join("Caddyfile");
    if main.is_file() {
        let ast = load_caddy_fs_file(&main, &mut active, &mut warnings)?;
        return translate_caddy_items(&ast, warnings);
    }
    let entries = std::fs::read_dir(&resolved).map_err(|e| Error::Io {
        source: e,
        file: resolved.display().to_string(),
    })?;
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !super::nginx_load::is_ignored_nginx_aux_file(name) {
            files.push(p);
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(Error::Invalid {
            message: format!(
                "no Caddyfile configuration files found in directory '{}'",
                resolved.display()
            ),
        });
    }
    let mut combined = Vec::new();
    for file in files {
        combined.extend(load_caddy_fs_file(&file, &mut active, &mut warnings)?);
    }
    translate_caddy_items(&combined, warnings)
}
