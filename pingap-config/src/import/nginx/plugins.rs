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

use super::super::nginx_load::load_htpasswd;
use super::super::{
    format_compact_bytesize, format_compact_duration, insert_or_reuse_plugin,
    unique_name,
};
use super::NginxHttpContext;
use super::listen_tls::compile_nginx_ip_acl;
use super::location::{
    NginxLocationDraft, can_use_redirect_rule,
    process_location_headers_and_timeouts, translate_nginx_header_var,
};
use super::upstream::apply_proxy_ssl_to_upstream;
use crate::PingapConfig;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use toml::Value;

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

pub(super) fn finalize_nginx_location(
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
