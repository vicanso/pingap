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
use super::super::sanitize_id;
use super::NginxHttpContext;
use super::plugins::finalize_nginx_location;
use super::scoped::{
    NginxScopedSettings, ScopeOverrides, explain_unsupported_nginx_directive,
    try_apply_scoped_directive,
};
use super::upstream::ensure_proxy_upstream;
use crate::{LocationConf, PingapConfig};
use regex::Regex;
use std::collections::HashMap;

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

pub(super) fn normalize_internal_key(head: &[String]) -> String {
    if head.get(1).map(String::as_str) == Some("=") {
        head.get(2).cloned().unwrap_or_default()
    } else {
        head.get(1).cloned().unwrap_or_default()
    }
}

pub(super) fn has_internal_directive(body: &[NginxItem]) -> bool {
    body.iter().any(|item| {
        matches!(
            item,
            NginxItem::Directive(args)
                if args.first().map(String::as_str) == Some("internal")
        )
    })
}

pub(super) fn extract_internal_proxy_target(
    body: &[NginxItem],
) -> Option<String> {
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

pub(super) struct NginxLocationDraft {
    pub loc: LocationConf,
    pub settings: NginxScopedSettings,
    pub overrides: ScopeOverrides,
    pub alias_dir: Option<String>,
    pub try_files_spa_fallback: Option<String>,
    pub redirect: Option<(u16, String)>,
    pub rewrite_redirects: Vec<String>,
    pub rewrite_redirect_status: Option<u16>,
    pub mock: Option<(u16, Option<String>)>,
    pub mirror_target: Option<String>,
    pub stub_status: bool,
    pub request_id_header: Option<String>,
    pub remove_req_headers: Vec<String>,
    pub limit_methods: Option<Vec<String>>,
    pub valid_referer_rules: Option<(Vec<String>, bool /*allow_none*/)>,
    pub invalid_referer_block: bool,
    pub ua_rules: Vec<(bool /*allow*/, String)>,
    pub is_grpc: bool,
    pub has_proxy_pass: bool,
    pub has_redirect_or_mock: bool,
}

impl NginxLocationDraft {
    pub(super) fn new(settings: NginxScopedSettings) -> Self {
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

pub(super) fn translate_nginx_header_var(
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

pub(super) fn can_use_redirect_rule(target: &str) -> bool {
    let abs = ["http://", "https://", "$scheme://"]
        .iter()
        .find_map(|s| target.strip_prefix(s));
    let Some(rest) = abs else {
        return target.starts_with('/');
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty() && !authority.replace("$host", "").contains('$')
}

pub(super) fn apply_nginx_return(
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

pub(super) fn process_location_headers_and_timeouts(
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

pub(super) struct ServerLocationEnv<'a> {
    pub server_name: &'a str,
    pub host_filter: Option<&'a str>,
    pub default_upstream: Option<&'a str>,
    pub internal_targets: &'a HashMap<String, String>,
    pub ctx: &'a NginxHttpContext,
}

pub(super) struct LocationOutput<'a> {
    pub config: &'a mut PingapConfig,
    pub server_locations: &'a mut Vec<String>,
    pub warnings: &'a mut Vec<String>,
}

pub(super) fn collect_location_block_recursive(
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
