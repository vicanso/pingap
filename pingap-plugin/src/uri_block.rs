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

use super::{
    DryRun, Error, get_hash_key, get_int_conf, get_step_conf_in, get_str_conf,
    get_str_slice_conf,
};
use async_trait::async_trait;
use bytes::Bytes;
use bytesize::ByteSize;
use http::header::{CONTENT_TYPE, HeaderName};
use http::{Method, StatusCode};
use pingap_config::PluginConf;
use pingap_core::{
    Ctx, HTTP_HEADER_CONTENT_TEXT, HandleRequestBody, HttpResponse,
    MAX_BUFFERED_REQUEST_BODY, Plugin, PluginStep, RequestPluginResult,
    new_internal_error, normalize_path, read_buffered_request_body,
};
use pingora::proxy::Session;
use regex::RegexSet;
use std::borrow::Cow;
use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;
use tracing::debug;

type Result<T, E = Error> = std::result::Result<T, E>;

const CATEGORY: &str = "uri_block";
const STREAM_BODY_OVERLAP_BYTES: usize = 4096;
const KNOWN_KEYS: [&str; 12] = [
    "category",
    "step",
    "remark",
    "presets",
    "paths",
    "queries",
    "methods",
    "headers",
    "max_body_bytes",
    "status",
    "message",
    "dry_run",
];

const SENSITIVE_FILE_PATHS: &[&str] = &[
    r"(?i)(^|/)\.env(\.[^/]*)?$",
    r"(?i)(^|/)\.(git|svn|hg)(/|$)",
    r"(?i)(^|/)\.(htaccess|htpasswd|htgroups|npmrc|yarnrc|pypirc|netrc|dockerenv|DS_Store)$",
    r"(?i)(^|/)\.(aws|ssh)(/|$)",
    r"(?i)(^|/)wp-config\.php(\.bak|\.old|\.save|~)?$",
    r"(?i)(^|/)web\.config$",
    r"(?i)(^|/)(id_rsa|id_ed25519)(\.pub)?$",
    r"(?i)\.(bak|orig|save|swp|swo|sql|dump)$",
];

const SCANNER_PATHS: &[&str] = &[
    r"(?i)(^|/)wp-(login|signup|cron|config)\.php$",
    r"(?i)(^|/)wp-(admin|includes)(/|$)",
    r"(?i)(^|/)xmlrpc\.php$",
    r"(?i)(^|/)wlwmanifest\.xml$",
    r"(?i)(^|/)(phpmyadmin|pma|myadmin)(/|$)",
    r"(?i)(^|/)(phpinfo|adminer)\.php$",
    r"(?i)(^|/)cgi-bin(/|$)",
    r"(?i)(^|/)vendor/phpunit(/|$)",
    r"(?i)(^|/)boaform/admin(/|$)",
    r"(?i)(^|/)HNAP1(/|$)",
];

const PATH_TRAVERSAL_PATHS: &[&str] = &[
    r"(?i)(^|[/\\])\.\.([/\\;]|$)",
    r"(?i)%2e%2e",
    r"(?i)%252e%252e",
    r"(?i)%00",
    r"(?i)(^|/)(etc/passwd|etc/shadow|proc/self/environ|windows/win\.ini)$",
];

const PATH_TRAVERSAL_QUERIES: &[&str] = &[
    r"(?i)(^|[/\\=])\.\.[/\\]",
    r"(?i)%00|\x00",
    r"(?i)(/etc/passwd|/etc/shadow|/proc/self/environ|c:\\windows\\)",
];

const SQLI_XSS_QUERIES: &[&str] = &[
    r"(?i)\bunion(\s+all)?\s+select\b",
    r#"(?i)('\s*or\s+'?\d+'?\s*=\s*'?\d+|"\s*or\s+"?\d+"?\s*=\s*"?\d+)"#,
    r"(?i)\b(sleep|benchmark|waitfor\s+delay|pg_sleep)\s*\(",
    r"(?i)(information_schema|load_file\s*\(|into\s+outfile)",
    r"(?i)<\s*script\b",
    r"(?i)\bjavascript\s*:",
    r"(?i)\bon(error|load|mouseover|click|focus)\s*=",
];

fn extend_unique_patterns(
    dst: &mut Vec<String>,
    patterns: impl IntoIterator<Item = String>,
) {
    for pattern in patterns {
        if !dst.contains(&pattern) {
            dst.push(pattern);
        }
    }
}

struct PresetRules {
    paths: &'static [&'static [&'static str]],
    queries: &'static [&'static [&'static str]],
}

fn preset_rules(name: &str) -> Option<PresetRules> {
    match name {
        "sensitive_files" => Some(PresetRules {
            paths: &[SENSITIVE_FILE_PATHS],
            queries: &[],
        }),
        "scanners" => Some(PresetRules {
            paths: &[SCANNER_PATHS],
            queries: &[],
        }),
        "path_traversal" => Some(PresetRules {
            paths: &[PATH_TRAVERSAL_PATHS],
            queries: &[PATH_TRAVERSAL_QUERIES],
        }),
        "sqli_xss" => Some(PresetRules {
            paths: &[],
            queries: &[SQLI_XSS_QUERIES],
        }),
        "common" => Some(PresetRules {
            paths: &[SENSITIVE_FILE_PATHS, SCANNER_PATHS, PATH_TRAVERSAL_PATHS],
            queries: &[PATH_TRAVERSAL_QUERIES],
        }),
        "all" => Some(PresetRules {
            paths: &[SENSITIVE_FILE_PATHS, SCANNER_PATHS, PATH_TRAVERSAL_PATHS],
            queries: &[PATH_TRAVERSAL_QUERIES, SQLI_XSS_QUERIES],
        }),
        _ => None,
    }
}

fn expand_presets(names: &[String]) -> Result<(Vec<String>, Vec<String>)> {
    let mut path_patterns = Vec::new();
    let mut query_patterns = Vec::new();
    for raw in names {
        let normalized = raw.trim().to_ascii_lowercase();
        let Some(rules) = preset_rules(&normalized) else {
            return Err(Error::Invalid {
                category: CATEGORY.to_string(),
                message: format!(
                    "presets: unknown preset {raw:?}, expect one of: sensitive_files, scanners, path_traversal, sqli_xss, common, all"
                ),
            });
        };
        for group in rules.paths {
            extend_unique_patterns(
                &mut path_patterns,
                group.iter().map(|p| (*p).to_string()),
            );
        }
        for group in rules.queries {
            extend_unique_patterns(
                &mut query_patterns,
                group.iter().map(|p| (*p).to_string()),
            );
        }
    }
    Ok((path_patterns, query_patterns))
}

fn compile_pattern_set(
    key: &str,
    patterns: Vec<String>,
) -> Result<Option<RegexSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    RegexSet::new(&patterns)
        .map(Some)
        .map_err(|e| Error::Invalid {
            category: CATEGORY.to_string(),
            message: format!("{key}: {e}"),
        })
}

fn match_payload_bytes(
    rules: &RegexSet,
    bytes: &[u8],
    decode_plus: bool,
) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if rules.is_match(&String::from_utf8_lossy(bytes)) {
        return true;
    }
    let has_plus = decode_plus && bytes.contains(&b'+');
    let has_pct = bytes.contains(&b'%');
    if !has_plus && !has_pct {
        return false;
    }
    let spaced: Cow<'_, [u8]> = if has_plus {
        Cow::Owned(
            bytes
                .iter()
                .map(|&b| if b == b'+' { b' ' } else { b })
                .collect(),
        )
    } else {
        Cow::Borrowed(bytes)
    };
    if let Cow::Owned(decoded) = urlencoding::decode_binary(&spaced)
        && rules.is_match(&String::from_utf8_lossy(&decoded))
    {
        return true;
    }
    has_plus && rules.is_match(&String::from_utf8_lossy(&spaced))
}

fn is_form_urlencoded(header: &pingora::http::RequestHeader) -> bool {
    let Some(ct) = header
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mime = ct.split(';').next().unwrap_or("").trim();
    mime.eq_ignore_ascii_case("application/x-www-form-urlencoded")
}

fn parse_max_body_bytes(value: &PluginConf) -> Result<usize> {
    let invalid = |message: String| Error::Invalid {
        category: CATEGORY.to_string(),
        message,
    };
    match value.get("max_body_bytes") {
        None => Ok(0),
        Some(toml::Value::Integer(n)) => {
            if *n < 0 {
                return Err(invalid(
                    "max_body_bytes must not be negative".to_string(),
                ));
            }
            usize::try_from(*n).map_err(|_| {
                invalid(
                    "max_body_bytes exceeds platform size limit".to_string(),
                )
            })
        },
        Some(_) => {
            let raw = get_str_conf(value, "max_body_bytes");
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(0);
            }
            let parsed = ByteSize::from_str(trimmed).map_err(|e| {
                invalid(format!("max_body_bytes({trimmed:?}): {e}"))
            })?;
            usize::try_from(parsed.as_u64()).map_err(|_| {
                invalid(
                    "max_body_bytes exceeds platform size limit".to_string(),
                )
            })
        },
    }
}

pub(crate) fn unread_keys(value: &PluginConf) -> Vec<String> {
    let known: HashSet<&str> = KNOWN_KEYS.into_iter().collect();
    let mut found: Vec<String> = value
        .keys()
        .filter(|k| !known.contains(k.as_str()))
        .map(|k| format!("unknown key \"{k}\""))
        .collect();
    found.sort();
    found
}

/// Turns away requests by what they ask for: a path or a query that
/// matches one of the patterns, or a method that is not one of those
/// allowed, and optionally selected request headers and bounded request bodies.
///
/// It is for the requests no application of the site answers and every
/// scanner sends - `/.env`, `/.git/config`, `/wp-login.php`, a query with
/// `../` in it - which until now took a location with a `mock` plugin for
/// each path to keep from the upstream.
pub struct UriBlock {
    /// Patterns for the path, as the location matching reads it: percent
    /// decoded, `.` and `..` resolved, `//` as one slash.
    paths: Option<RegexSet>,
    /// Patterns for the query, as it was sent and as it reads decoded.
    queries: Option<RegexSet>,
    /// Combined rules (`paths` + `queries` + `presets`) matched against headers
    /// and request bodies when enabled.
    content: Option<Arc<RegexSet>>,
    /// The methods that are let through, any when there are none.
    methods: Vec<Method>,
    /// Request header names inspected against `content`.
    headers: Vec<HeaderName>,
    /// Maximum number of request body bytes inspected (`0` disables body check).
    max_body_bytes: usize,
    /// What a request that is turned away is answered with.
    status: StatusCode,
    message: Bytes,
    /// Requests are let through and the refusal is only logged.
    dry_run: DryRun,
    plugin_step: PluginStep,
    hash_value: String,
}

/// Why a request was turned away.
#[derive(Debug, PartialEq, Clone, Copy)]
enum Blocked {
    Method,
    Path,
    Query,
    Header,
    Body,
}

struct UriBlockBodyHandler {
    rules: Arc<RegexSet>,
    max_body_bytes: usize,
    inspected: usize,
    tail: Vec<u8>,
    is_form: bool,
    status: StatusCode,
    message: Bytes,
    dry_run: DryRun,
    recorded_dry_run: bool,
    location: String,
    client_ip: String,
    method: String,
    host: Option<String>,
    uri: String,
    request_id: String,
}

impl UriBlockBodyHandler {
    fn update_tail(&mut self, slice: &[u8]) {
        if slice.len() >= STREAM_BODY_OVERLAP_BYTES {
            self.tail.clear();
            self.tail.extend_from_slice(
                &slice[slice.len() - STREAM_BODY_OVERLAP_BYTES..],
            );
            return;
        }
        self.tail.extend_from_slice(slice);
        if self.tail.len() > STREAM_BODY_OVERLAP_BYTES {
            let excess = self.tail.len() - STREAM_BODY_OVERLAP_BYTES;
            self.tail.drain(..excess);
        }
    }
}

impl HandleRequestBody for UriBlockBodyHandler {
    fn handle(
        &mut self,
        body: Option<&Bytes>,
        _end_of_stream: bool,
    ) -> pingora::Result<()> {
        if self.inspected >= self.max_body_bytes {
            return Ok(());
        }
        let Some(chunk) = body.filter(|b| !b.is_empty()) else {
            return Ok(());
        };
        let remaining = self.max_body_bytes - self.inspected;
        let slice = &chunk[..chunk.len().min(remaining)];
        self.inspected += slice.len();

        let matched = if self.tail.is_empty() {
            match_payload_bytes(&self.rules, slice, self.is_form)
        } else {
            let mut window = Vec::with_capacity(self.tail.len() + slice.len());
            window.extend_from_slice(&self.tail);
            window.extend_from_slice(slice);
            match_payload_bytes(&self.rules, &window, self.is_form)
        };
        if matched {
            if !self.dry_run.is_on() {
                return Err(new_internal_error(
                    self.status.as_u16(),
                    String::from_utf8_lossy(&self.message),
                ));
            }
            if !self.recorded_dry_run {
                self.recorded_dry_run = true;
                self.dry_run.record_event(
                    CATEGORY,
                    &self.location,
                    &self.client_ip,
                    &self.method,
                    self.host.as_deref(),
                    &self.uri,
                    &self.request_id,
                    self.status.as_u16(),
                    &String::from_utf8_lossy(&self.message),
                    "body",
                );
            }
            return Ok(());
        }
        self.update_tail(slice);
        Ok(())
    }

    fn restart(&mut self) {
        self.inspected = 0;
        self.tail.clear();
        self.recorded_dry_run = false;
    }
}

impl TryFrom<&PluginConf> for UriBlock {
    type Error = Error;

    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let invalid = |message: String| Error::Invalid {
            category: CATEGORY.to_string(),
            message,
        };
        let step = get_step_conf_in(
            value,
            CATEGORY,
            PluginStep::Request,
            &[PluginStep::Request],
        )?;
        let (mut path_patterns, mut query_patterns) =
            expand_presets(&get_str_slice_conf(value, "presets"))?;
        extend_unique_patterns(
            &mut path_patterns,
            get_str_slice_conf(value, "paths"),
        );
        extend_unique_patterns(
            &mut query_patterns,
            get_str_slice_conf(value, "queries"),
        );
        let mut combined_patterns = path_patterns.clone();
        extend_unique_patterns(&mut combined_patterns, query_patterns.clone());
        let paths = compile_pattern_set("paths", path_patterns)?;
        let queries = compile_pattern_set("queries", query_patterns)?;
        let headers = get_str_slice_conf(value, "headers")
            .into_iter()
            .map(|raw| {
                let name = raw.trim();
                if name.is_empty() {
                    return Err(invalid(
                        "headers: an entry must not be empty".to_string(),
                    ));
                }
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    invalid(format!("headers: {raw:?} is not a header name"))
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let max_body_bytes = parse_max_body_bytes(value)?;
        let content = if !headers.is_empty() || max_body_bytes > 0 {
            compile_pattern_set("content", combined_patterns)?.map(Arc::new)
        } else {
            None
        };
        let methods = get_str_slice_conf(value, "methods")
            .iter()
            .map(|method| {
                let name = method.trim().to_ascii_uppercase();
                Method::from_str(&name)
                    .ok()
                    .filter(|_| !name.is_empty())
                    .ok_or_else(|| {
                        invalid(format!("methods: {method:?} is not a method"))
                    })
            })
            .collect::<Result<Vec<_>>>()?;
        if paths.is_none() && queries.is_none() && methods.is_empty() {
            return Err(invalid(
                "one of presets, paths, queries or methods is required"
                    .to_string(),
            ));
        }
        if (!headers.is_empty() || max_body_bytes > 0) && content.is_none() {
            return Err(invalid(
                "headers and max_body_bytes require at least one of presets, paths or queries"
                    .to_string(),
            ));
        }
        // A status that is not an error would tell the client its request
        // went through.
        let status = if value.contains_key("status") {
            u16::try_from(get_int_conf(value, "status"))
                .ok()
                .filter(|status| (400..600).contains(status))
                .and_then(|status| StatusCode::from_u16(status).ok())
                .ok_or_else(|| {
                    invalid("status must be between 400 and 599".to_string())
                })?
        } else {
            StatusCode::FORBIDDEN
        };
        let message = get_str_conf(value, "message");
        let message = if message.is_empty() {
            Bytes::from_static(b"Request is blocked")
        } else {
            Bytes::from(message)
        };

        Ok(Self {
            hash_value,
            paths,
            queries,
            content,
            methods,
            headers,
            max_body_bytes,
            status,
            message,
            dry_run: DryRun::new(value),
            plugin_step: step,
        })
    }
}

impl UriBlock {
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(
            params = pingap_config::masked_toml(params),
            "new uri block plugin"
        );
        Self::try_from(params)
    }

    /// Whether the request is one to turn away, and for what.
    fn blocked(&self, method: &Method, uri: &http::Uri) -> Option<Blocked> {
        if !self.methods.is_empty() && !self.methods.contains(method) {
            return Some(Blocked::Method);
        }
        // The path as it was sent, and the way the location was chosen
        // by, so that what an upstream reads as `/.env` is one however it
        // was written: `/%2eenv`, `/a/../.env`, `//.env`. Both, since
        // upstreams differ in what they make of a path: one that takes
        // `;` for part of a name serves `/admin/..;/x` from under
        // `/admin`, where the other form of it is `/x`.
        if let Some(paths) = &self.paths {
            let path = uri.path();
            if paths.is_match(path) {
                return Some(Blocked::Path);
            }
            if let Cow::Owned(normalized) = normalize_path(path)
                && paths.is_match(&normalized)
            {
                return Some(Blocked::Path);
            }
        }
        if let Some(queries) = &self.queries
            && let Some(query) = uri.query()
        {
            if queries.is_match(query) {
                return Some(Blocked::Query);
            }
            // And as the application will read it. A `+` is a space
            // there, which the percent decoding alone leaves as it is.
            let bytes = query.as_bytes();
            let has_plus = bytes.contains(&b'+');
            let has_pct = bytes.contains(&b'%');
            if !has_plus && !has_pct {
                return None;
            }
            let spaced: Cow<'_, str> = if has_plus {
                Cow::Owned(query.replace('+', " "))
            } else {
                Cow::Borrowed(query)
            };
            if let Cow::Owned(decoded) =
                urlencoding::decode_binary(spaced.as_bytes())
                && queries.is_match(&String::from_utf8_lossy(&decoded))
            {
                return Some(Blocked::Query);
            }
            if has_plus && queries.is_match(&spaced) {
                return Some(Blocked::Query);
            }
        }
        None
    }

    fn blocked_header(
        &self,
        header: &pingora::http::RequestHeader,
    ) -> Option<Blocked> {
        let rules = self.content.as_deref()?;
        for name in &self.headers {
            for value in header.headers.get_all(name) {
                if match_payload_bytes(rules, value.as_bytes(), false) {
                    return Some(Blocked::Header);
                }
            }
        }
        None
    }

    fn refuse_response(&self) -> HttpResponse {
        HttpResponse::builder(self.status)
            .header(HTTP_HEADER_CONTENT_TEXT.clone())
            .body(self.message.clone())
            .no_store()
            .finish()
    }

    fn block_reason_result(
        &self,
        reason: Blocked,
        session: &Session,
        ctx: &mut Ctx,
    ) -> RequestPluginResult {
        if !self.dry_run.is_on() {
            debug!(
                category = CATEGORY,
                reason = ?reason,
                path = session.req_header().uri.path(),
                "request is blocked"
            );
        }
        self.dry_run.refuse(
            CATEGORY,
            session,
            ctx,
            self.refuse_response(),
            |_| format!("{reason:?}").to_lowercase(),
        )
    }

    fn attach_stream_body_handler(
        &self,
        session: &Session,
        ctx: &mut Ctx,
        rules: Arc<RegexSet>,
    ) {
        let header = session.req_header();
        let client_ip = super::verified_address(session, ctx);
        ctx.add_request_body_handler(Box::new(UriBlockBodyHandler {
            rules,
            max_body_bytes: self.max_body_bytes,
            inspected: 0,
            tail: Vec::new(),
            is_form: is_form_urlencoded(header),
            status: self.status,
            message: self.message.clone(),
            dry_run: self.dry_run.clone(),
            recorded_dry_run: false,
            location: ctx.upstream.location.to_string(),
            client_ip,
            method: header.method.as_str().to_string(),
            host: pingap_core::get_host(header).map(str::to_string),
            uri: header.uri.to_string(),
            request_id: ctx.state.request_id.clone().unwrap_or_default(),
        }));
    }
}

#[async_trait]
impl Plugin for UriBlock {
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    #[inline]
    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }
        let header = session.req_header();
        if let Some(reason) = self
            .blocked(&header.method, &header.uri)
            .or_else(|| self.blocked_header(header))
        {
            return Ok(self.block_reason_result(reason, session, ctx));
        }

        if self.max_body_bytes == 0 {
            return Ok(RequestPluginResult::Continue);
        }
        let Some(rules) = self.content.as_ref().map(Arc::clone) else {
            return Ok(RequestPluginResult::Continue);
        };

        let is_form = is_form_urlencoded(header);
        if let Some(existing_body) = ctx.request_body_override() {
            let cap = existing_body.len().min(self.max_body_bytes);
            if match_payload_bytes(&rules, &existing_body[..cap], is_form) {
                return Ok(self.block_reason_result(
                    Blocked::Body,
                    session,
                    ctx,
                ));
            }
            return Ok(RequestPluginResult::Continue);
        }

        let has_te =
            header.headers.contains_key(http::header::TRANSFER_ENCODING);
        let content_length = header
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok());
        if !has_te
            && content_length.is_some_and(|n| {
                n > 0 && n <= self.max_body_bytes.min(MAX_BUFFERED_REQUEST_BODY)
            })
        {
            if let Some(body) =
                read_buffered_request_body(session, self.max_body_bytes).await?
                && match_payload_bytes(&rules, &body, is_form)
            {
                return Ok(self.block_reason_result(
                    Blocked::Body,
                    session,
                    ctx,
                ));
            }
            return Ok(RequestPluginResult::Continue);
        }

        let may_have_body = has_te
            || content_length.is_some_and(|n| n > 0)
            || (content_length.is_none()
                && matches!(
                    header.method,
                    Method::POST | Method::PUT | Method::PATCH
                ));
        if may_have_body {
            self.attach_stream_body_handler(session, ctx, rules);
        }
        Ok(RequestPluginResult::Continue)
    }
}

register_plugin!("uri_block", UriBlock);

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    fn new_plugin(conf: &str) -> Result<UriBlock> {
        UriBlock::new(&toml::from_str::<PluginConf>(conf).unwrap())
    }

    fn blocked(plugin: &UriBlock, method: &str, uri: &str) -> Option<Blocked> {
        plugin.blocked(
            &Method::from_str(method).unwrap(),
            &uri.parse::<http::Uri>().unwrap(),
        )
    }

    #[test]
    fn test_uri_block_paths() {
        let plugin = new_plugin(
            r#"paths = ['\.env$', '^/\.git/', '(?i)^/wp-(login|admin)']"#,
        )
        .unwrap();
        for uri in [
            "/.env",
            "/app/.env",
            "/.git/config",
            "/wp-login.php",
            "/WP-Admin/install.php",
            // However the path is written, it is the one the upstream
            // would read.
            "/%2eenv",
            "/%2Eenv?x=1",
            "/public/../.env",
            "//.git/HEAD",
            "/a/./../.git/HEAD",
        ] {
            assert_eq!(
                Some(Blocked::Path),
                blocked(&plugin, "GET", uri),
                "{uri}"
            );
        }
        for uri in ["/", "/env", "/app/.envoy", "/git/config", "/x?file=.env"] {
            assert_eq!(None, blocked(&plugin, "GET", uri), "{uri}");
        }

        // As it was sent as well: what one upstream reads as `/x`,
        // another serves from under `/admin`.
        let plugin =
            new_plugin(r#"paths = ['^/admin', '%00', ';jsessionid']"#).unwrap();
        for uri in [
            "/admin/users",
            "/admin/..;/x",
            "/public/../admin",
            "/a%00b",
            "/app;jsessionid=1",
        ] {
            assert_eq!(
                Some(Blocked::Path),
                blocked(&plugin, "GET", uri),
                "{uri}"
            );
        }
        assert_eq!(None, blocked(&plugin, "GET", "/public/admin"));
    }

    #[test]
    fn test_uri_block_queries_and_methods() {
        let plugin = new_plugin(
            r#"
queries = ['\.\./', '(?i)union\s+select']
methods = ["get", "HEAD", "Post"]
"#,
        )
        .unwrap();
        for uri in [
            "/download?file=../../etc/passwd",
            // As it reads once decoded.
            "/download?file=..%2F..%2Fetc%2Fpasswd",
            "/download?file=%2e%2e%2fetc",
            "/search?q=1%20UNION%20SELECT%20password",
            "/search?q=1+union+select+password",
        ] {
            assert_eq!(
                Some(Blocked::Query),
                blocked(&plugin, "GET", uri),
                "{uri}"
            );
        }
        for uri in ["/download?file=report.pdf", "/search?q=union", "/x"] {
            assert_eq!(None, blocked(&plugin, "GET", uri), "{uri}");
        }
        // Only the methods that are listed, in whatever case they were.
        assert_eq!(None, blocked(&plugin, "POST", "/x"));
        assert_eq!(None, blocked(&plugin, "HEAD", "/x"));
        for method in ["DELETE", "PUT", "TRACE", "OPTIONS"] {
            assert_eq!(
                Some(Blocked::Method),
                blocked(&plugin, method, "/x"),
                "{method}"
            );
        }
        // No list of them: any method.
        let plugin = new_plugin(r#"paths = ['^/admin']"#).unwrap();
        assert_eq!(None, blocked(&plugin, "DELETE", "/x"));
    }

    #[tokio::test]
    async fn test_uri_block_response() {
        let respond = async |plugin: &UriBlock, step, request: &str| {
            let mock_io = Builder::new().read(request.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            plugin
                .handle_request(step, &mut session, &mut Ctx::default())
                .await
                .unwrap()
        };
        let plugin = new_plugin(r#"paths = ['\.env$']"#).unwrap();
        let request = "GET /%2eenv HTTP/1.1\r\nHost: a\r\n\r\n";
        let RequestPluginResult::Respond(resp) =
            respond(&plugin, PluginStep::Request, request).await
        else {
            panic!("the request should be blocked");
        };
        assert_eq!(StatusCode::FORBIDDEN, resp.status);
        assert_eq!("Request is blocked", String::from_utf8_lossy(&resp.body));
        // Not at another step than its own, and not what does not match.
        assert_eq!(
            true,
            respond(&plugin, PluginStep::ProxyUpstream, request).await
                == RequestPluginResult::Skipped
        );
        assert_eq!(
            true,
            respond(
                &plugin,
                PluginStep::Request,
                "GET /index.html HTTP/1.1\r\nHost: a\r\n\r\n"
            )
            .await
                == RequestPluginResult::Continue
        );

        let plugin = new_plugin(
            r#"
paths = ['\.env$']
status = 404
message = "Not Found"
"#,
        )
        .unwrap();
        let RequestPluginResult::Respond(resp) =
            respond(&plugin, PluginStep::Request, request).await
        else {
            panic!("the request should be blocked");
        };
        assert_eq!(StatusCode::NOT_FOUND, resp.status);
        assert_eq!("Not Found", String::from_utf8_lossy(&resp.body));
    }

    #[test]
    fn test_uri_block_presets() {
        let common = new_plugin(r#"presets = ["common"]"#).unwrap();
        for uri in [
            "/.env",
            "/app/.env.production",
            "/%2eenv",
            "/.git/config",
            "/repo/.svn/entries",
            "/.htaccess",
            "/.aws/credentials",
            "/db/backup.sql",
            "/wp-login.php",
            "/WP-Admin/install.php",
            "/xmlrpc.php",
            "/phpmyadmin/index.php",
            "/cgi-bin/test.cgi",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "/public/..%2f..%2fetc/passwd",
            "/static/%2e%2e/secret",
            "/a%00b",
            "/download?file=../../etc/passwd",
            "/download?file=..%2F..%2Fetc%2Fpasswd",
            "/view?path=/etc/passwd",
        ] {
            assert!(
                blocked(&common, "GET", uri).is_some(),
                "{uri} should be blocked by common preset"
            );
        }

        // Known-safe routes must NOT be blocked, especially ACME / OIDC discovery
        // and regular search queries or archives.
        for uri in [
            "/",
            "/index.html",
            "/.well-known/acme-challenge/token123",
            "/.well-known/openid-configuration",
            "/downloads/app.tar.gz",
            "/api/users?q=select+item",
            "/blog/env-guide",
            "/search?q=1+union+select+from+table",
        ] {
            assert_eq!(
                None,
                blocked(&common, "GET", uri),
                "{uri} should not be blocked by common preset"
            );
        }

        // Case-insensitive preset names + sqli_xss coverage via `all` + custom merge.
        let all = new_plugin(
            r#"
presets = [" ALL ", "sensitive_files"]
paths = ['^/private/']
queries = ['\bdebug=1\b']
"#,
        )
        .unwrap();
        for uri in [
            "/search?q=1+UNION+ALL+SELECT+password",
            "/login?user='+or+'1'='1",
            "/item?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "/item?cb=javascript:alert(1)",
            "/item?img=%20onerror=alert(1)",
            "/item?q=sleep(5)",
            "/private/config",
            "/ok?debug=1",
        ] {
            assert!(
                blocked(&all, "GET", uri).is_some(),
                "{uri} should be blocked by all + custom rules"
            );
        }
        assert_eq!(None, blocked(&all, "GET", "/api/users?q=select+item"));

        // Individual preset scopes: sensitive_files, scanners, path_traversal, sqli_xss.
        let sensitive = new_plugin(r#"presets = ["sensitive_files"]"#).unwrap();
        assert_eq!(Some(Blocked::Path), blocked(&sensitive, "GET", "/.env"));
        assert_eq!(None, blocked(&sensitive, "GET", "/wp-login.php"));

        let scanners = new_plugin(r#"presets = ["scanners"]"#).unwrap();
        assert_eq!(
            Some(Blocked::Path),
            blocked(&scanners, "GET", "/wp-login.php")
        );
        assert_eq!(None, blocked(&scanners, "GET", "/.env"));

        let traversal = new_plugin(r#"presets = ["path_traversal"]"#).unwrap();
        assert_eq!(
            Some(Blocked::Query),
            blocked(&traversal, "GET", "/f?p=../../etc/passwd")
        );
        assert_eq!(None, blocked(&traversal, "GET", "/wp-login.php"));

        let sqli = new_plugin(r#"presets = ["sqli_xss"]"#).unwrap();
        assert_eq!(
            Some(Blocked::Query),
            blocked(&sqli, "GET", "/s?q=1+union+select+2")
        );
        assert_eq!(None, blocked(&sqli, "GET", "/.env"));
    }

    #[tokio::test]
    async fn test_uri_block_preset_dry_run() {
        let plugin = new_plugin(
            r#"
presets = ["common"]
dry_run = true
"#,
        )
        .unwrap();
        let request = "GET /.env HTTP/1.1\r\nHost: a\r\n\r\n";
        let mock_io = Builder::new().read(request.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let result = plugin
            .handle_request(
                PluginStep::Request,
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
        assert_eq!(true, result == RequestPluginResult::Continue);
    }

    #[test]
    fn test_uri_block_params() {
        let error = |conf: &str| new_plugin(conf).err().unwrap().to_string();
        let prefix = "Plugin uri_block invalid, message: ";
        assert_eq!(
            format!(
                "{prefix}one of presets, paths, queries or methods is required"
            ),
            error("")
        );
        assert_eq!(
            format!(
                "{prefix}presets: unknown preset \"unknown\", expect one of: sensitive_files, scanners, path_traversal, sqli_xss, common, all"
            ),
            error(r#"presets = ["unknown"]"#)
        );
        assert_eq!(
            true,
            error(r#"paths = ['(unclosed']"#)
                .starts_with(&format!("{prefix}paths: ")),
        );
        assert_eq!(
            true,
            error(r#"queries = ['[a-']"#)
                .starts_with(&format!("{prefix}queries: ")),
        );
        assert_eq!(
            format!("{prefix}methods: \"GE T\" is not a method"),
            error(r#"methods = ["GE T"]"#)
        );
        assert_eq!(
            format!("{prefix}methods: \"\" is not a method"),
            error(r#"methods = [""]"#)
        );
        for status in [200, 302, 600] {
            assert_eq!(
                format!("{prefix}status must be between 400 and 599"),
                error(&format!("paths = ['x']\nstatus = {status}"))
            );
        }
        assert_eq!(
            format!("{prefix}Invalid step(response), expect one of: request"),
            error("paths = ['x']\nstep = \"response\"")
        );
    }

    #[test]
    fn test_uri_block_all_presets_do_not_block_normal_rest_or_graphql_traffic()
    {
        let all = new_plugin(r#"presets = ["all"]"#).unwrap();
        for (method, uri) in [
            (
                "GET",
                "/api/v1/users/42/profile?include=roles,permissions&sort=-created_at",
            ),
            (
                "GET",
                "/api/v1/orders?status=pending&filter=total%3E%3D100&fields=id,name,sql_enabled",
            ),
            (
                "GET",
                "/api/v2/repositories/my-org/backend.js/commits?branch=main&per_page=50",
            ),
            (
                "GET",
                "/api/v1/documents/2026.01.report.pdf?download=false&version=1.2",
            ),
            (
                "POST",
                "/api/v1/webhooks/github?event=push&action=synchronize",
            ),
            (
                "PUT",
                "/api/v1/settings/environment?mode=production&key=api_url",
            ),
            ("DELETE", "/api/v1/sessions/current?reason=user_logout"),
            (
                "GET",
                "/api/v1/search?q=how+to+select+from+union+station&tab=docs",
            ),
            (
                "GET",
                "/api/v1/articles?title=JavaScript+Guide&author=or+1&summary=click+to+load",
            ),
            (
                "GET",
                "/api/v1/metrics?sleep_ms=500&benchmark_id=42&onload_count=1&focus_mode=1",
            ),
            ("GET", "/api/v1/files/schema.json?format=pretty"),
            ("GET", "/api/v1/backups/policy?type=snapshot"),
            ("GET", "/.well-known/acme-challenge/token123"),
            ("GET", "/.well-known/openid-configuration"),
            ("POST", "/graphql"),
            (
                "GET",
                "/graphql?query=%7Buser(id%3A%2242%22)%7Bid%20name%20email%20posts(limit%3A10)%7Btitle%7D%7D%7D&operationName=GetUser",
            ),
            (
                "GET",
                "/api/graphql?query=query%20ListOrders(%24filter%3A%20String)%20%7B%20orders(filter%3A%20%24filter)%20%7B%20id%20status%20%7D%20%7D&variables=%7B%22filter%22%3A%22active%22%7D",
            ),
            (
                "GET",
                "/graphql?query=%7Bsearch(text%3A%22union%20members%20select%20committee%22)%7Bid%7D%7D",
            ),
        ] {
            assert_eq!(
                None,
                blocked(&all, method, uri),
                "all preset falsely blocked {method} {uri}"
            );
        }
    }

    #[test]
    fn test_uri_block_query_fast_path_and_decoding() {
        let query_space = new_plugin(r#"queries = ['select\s+from']"#).unwrap();
        // Clean query (no `+` or `%`) fast-paths with zero allocations.
        assert_eq!(None, blocked(&query_space, "GET", "/search?q=select_from"));
        assert_eq!(
            Some(Blocked::Query),
            blocked(&query_space, "GET", "/search?q=select%20from")
        );
        assert_eq!(
            Some(Blocked::Query),
            blocked(&query_space, "GET", "/search?q=select+from")
        );
        assert_eq!(
            Some(Blocked::Query),
            blocked(&query_space, "GET", "/search?q=select+%20from")
        );
        assert_eq!(
            None,
            blocked(&query_space, "GET", "/search?q=hello%20world+ok")
        );
    }

    #[tokio::test]
    async fn test_uri_block_headers_and_body_inspection() {
        // Validation errors for malformed headers / negative or invalid max_body_bytes / missing patterns.
        for bad in [
            r#"methods = ["GET"]
headers = ["User-Agent"]"#,
            r#"methods = ["GET"]
max_body_bytes = "16KiB""#,
            r#"queries = ["foo"]
headers = ["bad header"]"#,
            r#"queries = ["foo"]
headers = ["  "]"#,
            r#"queries = ["foo"]
max_body_bytes = "not-a-size""#,
            r#"queries = ["foo"]
max_body_bytes = -5"#,
        ] {
            assert_eq!(true, new_plugin(bad).is_err(), "{bad}");
        }

        // Known/unread keys check.
        assert_eq!(
            Vec::<String>::new(),
            unread_keys(
                &toml::from_str::<PluginConf>(
                    r#"category = "uri_block"
presets = ["sqli_xss"]
headers = ["User-Agent"]
max_body_bytes = "64KiB""#
                )
                .unwrap()
            )
        );
        assert_eq!(
            vec!["unknown key \"header\"".to_string()],
            unread_keys(
                &toml::from_str::<PluginConf>(
                    r#"category = "uri_block"
presets = ["sqli_xss"]
header = ["User-Agent"]"#
                )
                .unwrap()
            )
        );

        let waf = new_plugin(
            r#"
presets = ["sqli_xss", "path_traversal"]
headers = ["user-agent", "Referer", "X-Forwarded-For"]
max_body_bytes = "64KiB"
"#,
        )
        .unwrap();

        // 1. Header matching (case-insensitive header lookup + encoded header value).
        let raw_hdr_hit = b"GET /clean HTTP/1.1\r\nHost: api.example\r\nUser-Agent: curl/8.0\r\nReferer: https://evil.test/?q=%3Cscript%3Ealert(1)\r\n\r\n";
        let mut s_hdr =
            Session::new_h1(Box::new(Builder::new().read(raw_hdr_hit).build()));
        s_hdr.read_request().await.unwrap();
        let mut ctx_hdr = Ctx::default();
        let res = waf
            .handle_request(PluginStep::Request, &mut s_hdr, &mut ctx_hdr)
            .await
            .unwrap();
        assert_eq!(
            true,
            matches!(res, RequestPluginResult::Respond(r) if r.status == StatusCode::FORBIDDEN)
        );

        // 2. Buffered <= 64 KiB body inspection blocks immediately in request_filter.
        let body = "name=alice&bio=%27%20or%201%3D1";
        let raw_body_hit = format!(
            "POST /submit HTTP/1.1\r\nHost: api.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut s_body = Session::new_h1(Box::new(
            Builder::new().read(raw_body_hit.as_bytes()).build(),
        ));
        s_body.read_request().await.unwrap();
        let mut ctx_body = Ctx::default();
        let res_body = waf
            .handle_request(PluginStep::Request, &mut s_body, &mut ctx_body)
            .await
            .unwrap();
        assert_eq!(
            true,
            matches!(res_body, RequestPluginResult::Respond(r) if r.status == StatusCode::FORBIDDEN)
        );

        // Clean buffered body passes and attaches no redundant body handler.
        let clean_body = r#"{"msg":"hello world"}"#;
        let raw_clean = format!(
            "POST /submit HTTP/1.1\r\nHost: api.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{clean_body}",
            clean_body.len()
        );
        let mut s_clean = Session::new_h1(Box::new(
            Builder::new().read(raw_clean.as_bytes()).build(),
        ));
        s_clean.read_request().await.unwrap();
        let mut ctx_clean = Ctx::default();
        let res_clean = waf
            .handle_request(PluginStep::Request, &mut s_clean, &mut ctx_clean)
            .await
            .unwrap();
        assert_eq!(true, matches!(res_clean, RequestPluginResult::Continue));
        assert_eq!(
            true,
            ctx_clean
                .features
                .as_ref()
                .and_then(|f| f.request_body_handlers.as_ref())
                .is_none()
        );

        // 3. Streaming / chunked body inspection splits a pattern across chunks and blocks, respecting max_body_bytes cap.
        let stream_waf = new_plugin(
            r#"
presets = ["sqli_xss"]
max_body_bytes = 32
"#,
        )
        .unwrap();
        let raw_chunked = b"POST /stream HTTP/1.1\r\nHost: api.example\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut s_chunk =
            Session::new_h1(Box::new(Builder::new().read(raw_chunked).build()));
        s_chunk.read_request().await.unwrap();
        let mut ctx_chunk = Ctx::default();
        let res_chunk = stream_waf
            .handle_request(PluginStep::Request, &mut s_chunk, &mut ctx_chunk)
            .await
            .unwrap();
        assert_eq!(true, matches!(res_chunk, RequestPluginResult::Continue));
        let handlers = ctx_chunk
            .features
            .as_mut()
            .and_then(|f| f.request_body_handlers.as_mut())
            .unwrap();
        assert_eq!(1, handlers.len());
        // Split "<script>" across two chunks inside the 32-byte inspection window.
        let c1 = Bytes::from_static(b"hello <scr");
        let c2 = Bytes::from_static(b"ipt>alert(1)");
        assert!(handlers[0].handle(Some(&c1), false).is_ok());
        let err = handlers[0].handle(Some(&c2), true).unwrap_err();
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(403)),
            "{err}"
        );

        // Payload past max_body_bytes (32) is left untouched.
        handlers[0].restart();
        let safe_prefix =
            Bytes::from_static(b"01234567890123456789012345678901");
        let past_cap = Bytes::from_static(b"<script>evil()</script>");
        assert!(handlers[0].handle(Some(&safe_prefix), false).is_ok());
        assert!(handlers[0].handle(Some(&past_cap), true).is_ok());

        // 4. Dry-run streaming & buffered inspection emits RecentEventKind::DryRun without blocking.
        let dry_waf = new_plugin(
            r#"
presets = ["sqli_xss"]
headers = ["User-Agent"]
max_body_bytes = "16KiB"
dry_run = true
"#,
        )
        .unwrap();
        let before = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::DryRun),
            100,
        )
        .len();
        let raw_dry_hdr = b"GET /dry HTTP/1.1\r\nHost: dry.example\r\nUser-Agent: union all select 1\r\n\r\n";
        let mut s_dry =
            Session::new_h1(Box::new(Builder::new().read(raw_dry_hdr).build()));
        s_dry.read_request().await.unwrap();
        let mut ctx_dry = Ctx::default();
        ctx_dry.upstream.location = "dry_loc".into();
        let res_dry = dry_waf
            .handle_request(PluginStep::Request, &mut s_dry, &mut ctx_dry)
            .await
            .unwrap();
        assert_eq!(true, matches!(res_dry, RequestPluginResult::Continue));

        let mut s_dry_stream =
            Session::new_h1(Box::new(Builder::new().read(raw_chunked).build()));
        s_dry_stream.read_request().await.unwrap();
        let mut ctx_dry_stream = Ctx::default();
        ctx_dry_stream.upstream.location = "dry_loc".into();
        dry_waf
            .handle_request(
                PluginStep::Request,
                &mut s_dry_stream,
                &mut ctx_dry_stream,
            )
            .await
            .unwrap();
        let dry_handlers = ctx_dry_stream
            .features
            .as_mut()
            .and_then(|f| f.request_body_handlers.as_mut())
            .unwrap();
        assert!(
            dry_handlers[0]
                .handle(Some(&Bytes::from_static(b"<script>")), true)
                .is_ok()
        );
        let events = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::DryRun),
            100,
        );
        assert!(events.len() >= before + 2, "events={}", events.len());
    }

    #[tokio::test]
    async fn test_uri_block_override_form_sliding_window_and_edge_cases() {
        // 1. parse_max_body_bytes accepts 0, "", and "0B" as disabled (0),
        //    and factory rejects wrong types.
        for conf in [
            "paths = ['^/x']\nmax_body_bytes = 0",
            "paths = ['^/x']\nmax_body_bytes = \"\"",
            "paths = ['^/x']\nmax_body_bytes = \"0B\"",
        ] {
            assert_eq!(0, new_plugin(conf).unwrap().max_body_bytes, "{conf}");
        }
        for bad in [
            "category = \"uri_block\"\npresets = [\"common\"]\nheaders = 123",
            "category = \"uri_block\"\npresets = true",
            "category = \"uri_block\"\npresets = [\"common\"]\nmax_body_bytes = true",
        ] {
            assert_eq!(
                true,
                crate::get_plugin_factory()
                    .create(&toml::from_str::<PluginConf>(bad).unwrap())
                    .is_err(),
                "{bad}"
            );
        }

        // 2. ctx.request_body_override() inspection (malicious blocked, clean passed,
        //    payload past max_body_bytes ignored).
        let override_waf = new_plugin(
            r#"
queries = ['union\s+select']
max_body_bytes = 16
status = 422
message = "waf-blocked"
"#,
        )
        .unwrap();
        let make_override_session = async |ct: &str| {
            let raw = format!(
                "POST /override HTTP/1.1\r\nHost: api.example\r\nContent-Type: {ct}\r\nContent-Length: 4\r\n\r\ntest"
            );
            let mut s = Session::new_h1(Box::new(
                Builder::new().read(raw.as_bytes()).build(),
            ));
            s.read_request().await.unwrap();
            s
        };

        let mut s_hit = make_override_session(
            "application/x-www-form-urlencoded; charset=UTF-8",
        )
        .await;
        let mut ctx_hit = Ctx::default();
        ctx_hit
            .set_request_body_override(Bytes::from_static(b"q=1+union+select"));
        let res_hit = override_waf
            .handle_request(PluginStep::Request, &mut s_hit, &mut ctx_hit)
            .await
            .unwrap();
        assert_eq!(
            true,
            matches!(res_hit, RequestPluginResult::Respond(r) if r.status == StatusCode::UNPROCESSABLE_ENTITY && r.body == "waf-blocked")
        );

        // JSON must NOT decode `+` as space (`decode_plus = false`).
        let mut s_json = make_override_session("application/json").await;
        let mut ctx_json = Ctx::default();
        ctx_json
            .set_request_body_override(Bytes::from_static(b"q=1+union+select"));
        let res_json = override_waf
            .handle_request(PluginStep::Request, &mut s_json, &mut ctx_json)
            .await
            .unwrap();
        assert_eq!(true, matches!(res_json, RequestPluginResult::Continue));

        // Payload placed past `max_body_bytes` (16) inside override is ignored.
        let mut s_cap = make_override_session("application/json").await;
        let mut ctx_cap = Ctx::default();
        ctx_cap.set_request_body_override(Bytes::from_static(
            b"0123456789abcdef union select 1",
        ));
        let res_cap = override_waf
            .handle_request(PluginStep::Request, &mut s_cap, &mut ctx_cap)
            .await
            .unwrap();
        assert_eq!(true, matches!(res_cap, RequestPluginResult::Continue));

        // 3. Multi-value headers (`get_all`): first header clean, second header malicious.
        let hdr_waf = new_plugin(
            r#"
presets = ["sqli_xss"]
headers = ["X-Custom"]
"#,
        )
        .unwrap();
        let raw_multi = b"GET /ok HTTP/1.1\r\nHost: api.example\r\nX-Custom: safe\r\nX-Custom: <script>alert(1)</script>\r\n\r\n";
        let mut s_multi =
            Session::new_h1(Box::new(Builder::new().read(raw_multi).build()));
        s_multi.read_request().await.unwrap();
        let mut ctx_multi = Ctx::default();
        let res_multi = hdr_waf
            .handle_request(PluginStep::Request, &mut s_multi, &mut ctx_multi)
            .await
            .unwrap();
        assert_eq!(
            true,
            matches!(res_multi, RequestPluginResult::Respond(r) if r.status == StatusCode::FORBIDDEN)
        );

        // 4. Streaming handler attachment rules:
        //    - Content-Length > 64 KiB (with max_body_bytes = 128KiB) attaches stream handler;
        //    - POST without CL/TE (HTTP/2 style) attaches stream handler;
        //    - GET without CL and POST Content-Length: 0 do NOT attach handler.
        let large_waf = new_plugin(
            r#"
queries = ["evil_payload"]
max_body_bytes = "128KiB"
status = 422
message = "stream-422"
"#,
        )
        .unwrap();
        let run_attach = async |raw: &[u8]| {
            let mut s =
                Session::new_h1(Box::new(Builder::new().read(raw).build()));
            s.read_request().await.unwrap();
            let mut c = Ctx::default();
            large_waf
                .handle_request(PluginStep::Request, &mut s, &mut c)
                .await
                .unwrap();
            c.features
                .and_then(|f| f.request_body_handlers)
                .map_or(0, |h| h.len())
        };
        assert_eq!(
            1,
            run_attach(
                b"POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 70000\r\n\r\n"
            )
            .await
        );
        assert_eq!(
            1,
            run_attach(b"POST /h2 HTTP/1.1\r\nHost: a\r\n\r\n").await
        );
        assert_eq!(0, run_attach(b"GET /g HTTP/1.1\r\nHost: a\r\n\r\n").await);
        assert_eq!(
            0,
            run_attach(
                b"POST /zero HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n"
            )
            .await
        );

        // 5. UriBlockBodyHandler 4096-byte sliding window branches:
        //    chunk >= 4096 ending with "evil_", next chunk starting with "payload".
        let mut s_win = Session::new_h1(Box::new(
            Builder::new()
                .read(b"POST /w HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n")
                .build(),
        ));
        s_win.read_request().await.unwrap();
        let mut ctx_win = Ctx::default();
        large_waf
            .handle_request(PluginStep::Request, &mut s_win, &mut ctx_win)
            .await
            .unwrap();
        let h_win = &mut ctx_win
            .features
            .as_mut()
            .unwrap()
            .request_body_handlers
            .as_mut()
            .unwrap()[0];
        // Empty chunk & None are no-ops.
        h_win.handle(Some(&Bytes::new()), false).unwrap();
        h_win.handle(None, false).unwrap();

        let mut c1 = vec![b'a'; 5000];
        c1.extend_from_slice(b"evil_");
        h_win.handle(Some(&Bytes::from(c1)), false).unwrap();
        let err = h_win
            .handle(Some(&Bytes::from_static(b"payload")), true)
            .unwrap_err();
        assert_eq!(
            true,
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(422)),
            "{err}"
        );

        // Multi-chunk drain branch (< 4096 chunks accumulating > 4096).
        h_win.restart();
        for _ in 0..3 {
            h_win
                .handle(Some(&Bytes::from(vec![b'b'; 2000])), false)
                .unwrap();
        }
        h_win
            .handle(Some(&Bytes::from_static(b"evil_")), false)
            .unwrap();
        let err2 = h_win
            .handle(Some(&Bytes::from_static(b"payload")), true)
            .unwrap_err();
        assert_eq!(
            true,
            matches!(err2.etype(), pingora::ErrorType::HTTPStatus(422))
        );

        // dry_run streaming emits 1 event across multiple matching chunks, then emits again after restart().
        let dry_stream = new_plugin(
            r#"
queries = ["bad_word"]
max_body_bytes = "16KiB"
dry_run = true
"#,
        )
        .unwrap();
        let before = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::DryRun),
            100,
        )
        .len();
        let mut s_dry = Session::new_h1(Box::new(
            Builder::new()
                .read(b"POST /d HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n")
                .build(),
        ));
        s_dry.read_request().await.unwrap();
        let mut ctx_dry = Ctx::default();
        dry_stream
            .handle_request(PluginStep::Request, &mut s_dry, &mut ctx_dry)
            .await
            .unwrap();
        let h_dry = &mut ctx_dry
            .features
            .as_mut()
            .unwrap()
            .request_body_handlers
            .as_mut()
            .unwrap()[0];
        h_dry
            .handle(Some(&Bytes::from_static(b"bad_word")), false)
            .unwrap();
        h_dry
            .handle(Some(&Bytes::from_static(b"bad_word")), true)
            .unwrap();
        let mid_count = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::DryRun),
            100,
        )
        .len();
        assert_eq!(before + 1, mid_count);

        h_dry.restart();
        h_dry
            .handle(Some(&Bytes::from_static(b"bad_word")), true)
            .unwrap();
        let after_restart = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::DryRun),
            100,
        )
        .len();
        assert_eq!(mid_count + 1, after_restart);
    }
}
