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
    DryRun, Error, decode_query_value, get_bool_conf,
    get_float_conf_or_default, get_hash_key, get_int_conf, get_step_conf_in,
    get_str_conf, new_body_handler_id,
};
use async_trait::async_trait;
use bytes::Bytes;
use http::header::{CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderName, HeaderValue, StatusCode};
use pingap_config::{PluginCategory, PluginConf};
use pingap_core::{
    Ctx, ExactRate, HttpHeader, HttpResponse, LlmTokenUsage, Plugin,
    PluginStep, RateLimitQuota, RequestPluginResult, ResponseBodyPluginResult,
    ResponsePluginResult, UpstreamAttemptHook, ensure_verified_client_ip,
    get_cookie_value, get_query_value, get_req_header_value,
};
use pingap_util::parse_duration;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::proxy::Session;
use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;
use tracing::debug;

struct StripUpstreamAcceptEncodingHook;

impl UpstreamAttemptHook for StripUpstreamAcceptEncodingHook {
    fn prepare_upstream_request(
        &mut self,
        _upstream_name: &str,
        upstream_request: &mut RequestHeader,
    ) -> pingora::Result<()> {
        upstream_request.remove_header(&http::header::ACCEPT_ENCODING);
        Ok(())
    }
}

type Result<T, E = Error> = std::result::Result<T, E>;

const DEFAULT_EXACT_MAX_KEYS: usize = 100_000;
const MAX_SSE_LINE_LEN: usize = 64 * 1024;
const MAX_JSON_BODY_LEN: usize = 256 * 1024;
const JSON_TAIL_WINDOW: usize = 16 * 1024;

static X_RATELIMIT_LIMIT: HeaderName =
    HeaderName::from_static("x-ratelimit-limit");
static X_RATELIMIT_REMAINING: HeaderName =
    HeaderName::from_static("x-ratelimit-remaining");
static X_RATELIMIT_RESET: HeaderName =
    HeaderName::from_static("x-ratelimit-reset");

#[derive(PartialEq, Eq, Debug)]
enum QuotaTag {
    Ip,
    RequestHeader,
    Cookie,
    Query,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScannerKind {
    Sse,
    Json,
}

#[derive(Debug, Default)]
struct UsageAccumulator {
    prompt: Option<u64>,
    completion: Option<u64>,
    explicit_total: Option<u64>,
}

impl UsageAccumulator {
    fn to_usage(&self) -> Option<LlmTokenUsage> {
        let total = self.explicit_total.or_else(|| {
            if self.prompt.is_some() || self.completion.is_some() {
                Some(
                    self.prompt
                        .unwrap_or(0)
                        .saturating_add(self.completion.unwrap_or(0)),
                )
            } else {
                None
            }
        });
        if self.prompt.is_none() && self.completion.is_none() && total.is_none()
        {
            return None;
        }
        Some(LlmTokenUsage {
            prompt_tokens: self.prompt,
            completion_tokens: self.completion,
            total_tokens: total,
        })
    }

    fn merge_usage_object(&mut self, obj: &serde_json::Value) -> bool {
        let prompt = pick_u64(
            obj,
            &["prompt_tokens", "input_tokens", "promptTokenCount"],
        );
        let completion = pick_u64(
            obj,
            &["completion_tokens", "output_tokens", "candidatesTokenCount"],
        );
        let total = pick_u64(obj, &["total_tokens", "totalTokenCount"]);
        if prompt.is_none() && completion.is_none() && total.is_none() {
            return false;
        }
        if let Some(p) = prompt {
            self.prompt = Some(p);
        }
        if let Some(c) = completion {
            self.completion = Some(c);
        }
        // Clear any stale total when an incremental event (such as Anthropic
        // `message_delta`) updates output tokens without naming total tokens.
        self.explicit_total = total;
        true
    }

    fn merge_json_value(&mut self, root: &serde_json::Value) -> bool {
        let mut changed = false;
        if let Some(usage) = root.get("usage") {
            changed |= self.merge_usage_object(usage);
        }
        if let Some(usage) =
            root.get("message").and_then(|msg| msg.get("usage"))
        {
            changed |= self.merge_usage_object(usage);
        }
        if let Some(usage) =
            root.get("response").and_then(|resp| resp.get("usage"))
        {
            changed |= self.merge_usage_object(usage);
        }
        if let Some(usage) = root.get("usageMetadata") {
            changed |= self.merge_usage_object(usage);
        }
        changed
    }
}

fn pick_u64(obj: &serde_json::Value, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(|v| v.as_u64()))
}

struct ResponseTokenScanner {
    kind: ScannerKind,
    acc: UsageAccumulator,
    buf: Vec<u8>,
    sse_data_bytes: u64,
    line_overflow: bool,
    body_overflow: bool,
}

impl ResponseTokenScanner {
    fn new(kind: ScannerKind) -> Self {
        Self {
            kind,
            acc: UsageAccumulator::default(),
            buf: Vec::new(),
            sse_data_bytes: 0,
            line_overflow: false,
            body_overflow: false,
        }
    }

    fn feed(&mut self, chunk: Option<&[u8]>, end_of_stream: bool) -> bool {
        match self.kind {
            ScannerKind::Sse => self.feed_sse(chunk, end_of_stream),
            ScannerKind::Json => self.feed_json(chunk, end_of_stream),
        }
    }

    fn feed_sse(&mut self, chunk: Option<&[u8]>, end_of_stream: bool) -> bool {
        let mut changed = false;
        if let Some(bytes) = chunk {
            let mut rest = bytes;
            while let Some(nl) = rest.iter().position(|b| *b == b'\n') {
                let segment = &rest[..nl];
                rest = &rest[nl + 1..];
                if self.line_overflow {
                    self.line_overflow = false;
                    self.buf.clear();
                    continue;
                }
                if self.buf.is_empty() {
                    changed |= self.process_sse_line(segment);
                } else if self.buf.len() + segment.len() <= MAX_SSE_LINE_LEN {
                    self.buf.extend_from_slice(segment);
                    let line = std::mem::take(&mut self.buf);
                    changed |= self.process_sse_line(&line);
                } else {
                    self.buf.clear();
                }
            }
            if !rest.is_empty() && !self.line_overflow {
                if self.buf.len() + rest.len() <= MAX_SSE_LINE_LEN {
                    self.buf.extend_from_slice(rest);
                } else {
                    self.buf.clear();
                    self.line_overflow = true;
                }
            }
        }
        if end_of_stream && !self.buf.is_empty() && !self.line_overflow {
            let line = std::mem::take(&mut self.buf);
            changed |= self.process_sse_line(&line);
        }
        changed
    }

    fn process_sse_line(&mut self, raw: &[u8]) -> bool {
        let trimmed = trim_ascii_whitespace(raw);
        let Some(after_prefix) = trimmed.strip_prefix(b"data:") else {
            return false;
        };
        let payload = trim_ascii_whitespace(after_prefix);
        if payload.is_empty() || payload == b"[DONE]" {
            return false;
        }
        self.sse_data_bytes =
            self.sse_data_bytes.saturating_add(payload.len() as u64);
        // Skip serde_json parsing for the 99% of delta chunks that only carry tokens.
        if !contains_bytes(payload, b"usage") {
            return false;
        }
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(payload)
        else {
            return false;
        };
        self.acc.merge_json_value(&value)
    }

    fn feed_json(&mut self, chunk: Option<&[u8]>, end_of_stream: bool) -> bool {
        if let Some(bytes) = chunk {
            if !self.body_overflow
                && self.buf.len() + bytes.len() <= MAX_JSON_BODY_LEN
            {
                self.buf.extend_from_slice(bytes);
            } else {
                self.body_overflow = true;
                append_tail(&mut self.buf, bytes, JSON_TAIL_WINDOW);
            }
        }
        if !end_of_stream || self.buf.is_empty() {
            return false;
        }
        let buf = std::mem::take(&mut self.buf);
        if !self.body_overflow {
            return serde_json::from_slice::<serde_json::Value>(&buf)
                .is_ok_and(|value| self.acc.merge_json_value(&value));
        }
        let mut changed = false;
        for needle in [b"\"usageMetadata\"".as_slice(), b"\"usage\"".as_slice()]
        {
            if let Some(obj_bytes) = find_last_json_object_after(&buf, needle)
                && let Ok(val) =
                    serde_json::from_slice::<serde_json::Value>(obj_bytes)
            {
                changed |= self.acc.merge_usage_object(&val);
            }
        }
        changed
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some(first) = bytes.first()
        && first.is_ascii_whitespace()
    {
        bytes = &bytes[1..];
    }
    while let Some(last) = bytes.last()
        && last.is_ascii_whitespace()
    {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn append_tail(buf: &mut Vec<u8>, incoming: &[u8], cap: usize) {
    if incoming.len() >= cap {
        buf.clear();
        buf.extend_from_slice(&incoming[incoming.len() - cap..]);
        return;
    }
    let total = buf.len() + incoming.len();
    if total > cap {
        let drop_len = total - cap;
        buf.drain(..drop_len);
    }
    buf.extend_from_slice(incoming);
}

fn find_last_json_object_after<'a>(
    buf: &'a [u8],
    needle: &[u8],
) -> Option<&'a [u8]> {
    let pos = buf.windows(needle.len()).rposition(|w| w == needle)?;
    let rest = &buf[pos + needle.len()..];
    let colon = rest.iter().position(|b| *b == b':')?;
    let after_colon = &rest[colon + 1..];
    let open = after_colon.iter().position(|b| *b == b'{')?;
    let slice = &after_colon[open..];
    let end = balanced_brace_end(slice)?;
    Some(&slice[..=end])
}

fn balanced_brace_end(slice: &[u8]) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (idx, &b) in slice.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(idx);
                }
            },
            _ => {},
        }
    }
    None
}

fn scanner_kind_for(resp: &ResponseHeader) -> Option<ScannerKind> {
    if !resp.status.is_success() {
        return None;
    }
    if let Some(enc) = resp
        .headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        && !enc.eq_ignore_ascii_case("identity")
    {
        return None;
    }
    let ct = resp.headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime == "text/event-stream" {
        Some(ScannerKind::Sse)
    } else if mime == "application/json" || mime.ends_with("+json") {
        Some(ScannerKind::Json)
    } else {
        None
    }
}

fn scale_weighted_tokens(
    usage: LlmTokenUsage,
    prompt_weight: f64,
    completion_weight: f64,
) -> u64 {
    let default_weights = (prompt_weight - 1.0).abs() < f64::EPSILON
        && (completion_weight - 1.0).abs() < f64::EPSILON;
    if default_weights {
        return usage.total_tokens.unwrap_or_else(|| {
            usage
                .prompt_tokens
                .unwrap_or(0)
                .saturating_add(usage.completion_tokens.unwrap_or(0))
        });
    }
    if usage.prompt_tokens.is_none() && usage.completion_tokens.is_none() {
        return usage.total_tokens.unwrap_or(0);
    }
    let prompt = usage.prompt_tokens.unwrap_or(0) as f64;
    let completion = usage.completion_tokens.unwrap_or(0) as f64;
    let total = prompt * prompt_weight + completion * completion_weight;
    if !total.is_finite() || total <= 0.0 {
        return 0;
    }
    total.round().min(u64::MAX as f64) as u64
}

struct TokenQuotaState {
    rate: Arc<ExactRate>,
    key: String,
    max: u64,
    dry_run: bool,
    fallback_chars_per_token: u64,
    prompt_weight: f64,
    completion_weight: f64,
    scanner: Option<ResponseTokenScanner>,
    usage: LlmTokenUsage,
    debited: bool,
}

impl TokenQuotaState {
    fn resolve_debit_tokens(&self) -> u64 {
        let has_explicit = self.usage.prompt_tokens.is_some()
            || self.usage.completion_tokens.is_some()
            || self.usage.total_tokens.is_some();
        let effective = if has_explicit {
            self.usage
        } else {
            let sse_bytes =
                self.scanner.as_ref().map_or(0, |s| s.sse_data_bytes);
            if self.fallback_chars_per_token == 0 || sse_bytes == 0 {
                return 0;
            }
            let estimated = sse_bytes.div_ceil(self.fallback_chars_per_token);
            LlmTokenUsage {
                prompt_tokens: None,
                completion_tokens: Some(estimated),
                total_tokens: Some(estimated),
            }
        };
        scale_weighted_tokens(
            effective,
            self.prompt_weight,
            self.completion_weight,
        )
    }

    fn debit_once(&mut self) {
        if self.debited || self.dry_run || self.max == 0 || self.key.is_empty()
        {
            return;
        }
        let tokens = self.resolve_debit_tokens();
        if tokens > 0 {
            self.rate.add_tokens(&self.key, tokens);
            self.debited = true;
        }
    }
}

impl Drop for TokenQuotaState {
    fn drop(&mut self) {
        self.debit_once();
    }
}

fn quota_headers(quota: &RateLimitQuota) -> Vec<HttpHeader> {
    let mut headers = vec![
        (X_RATELIMIT_LIMIT.clone(), HeaderValue::from(quota.limit)),
        (
            X_RATELIMIT_REMAINING.clone(),
            HeaderValue::from(quota.remaining),
        ),
    ];
    if let Some(reset) = quota.reset {
        headers.push((X_RATELIMIT_RESET.clone(), HeaderValue::from(reset)));
    }
    headers
}

/// Sliding-window LLM token quota enforcement and telemetry plugin.
pub struct TokenQuota {
    tag: QuotaTag,
    key: String,
    max: u64,
    rate: Arc<ExactRate>,
    plugin_step: PluginStep,
    hash_value: String,
    state_key: String,
    retry_after: Option<HttpHeader>,
    headers: bool,
    status: StatusCode,
    message: Option<Bytes>,
    reject_missing_key: bool,
    dry_run: DryRun,
    ensure_stream_usage: bool,
    fallback_chars_per_token: u64,
    prompt_weight: f64,
    completion_weight: f64,
    plain_types: Vec<String>,
}

fn invalid_error(message: impl Into<String>) -> Error {
    Error::Invalid {
        category: PluginCategory::TokenQuota.to_string(),
        message: message.into(),
    }
}

fn parse_quota_tag(value: &PluginConf) -> Result<(QuotaTag, String)> {
    let tag = match get_str_conf(value, "tag").as_str() {
        "" | "ip" => QuotaTag::Ip,
        "header" => QuotaTag::RequestHeader,
        "cookie" => QuotaTag::Cookie,
        "query" => QuotaTag::Query,
        other => {
            return Err(invalid_error(format!(
                "Invalid tag({other}), expect ip, header, cookie or query"
            )));
        },
    };
    let key = get_str_conf(value, "key");
    let named = matches!(
        tag,
        QuotaTag::RequestHeader | QuotaTag::Cookie | QuotaTag::Query
    );
    if named && key.is_empty() {
        return Err(invalid_error(
            "key is required for a header, cookie or query tag",
        ));
    }
    Ok((tag, key))
}

fn parse_quota_status(value: &PluginConf) -> Result<StatusCode> {
    if !value.contains_key("status") {
        return Ok(StatusCode::TOO_MANY_REQUESTS);
    }
    u16::try_from(get_int_conf(value, "status"))
        .ok()
        .filter(|status| (400..600).contains(status))
        .and_then(|status| StatusCode::from_u16(status).ok())
        .ok_or_else(|| invalid_error("status must be between 400 and 599"))
}

fn parse_fallback_chars_per_token(value: &PluginConf) -> Result<u64> {
    if !value.contains_key("fallback_chars_per_token") {
        return Ok(0);
    }
    let configured = get_int_conf(value, "fallback_chars_per_token");
    if configured < 0 {
        return Err(invalid_error(
            "fallback_chars_per_token must not be negative",
        ));
    }
    Ok(configured as u64)
}

fn parse_weight(value: &PluginConf, key: &str) -> Result<f64> {
    let weight = get_float_conf_or_default(value, key, 1.0);
    if !weight.is_finite() || weight < 0.0 {
        return Err(invalid_error(format!(
            "{key} must be a non-negative finite number"
        )));
    }
    Ok(weight)
}

fn inject_stream_usage_json(body: &[u8]) -> Option<Bytes> {
    let mut value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let obj = value.as_object_mut()?;
    if obj.get("stream").and_then(serde_json::Value::as_bool) != Some(true) {
        return None;
    }
    let insert_new = match obj.get_mut("stream_options") {
        Some(serde_json::Value::Object(opts)) => {
            if opts
                .get("include_usage")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
            {
                return None;
            }
            opts.insert(
                "include_usage".to_string(),
                serde_json::Value::Bool(true),
            );
            false
        },
        None | Some(serde_json::Value::Null) => true,
        Some(_) => return None,
    };
    if insert_new {
        obj.insert(
            "stream_options".to_string(),
            serde_json::json!({ "include_usage": true }),
        );
    }
    serde_json::to_vec(&value).ok().map(Bytes::from)
}

impl TokenQuota {
    /// Creates a new `TokenQuota` plugin instance staging any `Cluster Quota Sync`
    /// registration inside `ctx` for post-validation commit.
    pub fn new_with_ctx(
        value: &PluginConf,
        ctx: &crate::PluginBuildCtx,
    ) -> Result<Self> {
        debug!(
            params = pingap_config::masked_toml(value),
            "new token quota plugin"
        );
        let hash_value = get_hash_key(value);
        let category = PluginCategory::TokenQuota.to_string();
        let step = get_step_conf_in(
            value,
            &category,
            PluginStep::Request,
            &[PluginStep::Request, PluginStep::ProxyUpstream],
        )?;
        let (tag, key) = parse_quota_tag(value)?;
        if !value.contains_key("max") {
            return Err(invalid_error("max is required"));
        }
        let max = get_int_conf(value, "max");
        if max < 0 {
            return Err(invalid_error("max must not be negative"));
        }
        let max = max as u64;

        let max_keys = if value.contains_key("max_keys") {
            let configured = get_int_conf(value, "max_keys");
            if configured < 1 {
                return Err(invalid_error("max_keys must be at least 1"));
            }
            configured as usize
        } else {
            DEFAULT_EXACT_MAX_KEYS
        };

        let interval_str = get_str_conf(value, "interval");
        let interval = if interval_str.is_empty() {
            Duration::from_secs(60)
        } else {
            parse_duration(&interval_str)
                .map_err(|e| invalid_error(e.to_string()))?
        };
        if interval < Duration::from_millis(1) {
            return Err(invalid_error("interval must be at least 1ms"));
        }

        let (cluster_sync, sync_interval) =
            crate::parse_cluster_sync(value, &category, true, "")?;
        let rate = ctx.stage_cluster_exact_rate(
            &category,
            &hash_value,
            max_keys,
            interval,
            cluster_sync && max > 0,
            sync_interval,
        );

        let headers = get_bool_conf(value, "headers");
        let status = parse_quota_status(value)?;
        let message = get_str_conf(value, "message");
        let message = (!message.is_empty()).then(|| Bytes::from(message));
        let reject_missing_key =
            match get_str_conf(value, "missing_key").as_str() {
                "" | "pass" => false,
                "reject" => true,
                other => {
                    return Err(invalid_error(format!(
                        "Invalid missing_key({other}), expect pass or reject"
                    )));
                },
            };
        let dry_run = DryRun::new(value);
        let ensure_stream_usage = get_bool_conf(value, "ensure_stream_usage");
        let fallback_chars_per_token = parse_fallback_chars_per_token(value)?;
        let prompt_weight = parse_weight(value, "prompt_weight")?;
        let completion_weight = parse_weight(value, "completion_weight")?;
        let retry_after =
            Some((RETRY_AFTER, HeaderValue::from(interval.as_secs().max(1))));

        Ok(Self {
            tag,
            key,
            max,
            rate,
            plugin_step: step,
            hash_value,
            state_key: new_body_handler_id("token_quota:"),
            retry_after,
            headers,
            status,
            message,
            reject_missing_key,
            dry_run,
            ensure_stream_usage,
            fallback_chars_per_token,
            prompt_weight,
            completion_weight,
            plain_types: vec![
                "application/json".to_string(),
                "text/event-stream".to_string(),
            ],
        })
    }
}

impl TryFrom<&PluginConf> for TokenQuota {
    type Error = Error;
    fn try_from(value: &PluginConf) -> Result<Self> {
        Self::new(value)
    }
}

/// Reports configuration keys ignored by `token_quota`.
pub(crate) fn unread_keys(value: &PluginConf) -> Vec<String> {
    let mut found = vec![];
    let tag = get_str_conf(value, "tag");
    if matches!(tag.as_str(), "" | "ip")
        && !get_str_conf(value, "key").is_empty()
    {
        found.push(
            "key is only read with a header, cookie or query tag, not with tag ip"
                .to_string(),
        );
    }
    if value.contains_key("sync_interval")
        && !get_bool_conf(value, "cluster_sync")
    {
        found.push(
            "sync_interval is only read when cluster_sync = true".to_string(),
        );
    }
    if get_bool_conf(value, "cluster_sync") {
        if get_int_conf(value, "max") == 0 {
            found.push("cluster_sync has no effect when max = 0".to_string());
        } else {
            crate::check_cluster_sync_interval_unread(
                value,
                Duration::from_secs(60),
                &mut found,
            );
        }
    }
    found
}

impl TokenQuota {
    /// Creates a new `TokenQuota` plugin instance.
    pub fn new(params: &PluginConf) -> Result<Self> {
        let ctx = crate::PluginBuildCtx::standalone();
        let plugin = Self::new_with_ctx(params, &ctx)?;
        if !ctx.is_dry_run() {
            ctx.into_effects().commit();
        }
        Ok(plugin)
    }

    fn key_description(&self) -> String {
        match self.tag {
            QuotaTag::Ip => "the client address".to_string(),
            QuotaTag::RequestHeader => format!("the header {}", self.key),
            QuotaTag::Cookie => format!("the cookie {}", self.key),
            QuotaTag::Query => format!("the query parameter {}", self.key),
        }
    }

    fn key_of<'a>(
        &self,
        session: &'a Session,
        ctx: &'a mut Ctx,
    ) -> Cow<'a, str> {
        match self.tag {
            QuotaTag::Ip => {
                Cow::Borrowed(ensure_verified_client_ip(session, ctx))
            },
            QuotaTag::RequestHeader => Cow::Borrowed(
                get_req_header_value(session.req_header(), &self.key)
                    .unwrap_or_default(),
            ),
            QuotaTag::Cookie => Cow::Borrowed(
                get_cookie_value(session.req_header(), &self.key)
                    .unwrap_or_default(),
            ),
            QuotaTag::Query => get_query_value(session.req_header(), &self.key)
                .map(decode_query_value)
                .unwrap_or(Cow::Borrowed("")),
        }
    }

    fn note_quota(&self, ctx: &mut Ctx, used: f64, reset: u64) {
        if self.max == 0 {
            return;
        }
        let refused = used >= self.max as f64;
        if refused && self.dry_run.is_on() {
            return;
        }
        if !self.headers {
            if refused {
                ctx.state.rate_limit = None;
            }
            return;
        }
        let quota = RateLimitQuota {
            limit: self.max,
            remaining: (self.max as f64 - used).max(0.0) as u64,
            reset: (reset > 0).then_some(reset),
        };
        if refused
            || ctx
                .state
                .rate_limit
                .is_none_or(|noted| quota.remaining < noted.remaining)
        {
            ctx.state.rate_limit = Some(quota);
        }
    }

    fn build_exceeded_response(&self, ctx: &Ctx, used: f64) -> HttpResponse {
        let mut headers: Vec<HttpHeader> =
            self.retry_after.iter().cloned().collect();
        if self.headers
            && let Some(quota) = &ctx.state.rate_limit
        {
            headers.extend(quota_headers(quota));
        }
        let body = self.message.clone().unwrap_or_else(|| {
            Error::Exceed {
                category: PluginCategory::TokenQuota.to_string(),
                max: self.max as f64,
                value: used,
            }
            .to_string()
            .into()
        });
        HttpResponse {
            status: self.status,
            headers: (!headers.is_empty()).then_some(headers),
            body,
            ..Default::default()
        }
    }

    async fn maybe_inject_stream_usage(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        if !self.ensure_stream_usage || !crate::is_json_post_request(session) {
            return Ok(());
        }
        let source = if let Some(existing) = ctx.request_body_override() {
            existing.clone()
        } else {
            let Some(buffered) = pingap_core::read_buffered_request_body(
                session,
                pingap_core::MAX_BUFFERED_REQUEST_BODY,
            )
            .await?
            else {
                return Ok(());
            };
            buffered
        };
        if let Some(rewritten) = inject_stream_usage_json(&source) {
            ctx.set_request_body_override(rewritten);
        }
        Ok(())
    }
}

#[async_trait]
impl Plugin for TokenQuota {
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    #[inline]
    fn step(&self) -> PluginStep {
        self.plugin_step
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
        let key = self.key_of(session, ctx).into_owned();
        if key.is_empty() && self.reject_missing_key {
            let response = HttpResponse {
                status: StatusCode::BAD_REQUEST,
                body: format!(
                    "Plugin token_quota, {} is required",
                    self.key_description()
                )
                .into(),
                ..Default::default()
            };
            let result = self.dry_run.refuse(
                "token_quota",
                session,
                ctx,
                response,
                |_| String::new(),
            );
            if result != RequestPluginResult::Continue {
                return Ok(result);
            }
        }
        if !key.is_empty() && self.max > 0 {
            let (used, reset) = self.rate.current_rate(&key);
            self.note_quota(ctx, used, reset);
            if used >= self.max as f64 {
                let response = self.build_exceeded_response(ctx, used);
                let result = self.dry_run.refuse(
                    "token_quota",
                    session,
                    ctx,
                    response,
                    |_| key.clone(),
                );
                if result != RequestPluginResult::Continue {
                    return Ok(result);
                }
            }
        }
        self.maybe_inject_stream_usage(session, ctx).await?;
        ctx.keep_response_body_plain(Some(&self.plain_types));
        ctx.push_upstream_attempt_hook(Box::new(
            StripUpstreamAcceptEncodingHook,
        ));
        ctx.set_plugin_value(
            &self.state_key,
            TokenQuotaState {
                rate: Arc::clone(&self.rate),
                key,
                max: self.max,
                dry_run: self.dry_run.is_on(),
                fallback_chars_per_token: self.fallback_chars_per_token,
                prompt_weight: self.prompt_weight,
                completion_weight: self.completion_weight,
                scanner: None,
                usage: LlmTokenUsage::default(),
                debited: false,
            },
        );
        Ok(RequestPluginResult::Continue)
    }

    #[inline]
    async fn handle_response(
        &self,
        _session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        let mut modified = false;
        if self.headers
            && self.max > 0
            && let Some(quota) = ctx.state.rate_limit
        {
            for (name, value) in quota_headers(&quota) {
                let _ = upstream_response.insert_header(name, value);
            }
            modified = true;
        }
        if let Some(kind) = scanner_kind_for(upstream_response)
            && let Some(state) =
                ctx.get_plugin_value_mut::<TokenQuotaState>(&self.state_key)
        {
            state.scanner = Some(ResponseTokenScanner::new(kind));
        }
        Ok(if modified {
            ResponsePluginResult::Modified
        } else {
            ResponsePluginResult::Unchanged
        })
    }

    #[inline]
    fn handles_plugin_response(&self) -> bool {
        self.headers && self.max > 0
    }

    #[inline]
    fn handles_response_body(&self) -> bool {
        true
    }

    #[inline]
    fn handle_response_body(
        &self,
        _session: &mut Session,
        ctx: &mut Ctx,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> pingora::Result<ResponseBodyPluginResult> {
        let updated = {
            let Some(state) =
                ctx.get_plugin_value_mut::<TokenQuotaState>(&self.state_key)
            else {
                return Ok(ResponseBodyPluginResult::Unchanged);
            };
            let Some(scanner) = state.scanner.as_mut() else {
                return Ok(ResponseBodyPluginResult::Unchanged);
            };
            let chunk = body.as_deref();
            let changed = scanner.feed(chunk, end_of_stream);
            if changed && let Some(usage) = scanner.acc.to_usage() {
                state.usage = usage;
            }
            if end_of_stream {
                state.debit_once();
            }
            changed.then_some(state.usage)
        };
        if let Some(usage) = updated {
            ctx.features.get_or_insert_default().llm_usage = Some(usage);
        }
        Ok(ResponseBodyPluginResult::Unchanged)
    }
}

register_stateful_plugin!("token_quota", TokenQuota);

#[cfg(test)]
mod tests {
    use super::*;
    use pingora::http::ResponseHeader;
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    fn parse_conf(toml_str: &str) -> PluginConf {
        toml::from_str(toml_str).unwrap()
    }

    async fn new_session_with_header(key: &str) -> Session {
        let input = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\n{key}\r\n\r\n"
        );
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        session
    }

    async fn run_json_exchange(
        plugin: &TokenQuota,
        key_header: &str,
        body_chunks: &[&[u8]],
    ) -> (
        RequestPluginResult,
        Option<ResponseHeader>,
        Option<LlmTokenUsage>,
    ) {
        let mut session = new_session_with_header(key_header).await;
        let mut ctx = Ctx::default();
        let req_res = plugin
            .handle_request(plugin.step(), &mut session, &mut ctx)
            .await
            .unwrap();
        if req_res != RequestPluginResult::Continue {
            return (req_res, None, None);
        }
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("content-type", "application/json; charset=utf-8")
            .unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut resp)
            .await
            .unwrap();
        for (i, chunk) in body_chunks.iter().enumerate() {
            let mut opt = Some(Bytes::copy_from_slice(chunk));
            let res = plugin
                .handle_response_body(
                    &mut session,
                    &mut ctx,
                    &mut opt,
                    i + 1 == body_chunks.len(),
                )
                .unwrap();
            assert_eq!(ResponseBodyPluginResult::Unchanged, res);
            assert_eq!(*chunk, opt.as_deref().unwrap());
        }
        let usage = ctx.features.as_ref().and_then(|f| f.llm_usage);
        (req_res, Some(resp), usage)
    }

    #[test]
    fn test_token_quota_config_validation() {
        assert_eq!(
            true,
            TokenQuota::new(&parse_conf(r#"category = "token_quota""#))
                .is_err()
        );
        assert_eq!(
            true,
            TokenQuota::new(&parse_conf(
                r#"category = "token_quota"
tag = "header"
max = 100"#
            ))
            .is_err()
        );
        assert_eq!(
            true,
            TokenQuota::new(&parse_conf(
                r#"category = "token_quota"
max = -5"#
            ))
            .is_err()
        );
        assert_eq!(
            true,
            TokenQuota::new(&parse_conf(
                r#"category = "token_quota"
tag = "ja4"
max = 100"#
            ))
            .is_err()
        );
        assert_eq!(
            vec!["key is only read with a header, cookie or query tag, not with tag ip".to_string()],
            unread_keys(&parse_conf(
                r#"category = "token_quota"
tag = "ip"
key = "unused"
max = 10"#
            ))
        );
    }

    #[tokio::test]
    async fn test_openai_json_and_sse_split_chunks_post_debit() {
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 100
interval = "1m"
headers = true"#,
        ))
        .unwrap();

        // First request: 60 tokens (within budget 100), JSON split into two chunks.
        let (req_res, resp, usage) = run_json_exchange(
            &plugin,
            "x-tenant: acme",
            &[
                br#"{"id":"1","usage":{"prompt_to"#,
                br#"kens":40,"completion_tokens":20,"total_tokens":60}}"#,
            ],
        )
        .await;
        assert_eq!(RequestPluginResult::Continue, req_res);
        assert_eq!(
            Some(LlmTokenUsage {
                prompt_tokens: Some(40),
                completion_tokens: Some(20),
                total_tokens: Some(60),
            }),
            usage
        );
        assert_eq!(
            "100",
            resp.as_ref()
                .unwrap()
                .headers
                .get("x-ratelimit-limit")
                .unwrap()
        );
        assert_eq!(
            "100",
            resp.unwrap().headers.get("x-ratelimit-remaining").unwrap()
        );

        // Second request: remaining is 40 > 0, so pre-flight passes; SSE splits across lines.
        let mut session = new_session_with_header("x-tenant: acme").await;
        let mut ctx = Ctx::default();
        assert_eq!(
            RequestPluginResult::Continue,
            plugin
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap()
        );
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("content-type", "text/event-stream")
            .unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut resp)
            .await
            .unwrap();
        assert_eq!("40", resp.headers.get("x-ratelimit-remaining").unwrap());

        let sse_chunks: &[&[u8]] = &[
            b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
            b"data: {\"us",
            b"age\":{\"prompt_tokens\":10,\"completion_tokens\":35,\"total_tokens\":45}}\n\n",
            b"data: [DONE]\n\n",
        ];
        for (i, c) in sse_chunks.iter().enumerate() {
            let mut opt = Some(Bytes::copy_from_slice(c));
            plugin
                .handle_response_body(
                    &mut session,
                    &mut ctx,
                    &mut opt,
                    i + 1 == sse_chunks.len(),
                )
                .unwrap();
        }
        assert_eq!(
            Some(LlmTokenUsage {
                prompt_tokens: Some(10),
                completion_tokens: Some(35),
                total_tokens: Some(45),
            }),
            ctx.features.as_ref().and_then(|f| f.llm_usage)
        );

        // Third request: 60 + 45 = 105 >= 100 -> rejected immediately with 429 + Retry-After.
        let mut session3 = new_session_with_header("x-tenant: acme").await;
        let mut ctx3 = Ctx::default();
        let res3 = plugin
            .handle_request(PluginStep::Request, &mut session3, &mut ctx3)
            .await
            .unwrap();
        let RequestPluginResult::Respond(r3) = res3 else {
            panic!("expected 429 response, got {res3:?}");
        };
        assert_eq!(StatusCode::TOO_MANY_REQUESTS, r3.status);
        assert_eq!(
            true,
            r3.headers
                .as_ref()
                .unwrap()
                .iter()
                .any(|(n, _)| n == http::header::RETRY_AFTER)
        );
    }

    #[tokio::test]
    async fn test_anthropic_gemini_and_responses_dialects() {
        // Telemetry-only mode (`max = 0`) never gates requests and still parses usage.
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
max = 0"#,
        ))
        .unwrap();

        // Anthropic SSE splits input_tokens (`message_start`) and output_tokens (`message_delta`).
        let mut scanner = ResponseTokenScanner::new(ScannerKind::Sse);
        scanner.feed(
            Some(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\n\n"),
            false,
        );
        scanner.feed(
            Some(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":42}}\n\n"),
            true,
        );
        assert_eq!(
            Some(LlmTokenUsage {
                prompt_tokens: Some(25),
                completion_tokens: Some(42),
                total_tokens: Some(67),
            }),
            scanner.acc.to_usage()
        );

        // OpenAI Responses API JSON.
        let (_, _, responses_usage) = run_json_exchange(
            &plugin,
            "x-tenant: a",
            &[br#"{"response":{"usage":{"input_tokens":18,"output_tokens":9,"total_tokens":27}}}"#],
        )
        .await;
        assert_eq!(
            Some(LlmTokenUsage {
                prompt_tokens: Some(18),
                completion_tokens: Some(9),
                total_tokens: Some(27),
            }),
            responses_usage
        );

        // Google Gemini JSON.
        let (_, _, gemini_usage) = run_json_exchange(
            &plugin,
            "x-tenant: a",
            &[br#"{"candidates":[],"usageMetadata":{"promptTokenCount":14,"candidatesTokenCount":6,"totalTokenCount":20}}"#],
        )
        .await;
        assert_eq!(
            Some(LlmTokenUsage {
                prompt_tokens: Some(14),
                completion_tokens: Some(6),
                total_tokens: Some(20),
            }),
            gemini_usage
        );

        // Large JSON (> 256 KiB) uses bounded tail window without failing or buffering whole body.
        let big_pad = "x".repeat(300 * 1024);
        let tail = br#"","usage":{"prompt_tokens":5,"completion_tokens":7,"total_tokens":12}}"#;
        let (_, _, large_usage) = run_json_exchange(
            &plugin,
            "x-tenant: large",
            &[br#"{"data":""#, big_pad.as_bytes(), tail],
        )
        .await;
        assert_eq!(
            Some(LlmTokenUsage {
                prompt_tokens: Some(5),
                completion_tokens: Some(7),
                total_tokens: Some(12),
            }),
            large_usage
        );
    }

    #[tokio::test]
    async fn test_missing_key_reject_and_drop_debits_aborted_stream() {
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "query"
key = "tenant"
max = 10
missing_key = "reject""#,
        ))
        .unwrap();

        let mut session = new_session_with_header("x-other: 1").await;
        let mut ctx = Ctx::default();
        let res = plugin
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        let RequestPluginResult::Respond(resp) = res else {
            panic!("expected 400 response");
        };
        assert_eq!(StatusCode::BAD_REQUEST, resp.status);

        // Aborted stream (client disconnects after receiving usage chunk, before end_of_stream=true)
        // still debits once when `ctx` is dropped.
        let mock_io = Builder::new()
            .read(b"POST /v1/chat?tenant=drop-test HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        {
            let mut ctx = Ctx::default();
            plugin
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.insert_header("content-type", "text/event-stream")
                .unwrap();
            plugin
                .handle_response(&mut session, &mut ctx, &mut resp)
                .await
                .unwrap();
            let mut chunk = Some(Bytes::from_static(
                b"data: {\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":4,\"total_tokens\":12}}\n\n",
            ));
            plugin
                .handle_response_body(&mut session, &mut ctx, &mut chunk, false)
                .unwrap();
        }
        let (used, reset) = plugin.rate.current_rate("drop-test");
        assert_eq!(12.0, used);
        assert_eq!(true, (60..=120).contains(&reset), "reset={reset}");
    }

    #[test]
    fn test_token_quota_cluster_sync_validation_and_deltas() {
        assert_eq!(
            true,
            TokenQuota::new(&parse_conf(
                r#"category = "token_quota"
max = 100
cluster_sync = true
sync_interval = "50ms""#,
            ))
            .is_err()
        );
        assert_eq!(
            vec![
                "sync_interval is only read when cluster_sync = true"
                    .to_string()
            ],
            unread_keys(&parse_conf(
                r#"category = "token_quota"
max = 100
sync_interval = "2s""#,
            ))
        );
        assert_eq!(
            vec!["cluster_sync has no effect when max = 0".to_string()],
            unread_keys(&parse_conf(
                r#"category = "token_quota"
max = 0
cluster_sync = true"#,
            ))
        );

        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
max = 500
cluster_sync = true
sync_interval = "500ms""#,
        ))
        .unwrap();
        plugin.rate.add_tokens("tenant-sync", 123);
        let deltas = plugin.rate.drain_local_deltas();
        assert_eq!(1, deltas.len());
        assert_eq!(123, deltas[0].delta);

        assert_eq!(
            vec![
                "sync_interval should be shorter than interval when cluster_sync = true, or most remote deltas expire before arriving".to_string()
            ],
            unread_keys(&parse_conf(
                r#"category = "token_quota"
max = 100
cluster_sync = true
interval = "1s"
sync_interval = "1s""#,
            ))
        );
    }

    async fn run_sse_exchange(
        plugin: &TokenQuota,
        key_header: &str,
        chunks: &[&[u8]],
    ) -> (
        RequestPluginResult,
        Option<ResponseHeader>,
        Option<LlmTokenUsage>,
    ) {
        let mut session = new_session_with_header(key_header).await;
        let mut ctx = Ctx::default();
        let req_res = plugin
            .handle_request(plugin.step(), &mut session, &mut ctx)
            .await
            .unwrap();
        if req_res != RequestPluginResult::Continue {
            return (req_res, None, None);
        }
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("content-type", "text/event-stream; charset=utf-8")
            .unwrap();
        plugin
            .handle_response(&mut session, &mut ctx, &mut resp)
            .await
            .unwrap();
        for (i, chunk) in chunks.iter().enumerate() {
            let mut opt = Some(Bytes::copy_from_slice(chunk));
            let res = plugin
                .handle_response_body(
                    &mut session,
                    &mut ctx,
                    &mut opt,
                    i + 1 == chunks.len(),
                )
                .unwrap();
            assert_eq!(ResponseBodyPluginResult::Unchanged, res);
            assert_eq!(*chunk, opt.as_deref().unwrap());
        }
        let usage = ctx.features.as_ref().and_then(|f| f.llm_usage);
        (req_res, Some(resp), usage)
    }

    #[tokio::test]
    async fn test_non_2xx_and_gzip_responses_are_not_scanned_or_debited() {
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 100
interval = "1m""#,
        ))
        .unwrap();

        // 1. Non-2xx (`400`, `429`, `500`) application/json responses with usage JSON
        //    debit 0 tokens and leave `llm_usage == None`.
        for status in [400_u16, 429, 500] {
            let mut session =
                new_session_with_header("x-tenant: err-tenant").await;
            let mut ctx = Ctx::default();
            assert_eq!(
                RequestPluginResult::Continue,
                plugin
                    .handle_request(PluginStep::Request, &mut session, &mut ctx)
                    .await
                    .unwrap()
            );
            let mut resp = ResponseHeader::build(status, None).unwrap();
            resp.insert_header("content-type", "application/json")
                .unwrap();
            plugin
                .handle_response(&mut session, &mut ctx, &mut resp)
                .await
                .unwrap();
            assert!(
                ctx.get_plugin_value::<TokenQuotaState>(&plugin.state_key)
                    .unwrap()
                    .scanner
                    .is_none()
            );
            let mut body = Some(Bytes::from_static(
                br#"{"error":"bad","usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#,
            ));
            plugin
                .handle_response_body(&mut session, &mut ctx, &mut body, true)
                .unwrap();
            assert!(ctx.features.as_ref().and_then(|f| f.llm_usage).is_none());
            drop(ctx);
            assert_eq!((0.0, 0), plugin.rate.current_rate("err-tenant"));
        }

        // 2. `200 OK` carrying `Content-Encoding: gzip` leaves `scanner == None`
        //    and debits 0 tokens without buffering compressed bytes.
        for content_type in ["application/json", "text/event-stream"] {
            let mut session =
                new_session_with_header("x-tenant: gzip-tenant").await;
            let mut ctx = Ctx::default();
            assert_eq!(
                RequestPluginResult::Continue,
                plugin
                    .handle_request(PluginStep::Request, &mut session, &mut ctx)
                    .await
                    .unwrap()
            );
            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.insert_header("content-type", content_type).unwrap();
            resp.insert_header("content-encoding", "gzip").unwrap();
            plugin
                .handle_response(&mut session, &mut ctx, &mut resp)
                .await
                .unwrap();
            assert!(
                ctx.get_plugin_value::<TokenQuotaState>(&plugin.state_key)
                    .unwrap()
                    .scanner
                    .is_none(),
                "{content_type}"
            );
            let mut body = Some(Bytes::from_static(
                b"\x1f\x8b\x08\x00{\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":20,\"total_tokens\":50}}",
            ));
            plugin
                .handle_response_body(&mut session, &mut ctx, &mut body, true)
                .unwrap();
            assert!(ctx.features.as_ref().and_then(|f| f.llm_usage).is_none());
            drop(ctx);
            assert_eq!((0.0, 0), plugin.rate.current_rate("gzip-tenant"));
        }
    }

    #[tokio::test]
    async fn test_anthropic_and_gemini_sse_chunk_splits_and_eof_without_newline()
     {
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 1000
interval = "1m""#,
        ))
        .unwrap();

        // Anthropic SSE split mid-`data:`, mid-`"usage"`, across `\r\n`, and EOF without trailing `\n`.
        let (req_res, _, anth_usage) = run_sse_exchange(
            &plugin,
            "x-tenant: anth-sse",
            &[
                b"event: message_start\r",
                b"\nda",
                b"ta: {\"type\":\"message_start\",\"message\":{\"us",
                b"age\":{\"input_tokens\":30,\"output_tokens\":2}}}\r\n\r\n",
                b"da",
                b"ta: {\"type\":\"message_delta\",\"us",
                b"age\":{\"output_tokens\":55}}",
            ],
        )
        .await;
        assert_eq!(RequestPluginResult::Continue, req_res);
        assert_eq!(
            Some(LlmTokenUsage {
                prompt_tokens: Some(30),
                completion_tokens: Some(55),
                total_tokens: Some(85),
            }),
            anth_usage
        );
        assert_eq!(85.0, plugin.rate.current_rate("anth-sse").0);

        // Google Gemini SSE (`usageMetadata` across multiple events) with splits & no trailing `\n`.
        let (req_res, _, gemini_usage) = run_sse_exchange(
            &plugin,
            "x-tenant: gemini-sse",
            &[
                b"da",
                b"ta: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"he\"}]}}],\"us",
                b"ageMetadata\":{\"promptTokenCount\":14,\"candidatesTokenCount\":3,\"totalTokenCount\":17}}\r",
                b"\n\r\nda",
                b"ta: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"llo\"}]}}],\"us",
                b"ageMetadata\":{\"promptTokenCount\":14,\"candidatesTokenCount\":9,\"totalTokenCount\":23}}",
            ],
        )
        .await;
        assert_eq!(RequestPluginResult::Continue, req_res);
        assert_eq!(
            Some(LlmTokenUsage {
                prompt_tokens: Some(14),
                completion_tokens: Some(9),
                total_tokens: Some(23),
            }),
            gemini_usage
        );
        assert_eq!(23.0, plugin.rate.current_rate("gemini-sse").0);
    }

    #[tokio::test]
    async fn test_anthropic_sse_abort_drop_debits_once_and_complete_never_doubles()
     {
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 1000
interval = "1m""#,
        ))
        .unwrap();

        // 1. Aborted partial Anthropic SSE (`end_of_stream = false`, then Drop) debits partial total once.
        let mut session_abort =
            new_session_with_header("x-tenant: anth-abort").await;
        {
            let mut ctx = Ctx::default();
            plugin
                .handle_request(
                    PluginStep::Request,
                    &mut session_abort,
                    &mut ctx,
                )
                .await
                .unwrap();
            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.insert_header("content-type", "text/event-stream")
                .unwrap();
            plugin
                .handle_response(&mut session_abort, &mut ctx, &mut resp)
                .await
                .unwrap();

            let mut c1 = Some(Bytes::from_static(
                b"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\n\n",
            ));
            plugin
                .handle_response_body(
                    &mut session_abort,
                    &mut ctx,
                    &mut c1,
                    false,
                )
                .unwrap();
            let mut c2 = Some(Bytes::from_static(
                b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":15}}\n\n",
            ));
            plugin
                .handle_response_body(
                    &mut session_abort,
                    &mut ctx,
                    &mut c2,
                    false,
                )
                .unwrap();
            assert_eq!(
                Some(LlmTokenUsage {
                    prompt_tokens: Some(25),
                    completion_tokens: Some(15),
                    total_tokens: Some(40),
                }),
                ctx.features.as_ref().and_then(|f| f.llm_usage)
            );
            assert_eq!(0.0, plugin.rate.current_rate("anth-abort").0);
        }
        assert_eq!(40.0, plugin.rate.current_rate("anth-abort").0);

        // 2. Completed SSE (`end_of_stream = true` followed by `drop(ctx)`) debits exactly once.
        let mut session_done =
            new_session_with_header("x-tenant: anth-done").await;
        let mut ctx_done = Ctx::default();
        plugin
            .handle_request(
                PluginStep::Request,
                &mut session_done,
                &mut ctx_done,
            )
            .await
            .unwrap();
        let mut resp_done = ResponseHeader::build(200, None).unwrap();
        resp_done
            .insert_header("content-type", "text/event-stream")
            .unwrap();
        plugin
            .handle_response(&mut session_done, &mut ctx_done, &mut resp_done)
            .await
            .unwrap();

        let chunks: &[(&[u8], bool)] = &[
            (
                b"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":20,\"output_tokens\":1}}}\n\n",
                false,
            ),
            (
                b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":30}}\n\n",
                false,
            ),
            (b"data: [DONE]\n\n", true),
        ];
        for (raw, eos) in chunks {
            let mut chunk = Some(Bytes::copy_from_slice(raw));
            plugin
                .handle_response_body(
                    &mut session_done,
                    &mut ctx_done,
                    &mut chunk,
                    *eos,
                )
                .unwrap();
        }
        assert_eq!(50.0, plugin.rate.current_rate("anth-done").0);
        drop(ctx_done);
        assert_eq!(50.0, plugin.rate.current_rate("anth-done").0);
    }

    #[tokio::test]
    async fn test_oversized_sse_line_recovers_at_newline() {
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 1000
interval = "1m""#,
        ))
        .unwrap();

        let mut chunk1 = b"data: {\"delta\":\"".to_vec();
        chunk1.resize(chunk1.len() + 40_000, b'a');
        let chunk2 = vec![b'b'; 30_000];
        let mut chunk3 = vec![b'c'; 1_000];
        chunk3.extend_from_slice(
            b"\"}\n\ndata: {\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":9,\"total_tokens\":20}}\n\n",
        );

        let (req_res, _, usage) = run_sse_exchange(
            &plugin,
            "x-tenant: sse-overflow",
            &[&chunk1, &chunk2, &chunk3],
        )
        .await;
        assert_eq!(RequestPluginResult::Continue, req_res);
        assert_eq!(
            Some(LlmTokenUsage {
                prompt_tokens: Some(11),
                completion_tokens: Some(9),
                total_tokens: Some(20),
            }),
            usage
        );
        assert_eq!(20.0, plugin.rate.current_rate("sse-overflow").0);
    }

    #[tokio::test]
    async fn test_max_zero_telemetry_suppresses_headers_and_never_gates() {
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 0
headers = true"#,
        ))
        .unwrap();

        for _ in 0..3 {
            let (req_res, resp, usage) = run_json_exchange(
                &plugin,
                "x-tenant: zero-max",
                &[br#"{"usage":{"prompt_tokens":300,"completion_tokens":200,"total_tokens":500}}"#],
            )
            .await;
            assert_eq!(RequestPluginResult::Continue, req_res);
            let resp = resp.unwrap();
            assert!(!resp.headers.contains_key("x-ratelimit-limit"));
            assert!(!resp.headers.contains_key("x-ratelimit-remaining"));
            assert!(!resp.headers.contains_key("x-ratelimit-reset"));
            assert_eq!(
                Some(LlmTokenUsage {
                    prompt_tokens: Some(300),
                    completion_tokens: Some(200),
                    total_tokens: Some(500),
                }),
                usage
            );
        }
        assert_eq!((0.0, 0), plugin.rate.current_rate("zero-max"));
    }

    #[tokio::test]
    async fn test_dry_run_over_quota_passes_without_refusal_headers_and_records_event()
     {
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 50
interval = "1m"
headers = true
dry_run = true"#,
        ))
        .unwrap();
        let tenant = "dry-run-over-quota-tenant";
        plugin.rate.add_tokens(tenant, 60);

        let mut session =
            new_session_with_header(&format!("x-tenant: {tenant}")).await;
        let mut ctx = Ctx::default();
        let req_res = plugin
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(RequestPluginResult::Continue, req_res);
        assert!(ctx.state.rate_limit.is_none());

        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("content-type", "application/json")
            .unwrap();
        let resp_res = plugin
            .handle_response(&mut session, &mut ctx, &mut resp)
            .await
            .unwrap();
        assert_eq!(ResponsePluginResult::Unchanged, resp_res);
        assert!(!resp.headers.contains_key("x-ratelimit-limit"));
        assert!(!resp.headers.contains_key("x-ratelimit-remaining"));
        assert!(!resp.headers.contains_key("x-ratelimit-reset"));

        let mut body = Some(Bytes::from_static(
            br#"{"usage":{"prompt_tokens":4,"completion_tokens":6,"total_tokens":10}}"#,
        ));
        plugin
            .handle_response_body(&mut session, &mut ctx, &mut body, true)
            .unwrap();
        drop(ctx);
        assert_eq!(60.0, plugin.rate.current_rate(tenant).0);

        let events = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::DryRun),
            pingap_core::MAX_RECENT_EVENTS,
        );
        assert!(events.iter().any(|ev| {
            ev.category.as_deref() == Some("token_quota")
                && ev.status == Some(429)
                && ev.message.contains(tenant)
        }));
    }

    #[tokio::test]
    async fn test_interaction_with_upstream_compression_keeps_llm_bodies_plain()
    {
        use crate::compression::Compression;

        let compression = Compression::new(&parse_conf(
            r#"category = "compression"
mode = "upstream"
gzip_level = 6"#,
        ))
        .unwrap();
        let token_quota = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 1000
interval = "1m""#,
        ))
        .unwrap();

        for (tenant, content_type, payload, expected_usage, expected_total) in [
            (
                "comp-json",
                "application/json; charset=utf-8",
                br#"{"usage":{"prompt_tokens":15,"completion_tokens":10,"total_tokens":25}}"#.as_slice(),
                LlmTokenUsage {
                    prompt_tokens: Some(15),
                    completion_tokens: Some(10),
                    total_tokens: Some(25),
                },
                25.0_f64,
            ),
            (
                "comp-sse",
                "text/event-stream",
                b"data: {\"usage\":{\"prompt_tokens\":20,\"completion_tokens\":30,\"total_tokens\":50}}\n\n".as_slice(),
                LlmTokenUsage {
                    prompt_tokens: Some(20),
                    completion_tokens: Some(30),
                    total_tokens: Some(50),
                },
                50.0_f64,
            ),
        ] {
            let req = format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\nAccept-Encoding: gzip\r\nx-tenant: {tenant}\r\n\r\n"
            );
            let mock_io = Builder::new().read(req.as_bytes()).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();

            compression
                .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
                .await
                .unwrap();
            assert_eq!(
                RequestPluginResult::Continue,
                token_quota
                    .handle_request(PluginStep::Request, &mut session, &mut ctx)
                    .await
                    .unwrap()
            );
            assert!(ctx.response_body_stays_plain(|types| {
                types.iter().any(|prefix| {
                    content_type
                        .to_ascii_lowercase()
                        .starts_with(prefix.as_str())
                })
            }));

            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.insert_header("content-type", content_type).unwrap();
            assert_eq!(
                ResponsePluginResult::Unchanged,
                compression
                    .handle_upstream_response(&mut session, &mut ctx, &mut resp)
                    .unwrap(),
                "{content_type}"
            );
            assert!(
                !resp.headers.contains_key(http::header::CONTENT_ENCODING),
                "{content_type}"
            );

            let mut body = Some(Bytes::copy_from_slice(payload));
            assert_eq!(
                ResponseBodyPluginResult::Unchanged,
                compression
                    .handle_upstream_response_body(
                        &mut session,
                        &mut ctx,
                        &mut body,
                        true
                    )
                    .unwrap(),
                "{content_type}"
            );

            token_quota
                .handle_response(&mut session, &mut ctx, &mut resp)
                .await
                .unwrap();
            token_quota
                .handle_response_body(&mut session, &mut ctx, &mut body, true)
                .unwrap();
            assert_eq!(
                Some(expected_usage),
                ctx.features.as_ref().and_then(|f| f.llm_usage),
                "{content_type}"
            );
            drop(ctx);
            assert_eq!(expected_total, token_quota.rate.current_rate(tenant).0);
        }
    }

    #[tokio::test]
    async fn test_weights_and_fallback_estimation_validation_and_accounting() {
        for bad in [
            "category = \"token_quota\"\nmax = 100\nprompt_weight = -0.1",
            "category = \"token_quota\"\nmax = 100\ncompletion_weight = -1",
            "category = \"token_quota\"\nmax = 100\nprompt_weight = nan",
            "category = \"token_quota\"\nmax = 100\ncompletion_weight = inf",
            "category = \"token_quota\"\nmax = 100\nfallback_chars_per_token = -1",
        ] {
            assert_eq!(
                true,
                TokenQuota::new(&parse_conf(bad)).is_err(),
                "{bad}"
            );
        }
        assert_eq!(
            true,
            crate::get_plugin_factory()
                .create(&parse_conf(
                    "category = \"token_quota\"\nmax = 100\nprompt_weight = \"2.0\"",
                ))
                .is_err()
        );

        // 1. Weighted quota scales debit (`10 * 0.5 + 3 * 4 = 17`) while preserving
        //    raw telemetry counts in `ctx.features.llm_usage`.
        let weighted = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 1000
prompt_weight = 0.5
completion_weight = 4"#,
        ))
        .unwrap();
        let (_, _, usage) = run_json_exchange(
            &weighted,
            "x-tenant: w-tenant",
            &[br#"{"usage":{"prompt_tokens":10,"completion_tokens":3,"total_tokens":13}}"#],
        )
        .await;
        assert_eq!(
            Some(LlmTokenUsage {
                prompt_tokens: Some(10),
                completion_tokens: Some(3),
                total_tokens: Some(13),
            }),
            usage
        );
        assert_eq!(17.0, weighted.rate.current_rate("w-tenant").0);

        // 2. `fallback_chars_per_token > 0`: aborts / ends without `usage` block
        //    estimate completion tokens as `sse_data_bytes.div_ceil(chars_per_token)`,
        //    ignoring `[DONE]` and blank/event lines, scaled by `completion_weight`.
        let fallback_quota = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 1000
fallback_chars_per_token = 4
completion_weight = 2.0"#,
        ))
        .unwrap();

        // Stream drops mid-response (`end_of_stream = false`, 499 abort) with 9 bytes of `data:` payload.
        let mut s_abort = new_session_with_header("x-tenant: fb-abort").await;
        {
            let mut ctx = Ctx::default();
            fallback_quota
                .handle_request(PluginStep::Request, &mut s_abort, &mut ctx)
                .await
                .unwrap();
            let mut resp = ResponseHeader::build(200, None).unwrap();
            resp.insert_header("content-type", "text/event-stream")
                .unwrap();
            fallback_quota
                .handle_response(&mut s_abort, &mut ctx, &mut resp)
                .await
                .unwrap();
            let mut chunk = Some(Bytes::from_static(
                b"event: delta\ndata: 12345\n\ndata:   \n\ndata: abcd\n\ndata: [DONE]\n\n",
            ));
            fallback_quota
                .handle_response_body(&mut s_abort, &mut ctx, &mut chunk, false)
                .unwrap();
            // `llm_usage` stays None because no explicit `usage` block arrived.
            assert_eq!(None, ctx.features.as_ref().and_then(|f| f.llm_usage));
        }
        // `12345` (5) + `abcd` (4) = 9 bytes -> 9.div_ceil(4) = 3 tokens * weight 2.0 = 6.
        assert_eq!(6.0, fallback_quota.rate.current_rate("fb-abort").0);

        // Explicit `usage` takes precedence over fallback estimation even on SSE.
        let (_, _, explicit_usage) = run_sse_exchange(
            &fallback_quota,
            "x-tenant: fb-explicit",
            &[
                b"data: {\"delta\":\"abcdef\"}\n\n",
                b"data: {\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":2,\"total_tokens\":6}}\n\n",
                b"data: [DONE]\n\n",
            ],
        )
        .await;
        assert_eq!(Some(4), explicit_usage.unwrap().prompt_tokens);
        // `4 * 1.0 + 2 * 2.0 = 8`.
        assert_eq!(8.0, fallback_quota.rate.current_rate("fb-explicit").0);
    }

    #[tokio::test]
    async fn test_ensure_stream_usage_injection_and_safety_guards() {
        let make_post = async |headers: &str, body: &[u8]| {
            let mut raw = format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\n{headers}\r\n"
            )
            .into_bytes();
            raw.extend_from_slice(body);
            let mock_io = Builder::new().read(&raw).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            session
        };

        // 1. Default (`ensure_stream_usage` unset): never buffers or overrides.
        let default_plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
max = 100"#,
        ))
        .unwrap();
        let body_stream = br#"{"model":"gpt-4o","stream":true}"#;
        let mut s_def = make_post(
            &format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_stream.len()
            ),
            body_stream,
        )
        .await;
        let mut ctx_def = Ctx::default();
        default_plugin
            .handle_request(PluginStep::Request, &mut s_def, &mut ctx_def)
            .await
            .unwrap();
        assert_eq!(None, ctx_def.request_body_override());
        assert_eq!(false, s_def.as_mut().is_body_done());

        // 2. Opt-in `ensure_stream_usage = true`: injects `stream_options.include_usage`
        //    and merges existing `stream_options` keys cleanly.
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
max = 100
ensure_stream_usage = true"#,
        ))
        .unwrap();

        let body_merge = br#"{"model":"gpt-4o","stream":true,"stream_options":{"foo":"bar"}}"#;
        let mut s_merge = make_post(
            &format!(
                "Content-Type: application/vnd.api+json; charset=utf-8\r\nContent-Length: {}\r\n",
                body_merge.len()
            ),
            body_merge,
        )
        .await;
        let mut ctx_merge = Ctx::default();
        plugin
            .handle_request(PluginStep::Request, &mut s_merge, &mut ctx_merge)
            .await
            .unwrap();
        let overridden = ctx_merge.request_body_override().unwrap();
        let parsed: serde_json::Value =
            serde_json::from_slice(overridden).unwrap();
        assert_eq!(true, parsed["stream"]);
        assert_eq!("bar", parsed["stream_options"]["foo"]);
        assert_eq!(true, parsed["stream_options"]["include_usage"]);

        // 3. Already `include_usage: true` or `stream: false` -> no override set,
        //    while buffered body stays intact in retry buffer.
        let body_already =
            br#"{"stream":true,"stream_options":{"include_usage":true}}"#;
        let mut s_already = make_post(
            &format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_already.len()
            ),
            body_already,
        )
        .await;
        let mut ctx_already = Ctx::default();
        plugin
            .handle_request(
                PluginStep::Request,
                &mut s_already,
                &mut ctx_already,
            )
            .await
            .unwrap();
        assert_eq!(None, ctx_already.request_body_override());
        assert_eq!(
            Some(Bytes::from_static(body_already)),
            s_already.as_ref().get_retry_buffer()
        );

        let body_non_stream = br#"{"model":"gpt-4o","stream":false}"#;
        let mut s_non_stream = make_post(
            &format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_non_stream.len()
            ),
            body_non_stream,
        )
        .await;
        let mut ctx_non_stream = Ctx::default();
        plugin
            .handle_request(
                PluginStep::Request,
                &mut s_non_stream,
                &mut ctx_non_stream,
            )
            .await
            .unwrap();
        assert_eq!(None, ctx_non_stream.request_body_override());

        // 4. Chunked request or > 64 KiB leaves streaming unbuffered.
        let mut s_chunked = make_post(
            "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n",
            b"1f\r\n{\"model\":\"m\",\"stream\":true}\r\n0\r\n\r\n",
        )
        .await;
        let mut ctx_chunked = Ctx::default();
        plugin
            .handle_request(
                PluginStep::Request,
                &mut s_chunked,
                &mut ctx_chunked,
            )
            .await
            .unwrap();
        assert_eq!(None, ctx_chunked.request_body_override());
        assert_eq!(false, s_chunked.as_mut().is_body_done());

        let mut s_big = make_post(
            "Content-Type: application/json\r\nContent-Length: 70000\r\n",
            b"{}",
        )
        .await;
        let mut ctx_big = Ctx::default();
        plugin
            .handle_request(PluginStep::Request, &mut s_big, &mut ctx_big)
            .await
            .unwrap();
        assert_eq!(None, ctx_big.request_body_override());
        assert_eq!(false, s_big.as_mut().is_body_done());
    }

    #[tokio::test]
    async fn test_accept_encoding_strip_stream_options_weights_tags_and_unread()
    {
        // 1. TokenQuota registers UpstreamAttemptHook stripping Accept-Encoding from outbound
        //    upstream requests while keeping the client's Accept-Encoding intact on `session`.
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 100
interval = "1m""#,
        ))
        .unwrap();
        let raw_ae = b"POST /v1/chat/completions HTTP/1.1\r\nHost: ai.example\r\nAccept-Encoding: gzip, br\r\nx-tenant: t-ae\r\n\r\n";
        let mut s_ae =
            Session::new_h1(Box::new(Builder::new().read(raw_ae).build()));
        s_ae.read_request().await.unwrap();
        let mut ctx_ae = Ctx::default();
        plugin
            .handle_request(PluginStep::Request, &mut s_ae, &mut ctx_ae)
            .await
            .unwrap();
        assert_eq!(
            Some("gzip, br"),
            s_ae.req_header()
                .headers
                .get(http::header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok())
        );
        let mut up_req = pingora::http::RequestHeader::build(
            "POST",
            b"/v1/chat/completions",
            None,
        )
        .unwrap();
        up_req
            .insert_header(http::header::ACCEPT_ENCODING, "gzip, br")
            .unwrap();
        ctx_ae.upstream.name = "openai".into();
        ctx_ae.attempt_mut().prepare_request(&mut up_req).unwrap();
        assert_eq!(None, up_req.headers.get(http::header::ACCEPT_ENCODING));

        // 2. inject_stream_usage_json edge cases.
        let injected_null: serde_json::Value = serde_json::from_slice(
            &inject_stream_usage_json(
                br#"{"stream":true,"stream_options":null}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(true, injected_null["stream_options"]["include_usage"]);

        let injected_false: serde_json::Value = serde_json::from_slice(
            &inject_stream_usage_json(
                br#"{"stream":true,"stream_options":{"include_usage":false,"other":1}}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(true, injected_false["stream_options"]["include_usage"]);
        assert_eq!(1, injected_false["stream_options"]["other"]);

        assert_eq!(
            None,
            inject_stream_usage_json(
                br#"{"stream":true,"stream_options":"invalid"}"#
            )
        );
        assert_eq!(None, inject_stream_usage_json(br#"{"stream":"true"}"#));

        // 3. total_tokens-only response under non-default weights & zero weights.
        let weighted = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 1000
prompt_weight = 2.0
completion_weight = 4.0
fallback_chars_per_token = 4"#,
        ))
        .unwrap();
        let (_, _, total_only_usage) = run_json_exchange(
            &weighted,
            "x-tenant: total-only",
            &[br#"{"usage":{"total_tokens":100}}"#],
        )
        .await;
        assert_eq!(Some(100), total_only_usage.unwrap().total_tokens);
        assert_eq!(100.0, weighted.rate.current_rate("total-only").0);

        // Non-SSE JSON without usage never applies SSE fallback_chars_per_token (0 debit).
        let (_, _, no_usage_json) = run_json_exchange(
            &weighted,
            "x-tenant: json-no-usage",
            &[br#"{"choices":[]}"#],
        )
        .await;
        assert_eq!(None, no_usage_json);
        assert_eq!(0.0, weighted.rate.current_rate("json-no-usage").0);

        // Completed SSE without usage estimates from data bytes.
        let (_, _, no_usage_sse) = run_sse_exchange(
            &weighted,
            "x-tenant: sse-eof-fb",
            &[b"data: 12345678\n\n", b"data: [DONE]\n\n"],
        )
        .await;
        assert_eq!(None, no_usage_sse);
        // 8 bytes / 4 = 2 * completion_weight(4.0) = 8.
        assert_eq!(8.0, weighted.rate.current_rate("sse-eof-fb").0);

        // Zero weights produce 0 debit while recording raw telemetry.
        let zero_w = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 100
prompt_weight = 0.0
completion_weight = 0.0"#,
        ))
        .unwrap();
        let (_, _, z_usage) = run_json_exchange(
            &zero_w,
            "x-tenant: z",
            &[br#"{"usage":{"prompt_tokens":10,"completion_tokens":20,"total_tokens":30}}"#],
        )
        .await;
        assert_eq!(Some(30), z_usage.unwrap().total_tokens);
        assert_eq!(0.0, zero_w.rate.current_rate("z").0);

        // 4. tag = "cookie" & tag = "query" (URL-encoded), custom status=402 & message.
        for bad_status in [200, 600] {
            assert_eq!(
                true,
                TokenQuota::new(&parse_conf(&format!(
                    "category = \"token_quota\"\nmax = 10\nstatus = {bad_status}"
                )))
                .is_err()
            );
        }
        let query_quota = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "query"
key = "tenant"
max = 5
status = 402
message = '{"error":"payment_required"}'
headers = false"#,
        ))
        .unwrap();
        query_quota.rate.add_tokens("team a", 5);
        let raw_q =
            b"POST /chat?tenant=team%20a HTTP/1.1\r\nHost: ai.example\r\n\r\n";
        let mut s_q =
            Session::new_h1(Box::new(Builder::new().read(raw_q).build()));
        s_q.read_request().await.unwrap();
        let mut ctx_q = Ctx::default();
        let res_q = query_quota
            .handle_request(PluginStep::Request, &mut s_q, &mut ctx_q)
            .await
            .unwrap();
        assert_eq!(
            true,
            matches!(res_q, RequestPluginResult::Respond(r) if r.status == StatusCode::PAYMENT_REQUIRED && r.body == r#"{"error":"payment_required"}"#)
        );
        assert_eq!(None, ctx_q.state.rate_limit);

        let cookie_quota = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "cookie"
key = "session_tenant"
max = 10"#,
        ))
        .unwrap();
        let raw_c = b"POST /chat HTTP/1.1\r\nHost: ai.example\r\nCookie: session_tenant=ck1\r\n\r\n";
        let mut s_c =
            Session::new_h1(Box::new(Builder::new().read(raw_c).build()));
        s_c.read_request().await.unwrap();
        let mut ctx_c = Ctx::default();
        cookie_quota
            .handle_request(PluginStep::Request, &mut s_c, &mut ctx_c)
            .await
            .unwrap();
        assert_eq!(
            "ck1",
            ctx_c
                .get_plugin_value::<TokenQuotaState>(&cookie_quota.state_key)
                .unwrap()
                .key
        );

        // 5. Canonical schema checks flag unknown keys like input_weight under `--strict`.
        let unknown = pingap_config::PingapTomlConfig::from_toml(
            r#"[plugins.tq]
category = "token_quota"
max = 100
input_weight = 2.0"#,
        )
        .unwrap()
        .unknown_keys();
        assert_eq!(
            vec![r#"plugin(tq): unknown key "input_weight""#.to_string()],
            unknown
        );

        // 6. Failed reload with trailing validation error / wrong type does NOT
        // mutate live bucket `sync_interval`.
        let reg = Arc::new(pingap_core::ClusterQuotaRegistry::new());
        let good = parse_conf(
            r#"category = "token_quota"
max = 100
interval = "1m"
cluster_sync = true
sync_interval = "2s""#,
        );
        let live = crate::get_plugin_factory()
            .create_with_ctx(
                &good,
                crate::PluginBuildCtx::live("tq_live", reg.clone()),
            )
            .unwrap();
        let (rate, _) = reg.stage(
            "token_quota:tq_live",
            Duration::from_secs(2),
            100_000,
            Duration::from_secs(60),
        );
        rate.add_tokens("tenant-1", 5);

        for bad_extra in ["status = 200", "headers = \"yes\""] {
            let bad = parse_conf(&format!(
                r#"category = "token_quota"
max = 100
interval = "1m"
cluster_sync = true
sync_interval = "100ms"
{bad_extra}"#
            ));
            assert_eq!(
                true,
                crate::get_plugin_factory()
                    .create_with_ctx(
                        &bad,
                        crate::PluginBuildCtx::live("tq_live", reg.clone()),
                    )
                    .is_err()
            );
        }

        std::thread::sleep(Duration::from_millis(130));
        let (events, next_wait) = reg.drain_due("node-a", 10);
        assert_eq!(true, events.is_empty());
        assert_eq!(
            true,
            next_wait.is_some_and(|w| w > Duration::from_millis(500))
        );
        drop(live);
    }

    #[test]
    fn test_balanced_brace_end_and_find_last_json_object_after_edge_cases() {
        // 1. Escaped quotes `\"`, escaped backslashes `\\`, and nested `{}`
        //    inside JSON string literals must not confuse brace depth tracking.
        let nested_braces_in_str =
            br#"{"note":"{ignored} {still\"ignored}","n":1}"#;
        assert_eq!(
            Some(nested_braces_in_str.len() - 1),
            balanced_brace_end(nested_braces_in_str)
        );

        // Trailing escaped backslash (`\\`) ends the string normally at `"`.
        let trailing_backslash =
            br#"{"path":"C:\\","nested":{"k":"a\\b"},"n":2}"#;
        assert_eq!(
            Some(trailing_backslash.len() - 1),
            balanced_brace_end(trailing_backslash)
        );

        // Odd (`\\\\\"`) vs even (`\\\\"`) consecutive backslashes before `"`.
        let mixed_escapes =
            br#"{"keep":"x\\\\\"}{","close":"y\\\\","ok":true}"#;
        assert_eq!(
            Some(mixed_escapes.len() - 1),
            balanced_brace_end(mixed_escapes)
        );

        // Trailing garbage after the outer `}` stops at the exact outer `}`.
        let with_trailing = br#"{"a":"\"}\\\""} trailing {"b":1}"#;
        let end = balanced_brace_end(with_trailing).unwrap();
        assert_eq!(br#"{"a":"\"}\\\""}"#, &with_trailing[..=end]);

        // Unbalanced / unclosed / leading-close inputs return `None`.
        for bad in [
            br"".as_slice(),
            br#"}"#.as_slice(),
            br#"{"a":"unclosed}"#.as_slice(),
            br#"{"a":{"b":1}"#.as_slice(),
            br#"{"a":"\"}"#.as_slice(),
        ] {
            assert_eq!(
                None,
                balanced_brace_end(bad),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }

        // 2. `find_last_json_object_after` skips earlier occurrences and
        //    correctly parses `\"`, `\\`, and `{}` inside the trailing object.
        let buf = br#"{"delta":"\"usage\": {\"prompt_tokens\":1}","usage":{"meta":"a\\\"}{b\\\\","prompt_tokens":13,"completion_tokens":7,"total_tokens":20},"done":true}"#;
        let extracted = find_last_json_object_after(buf, b"\"usage\"").unwrap();
        let parsed: serde_json::Value =
            serde_json::from_slice(extracted).unwrap();
        assert_eq!(13, parsed["prompt_tokens"]);
        assert_eq!(7, parsed["completion_tokens"]);
        assert_eq!(20, parsed["total_tokens"]);

        assert_eq!(
            None,
            find_last_json_object_after(br#"{"other":{}}"#, b"\"usage\"")
        );
        assert_eq!(
            None,
            find_last_json_object_after(br#"{"usage" {}}"#, b"\"usage\"")
        );
        assert_eq!(
            None,
            find_last_json_object_after(br#"{"usage": 123}"#, b"\"usage\"")
        );
        assert_eq!(
            None,
            find_last_json_object_after(
                br#"{"usage":{"a":{"b":1}"#,
                b"\"usage\""
            )
        );
    }

    #[tokio::test]
    async fn test_tail_window_fallback_handles_escapes_and_braces_in_strings() {
        let plugin = TokenQuota::new(&parse_conf(
            r#"category = "token_quota"
tag = "header"
key = "x-tenant"
max = 0"#,
        ))
        .unwrap();

        let big_pad = "x".repeat(300 * 1024);
        // Padding includes an earlier decoy `"usage"` mention inside content,
        // and the final `usage` object carries escaped quotes, backslashes,
        // and braces inside a string literal.
        let tail = br#"","usage":"decoy","usage":{"debug":"C:\\dir\\\"{nested}\\\"" ,"prompt_tokens":21,"completion_tokens":34,"total_tokens":55}}"#;
        let (_, _, usage) = run_json_exchange(
            &plugin,
            "x-tenant: tail-escapes",
            &[br#"{"data":""#, big_pad.as_bytes(), tail],
        )
        .await;
        assert_eq!(
            Some(LlmTokenUsage {
                prompt_tokens: Some(21),
                completion_tokens: Some(34),
                total_tokens: Some(55),
            }),
            usage
        );
    }
}
