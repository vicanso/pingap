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
    Error, get_duration_conf, get_hash_key, get_step_conf_in, get_str_conf,
    get_str_slice_conf,
};
use async_trait::async_trait;
use http::{HeaderName, HeaderValue, StatusCode};
use pingap_config::{PluginCategory, PluginConf};
use pingap_core::{
    CredentialPoolHealthSnapshot, CredentialPoolMetricsSource, Ctx, Plugin,
    PluginStep, RequestPluginResult, UpstreamAttemptAction,
    UpstreamAttemptHook, now_ms,
};
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use rand::{RngExt, rng};
use smallvec::SmallVec;
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tracing::{debug, warn};

type Result<T, E = Error> = std::result::Result<T, E>;

const DEFAULT_COOLDOWN: Duration = Duration::from_secs(30);
const DEFAULT_COOLDOWN_STATUSES: [u16; 3] = [429, 401, 403];
const KNOWN_KEYS: [&str; 12] = [
    "category",
    "step",
    "remark",
    "credentials",
    "upstreams",
    "mode",
    "target",
    "header",
    "prefix",
    "query_param",
    "cooldown",
    "cooldown_status_codes",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RotationMode {
    RoundRobin,
    Random,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CredentialTarget {
    Header { name: HeaderName },
    Query { param: String },
}

#[derive(Debug)]
struct CredentialEntry {
    weight: u32,
    cooled_until_ms: AtomicU64,
    header_value: Option<HeaderValue>,
    query_pair: Option<String>,
}

struct PoolState {
    id: String,
    entries: Vec<CredentialEntry>,
    mode: RotationMode,
    target: CredentialTarget,
    upstreams: Vec<String>,
    cooldown_ms: u64,
    cooldown_statuses: Vec<u16>,
    rr_cursor: AtomicUsize,
    last_exhausted_alert_ms: AtomicU64,
}

impl CredentialPoolMetricsSource for PoolState {
    fn snapshot(&self, now: u64) -> CredentialPoolHealthSnapshot {
        self.health_counts(now)
    }
}

/// Weighted upstream API credential rotation plugin with temporary status-driven
/// cooldown and transparent per-attempt retry support (including buffered `POST`).
pub struct CredentialPool {
    plugin_step: PluginStep,
    hash_value: String,
    pool: Arc<PoolState>,
}

impl std::fmt::Debug for CredentialPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialPool")
            .field("step", &self.plugin_step)
            .field("mode", &self.pool.mode)
            .field("target", &self.pool.target)
            .field("upstreams", &self.pool.upstreams)
            .field("entries", &self.pool.entries.len())
            .field("cooldown_ms", &self.pool.cooldown_ms)
            .finish()
    }
}

fn invalid_error(message: impl Into<String>) -> Error {
    Error::Invalid {
        category: PluginCategory::CredentialPool.to_string(),
        message: message.into(),
    }
}

fn parse_credential_spec(raw: &str) -> Result<(String, u32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid_error("credential entry must not be empty"));
    }
    if let Some((head, tail)) =
        trimmed.rsplit_once(|c: char| c.is_ascii_whitespace())
    {
        let tail = tail.trim();
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            let weight =
                tail.parse::<u32>().ok().filter(|w| *w >= 1).ok_or_else(
                    || invalid_error("credential weight must be at least 1"),
                )?;
            let secret = head.trim_end();
            if secret.is_empty() {
                return Err(invalid_error(
                    "credential secret must not be empty",
                ));
            }
            return Ok((secret.to_string(), weight));
        }
    }
    Ok((trimmed.to_string(), 1))
}

fn parse_mode(value: &PluginConf) -> Result<RotationMode> {
    match get_str_conf(value, "mode").as_str() {
        "" | "round_robin" => Ok(RotationMode::RoundRobin),
        "random" => Ok(RotationMode::Random),
        other => Err(invalid_error(format!(
            "Invalid mode({other}), expect round_robin or random"
        ))),
    }
}

fn parse_target_and_header(
    value: &PluginConf,
) -> Result<(CredentialTarget, String)> {
    match get_str_conf(value, "target").as_str() {
        "" | "header" => {
            let raw_header = get_str_conf(value, "header");
            let header_name = if raw_header.is_empty() {
                http::header::AUTHORIZATION
            } else {
                HeaderName::from_bytes(raw_header.trim().as_bytes()).map_err(
                    |e| invalid_error(format!("invalid header: {e}")),
                )?
            };
            let prefix = if value.contains_key("prefix") {
                get_str_conf(value, "prefix")
            } else if header_name == http::header::AUTHORIZATION {
                "Bearer ".to_string()
            } else {
                String::new()
            };
            Ok((CredentialTarget::Header { name: header_name }, prefix))
        },
        "query" => {
            let param = get_str_conf(value, "query_param");
            let param = param.trim().to_string();
            if param.is_empty() {
                return Err(invalid_error(
                    "query_param is required when target = \"query\"",
                ));
            }
            if param.bytes().any(|b| {
                matches!(b, b'&' | b'=' | b'#' | b'?')
                    || b.is_ascii_whitespace()
                    || b.is_ascii_control()
            }) {
                return Err(invalid_error(
                    "query_param contains invalid characters",
                ));
            }
            Ok((CredentialTarget::Query { param }, String::new()))
        },
        other => Err(invalid_error(format!(
            "Invalid target({other}), expect header or query"
        ))),
    }
}

fn parse_cooldown_ms(value: &PluginConf) -> Result<u64> {
    if !value.contains_key("cooldown") {
        return Ok(DEFAULT_COOLDOWN.as_millis() as u64);
    }
    let Some(raw) = value.get("cooldown") else {
        return Ok(DEFAULT_COOLDOWN.as_millis() as u64);
    };
    if let Some(s) = raw.as_str()
        && s.is_empty()
    {
        return Ok(DEFAULT_COOLDOWN.as_millis() as u64);
    }
    let duration = get_duration_conf(value, "cooldown")
        .ok_or_else(|| invalid_error("cooldown must be a valid duration"))?;
    Ok(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
}

fn parse_cooldown_statuses(value: &PluginConf) -> Result<Vec<u16>> {
    if !value.contains_key("cooldown_status_codes") {
        return Ok(DEFAULT_COOLDOWN_STATUSES.to_vec());
    }
    let items = get_str_slice_conf(value, "cooldown_status_codes");
    let mut codes = Vec::new();
    for item in items {
        for token in item
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .filter(|t| !t.is_empty())
        {
            let code = token
                .parse::<u16>()
                .ok()
                .filter(|c| (400..600).contains(c))
                .ok_or_else(|| {
                    invalid_error(format!(
                        "invalid cooldown_status_codes entry ({token}), expect 400..599"
                    ))
                })?;
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
    }
    Ok(codes)
}

fn parse_upstreams(value: &PluginConf) -> Result<Vec<String>> {
    let mut upstreams = Vec::new();
    for raw in get_str_slice_conf(value, "upstreams") {
        let name = raw.trim();
        if name.is_empty() {
            return Err(invalid_error("upstreams entry must not be empty"));
        }
        if !upstreams.iter().any(|existing| existing == name) {
            upstreams.push(name.to_string());
        }
    }
    Ok(upstreams)
}

fn build_entries(
    raw_creds: Vec<String>,
    target: &CredentialTarget,
    prefix: &str,
) -> Result<Vec<CredentialEntry>> {
    if raw_creds.is_empty() {
        return Err(invalid_error("credentials is required"));
    }
    let mut entries = Vec::with_capacity(raw_creds.len());
    for (idx, raw) in raw_creds.iter().enumerate() {
        let (secret, weight) = parse_credential_spec(raw)?;
        let (header_value, query_pair) = match target {
            CredentialTarget::Header { .. } => {
                let full = format!("{prefix}{secret}");
                let val = HeaderValue::from_str(&full).map_err(|_| {
                    invalid_error(format!(
                        "credential {idx} produces an invalid header value"
                    ))
                })?;
                (Some(val), None)
            },
            CredentialTarget::Query { param } => {
                let pair = format!(
                    "{}={}",
                    urlencoding::encode(param),
                    urlencoding::encode(&secret)
                );
                (None, Some(pair))
            },
        };
        entries.push(CredentialEntry {
            weight,
            cooled_until_ms: AtomicU64::new(0),
            header_value,
            query_pair,
        });
    }
    Ok(entries)
}

impl TryFrom<&PluginConf> for CredentialPool {
    type Error = Error;
    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let category = PluginCategory::CredentialPool.to_string();
        let plugin_step = get_step_conf_in(
            value,
            &category,
            PluginStep::Request,
            &[PluginStep::Request, PluginStep::ProxyUpstream],
        )?;
        let mode = parse_mode(value)?;
        let (target, prefix) = parse_target_and_header(value)?;
        let upstreams = parse_upstreams(value)?;
        let cooldown_ms = parse_cooldown_ms(value)?;
        let cooldown_statuses = parse_cooldown_statuses(value)?;
        let raw_creds = get_str_slice_conf(value, "credentials");
        let entries = build_entries(raw_creds, &target, &prefix)?;
        let pool_id = crate::plugin::current_plugin_name()
            .unwrap_or_else(|| format!("{category}:{hash_value}"));
        let pool = Arc::new(PoolState {
            id: pool_id,
            entries,
            mode,
            target,
            upstreams,
            cooldown_ms,
            cooldown_statuses,
            rr_cursor: AtomicUsize::new(0),
            last_exhausted_alert_ms: AtomicU64::new(0),
        });
        if !pingap_cache::is_dry_run()
            && crate::wrong_types_error(&category).is_none()
        {
            pingap_core::register_credential_pool_metrics(
                pool.id.clone(),
                Arc::downgrade(&pool) as Weak<dyn CredentialPoolMetricsSource>,
            );
        }

        Ok(Self {
            plugin_step,
            hash_value,
            pool,
        })
    }
}

/// Reports configuration keys ignored for the current `target`.
pub(crate) fn unread_keys(value: &PluginConf) -> Vec<String> {
    let mut found = vec![];
    match get_str_conf(value, "target").as_str() {
        "query" => {
            if value.contains_key("header") {
                found.push(
                    "header is only read when target = \"header\"".to_string(),
                );
            }
            if value.contains_key("prefix") {
                found.push(
                    "prefix is only read when target = \"header\"".to_string(),
                );
            }
        },
        "" | "header" if value.contains_key("query_param") => {
            found.push(
                "query_param is only read when target = \"query\"".to_string(),
            );
        },
        _ => {},
    }
    let known: HashSet<&str> = KNOWN_KEYS.into_iter().collect();
    let mut unknown: Vec<String> = value
        .keys()
        .filter(|k| !known.contains(k.as_str()))
        .map(|k| format!("unknown key \"{k}\""))
        .collect();
    unknown.sort();
    found.extend(unknown);
    found
}

impl PoolState {
    fn applies_to_upstream(&self, upstream_name: &str) -> bool {
        self.upstreams.is_empty()
            || self
                .upstreams
                .iter()
                .any(|configured| configured == upstream_name)
    }

    fn is_healthy(&self, idx: usize, now: u64) -> bool {
        self.entries[idx].cooled_until_ms.load(Ordering::Relaxed) <= now
    }

    fn health_counts(&self, now: u64) -> CredentialPoolHealthSnapshot {
        let mut healthy = 0u64;
        let mut cooled = 0u64;
        for entry in &self.entries {
            if entry.cooled_until_ms.load(Ordering::Relaxed) <= now {
                healthy += 1;
            } else {
                cooled += 1;
            }
        }
        CredentialPoolHealthSnapshot { healthy, cooled }
    }

    fn maybe_record_exhaustion_alert(
        &self,
        upstream_name: &str,
        status: StatusCode,
        now: u64,
    ) {
        let counts = self.health_counts(now);
        if counts.healthy > 0 {
            return;
        }
        let last = self.last_exhausted_alert_ms.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < self.cooldown_ms {
            return;
        }
        if self
            .last_exhausted_alert_ms
            .compare_exchange(
                last,
                now.max(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }
        warn!(
            pool = %self.id,
            upstream = upstream_name,
            status = status.as_u16(),
            cooled = counts.cooled,
            cooldown_ms = self.cooldown_ms,
            "credential pool exhausted: all credentials are in cooldown"
        );
        pingap_core::record_recent_event(pingap_core::RecentEvent {
            kind: pingap_core::RecentEventKind::Status5xx,
            status: Some(status.as_u16()),
            category: Some(PluginCategory::CredentialPool.to_string()),
            message: format!(
                "credential pool '{}' exhausted for upstream '{}': {} key(s) in cooldown for {}ms (status {})",
                self.id,
                upstream_name,
                counts.cooled,
                self.cooldown_ms,
                status.as_u16(),
            ),
            ..Default::default()
        });
    }

    fn is_cooldown_status(&self, status: u16) -> bool {
        self.cooldown_statuses.contains(&status)
    }

    fn has_healthy_unattempted(&self, attempted: &[usize], now: u64) -> bool {
        (0..self.entries.len())
            .any(|idx| !attempted.contains(&idx) && self.is_healthy(idx, now))
    }

    fn select_weighted(
        &self,
        candidates: &[usize],
        total_weight: u64,
    ) -> usize {
        let slot = match self.mode {
            RotationMode::RoundRobin => {
                (self.rr_cursor.fetch_add(1, Ordering::Relaxed) as u64)
                    % total_weight
            },
            RotationMode::Random => rng().random_range(0..total_weight),
        };
        let mut acc = 0u64;
        for &idx in candidates {
            acc = acc.saturating_add(u64::from(self.entries[idx].weight));
            if slot < acc {
                return idx;
            }
        }
        candidates[0]
    }

    fn select_next(&self, attempted: &[usize], now: u64) -> usize {
        let mut healthy: SmallVec<[usize; 8]> = SmallVec::new();
        let mut total_weight = 0u64;
        for (idx, entry) in self.entries.iter().enumerate() {
            if !attempted.contains(&idx) && self.is_healthy(idx, now) {
                healthy.push(idx);
                total_weight =
                    total_weight.saturating_add(u64::from(entry.weight));
            }
        }
        if total_weight > 0 {
            return self.select_weighted(&healthy, total_weight);
        }
        // No healthy unattempted credential remains; pick an unattempted one
        // first if available, preferring whichever exits cooldown earliest.
        let unattempted = (0..self.entries.len())
            .filter(|idx| !attempted.contains(idx))
            .min_by_key(|&idx| {
                self.entries[idx].cooled_until_ms.load(Ordering::Relaxed)
            });
        unattempted.unwrap_or_else(|| {
            (0..self.entries.len())
                .min_by_key(|&idx| {
                    self.entries[idx].cooled_until_ms.load(Ordering::Relaxed)
                })
                .unwrap_or(0)
        })
    }
}

fn rewrite_query_param(
    header: &mut RequestHeader,
    param: &str,
    encoded_pair: &str,
) -> pingora::Result<()> {
    let mut parts_out: SmallVec<[String; 8]> = SmallVec::new();
    if let Some(existing) = header.uri.query() {
        for pair in existing.split('&').filter(|p| !p.is_empty()) {
            let raw_name = pair.split('=').next().unwrap_or(pair);
            let matches_param = raw_name == param
                || urlencoding::decode(raw_name)
                    .is_ok_and(|decoded| decoded == param);
            if !matches_param {
                parts_out.push(pair.to_string());
            }
        }
    }
    parts_out.push(encoded_pair.to_string());
    let path_and_query =
        format!("{}?{}", header.uri.path(), parts_out.join("&"));
    let mut parts = header.uri.clone().into_parts();
    parts.path_and_query =
        Some(path_and_query.parse().map_err(|_| {
            pingap_core::new_internal_error(500, "invalid uri")
        })?);
    let uri = http::Uri::from_parts(parts)
        .map_err(|_| pingap_core::new_internal_error(500, "invalid uri"))?;
    header.set_uri(uri);
    Ok(())
}

struct CredentialAttemptHook {
    pool: Arc<PoolState>,
    current: Option<usize>,
    attempted: SmallVec<[usize; 4]>,
}

impl UpstreamAttemptHook for CredentialAttemptHook {
    fn prepare_upstream_request(
        &mut self,
        upstream_name: &str,
        upstream_request: &mut RequestHeader,
    ) -> pingora::Result<()> {
        if !self.pool.applies_to_upstream(upstream_name) {
            self.current = None;
            return Ok(());
        }
        let idx = self.pool.select_next(&self.attempted, now_ms());
        self.current = Some(idx);
        if !self.attempted.contains(&idx) {
            self.attempted.push(idx);
        }
        let entry = &self.pool.entries[idx];
        match &self.pool.target {
            CredentialTarget::Header { name } => {
                if let Some(value) = &entry.header_value {
                    let _ = upstream_request
                        .insert_header(name.clone(), value.clone());
                }
            },
            CredentialTarget::Query { param } => {
                if let Some(pair) = &entry.query_pair {
                    rewrite_query_param(upstream_request, param, pair)?;
                }
            },
        }
        Ok(())
    }

    fn on_upstream_status(
        &mut self,
        upstream_name: &str,
        status: StatusCode,
    ) -> UpstreamAttemptAction {
        if !self.pool.applies_to_upstream(upstream_name) {
            self.current = None;
            return UpstreamAttemptAction::None;
        }
        if !self.pool.is_cooldown_status(status.as_u16()) {
            return UpstreamAttemptAction::None;
        }
        let now = now_ms();
        if let Some(idx) = self.current
            && self.pool.cooldown_ms > 0
        {
            let prev = self.pool.entries[idx].cooled_until_ms.swap(
                now.saturating_add(self.pool.cooldown_ms),
                Ordering::Relaxed,
            );
            if prev <= now {
                self.pool.maybe_record_exhaustion_alert(
                    upstream_name,
                    status,
                    now,
                );
            }
        }
        if self.pool.has_healthy_unattempted(&self.attempted, now) {
            UpstreamAttemptAction::RetryWithFreshCredential
        } else {
            UpstreamAttemptAction::None
        }
    }
}

impl CredentialPool {
    /// Creates a new `CredentialPool` plugin instance.
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(
            params = pingap_config::masked_toml(params),
            "new credential pool plugin"
        );
        Self::try_from(params)
    }
}

#[async_trait]
impl Plugin for CredentialPool {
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
        _session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }
        ctx.push_upstream_attempt_hook(Box::new(CredentialAttemptHook {
            pool: Arc::clone(&self.pool),
            current: None,
            attempted: SmallVec::new(),
        }));
        Ok(RequestPluginResult::Continue)
    }
}

register_plugin!("credential_pool", CredentialPool);

#[cfg(test)]
mod tests {
    use super::*;
    use pingora::http::RequestHeader;
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    fn parse_conf(toml_str: &str) -> PluginConf {
        toml::from_str(toml_str).unwrap()
    }

    #[test]
    fn test_credential_pool_config_validation() {
        assert_eq!(
            true,
            CredentialPool::new(&parse_conf(r#"category = "credential_pool""#))
                .is_err()
        );
        assert_eq!(
            true,
            CredentialPool::new(&parse_conf(
                r#"category = "credential_pool"
credentials = ["sk-1 0"]"#
            ))
            .is_err()
        );
        assert_eq!(
            true,
            CredentialPool::new(&parse_conf(
                r#"category = "credential_pool"
target = "query"
credentials = ["sk-1"]"#
            ))
            .is_err()
        );
        assert_eq!(
            true,
            CredentialPool::new(&parse_conf(
                r#"category = "credential_pool"
cooldown_status_codes = ["999"]
credentials = ["sk-1"]"#
            ))
            .is_err()
        );
        assert_eq!(
            true,
            CredentialPool::new(&parse_conf(
                r#"category = "credential_pool"
upstreams = [""]
credentials = ["sk-1"]"#
            ))
            .is_err()
        );
        assert_eq!(
            true,
            CredentialPool::new(&parse_conf(
                r#"category = "credential_pool"
upstreams = ["openai_primary", "   "]
credentials = ["sk-1"]"#
            ))
            .is_err()
        );
        assert_eq!(
            true,
            CredentialPool::new(&parse_conf(
                r#"category = "credential_pool"
upstreams = "   "
credentials = ["sk-1"]"#
            ))
            .is_err()
        );
        let deduped = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
upstreams = [" openai_primary ", "openai_primary", "openai_canary"]
credentials = ["sk-1"]"#,
        ))
        .unwrap();
        assert_eq!(
            vec!["openai_primary".to_string(), "openai_canary".to_string()],
            deduped.pool.upstreams
        );
        let empty_list = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
upstreams = []
credentials = ["sk-1"]"#,
        ))
        .unwrap();
        assert_eq!(true, empty_list.pool.upstreams.is_empty());
        // Secret containing invalid header control byte must not be echoed in the error.
        let err = CredentialPool::new(&parse_conf(
            "category = \"credential_pool\"\ncredentials = [\"sk-bad\\nsecret\"]",
        ))
        .unwrap_err()
        .to_string();
        assert_eq!(false, err.contains("secret"), "{err}");

        assert_eq!(
            vec![
                "query_param is only read when target = \"query\"".to_string()
            ],
            unread_keys(&parse_conf(
                r#"category = "credential_pool"
target = "header"
query_param = "key"
credentials = ["sk-1"]"#
            ))
        );
        assert_eq!(
            vec![
                "header is only read when target = \"header\"".to_string(),
                "prefix is only read when target = \"header\"".to_string(),
            ],
            unread_keys(&parse_conf(
                r#"category = "credential_pool"
target = "query"
header = "Authorization"
prefix = "Bearer "
query_param = "key"
credentials = ["sk-1"]"#
            ))
        );
    }

    #[tokio::test]
    async fn test_weighted_rotation_and_prefixes() {
        let pool = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
credentials = ["sk-primary 3", "sk-secondary 1"]"#,
        ))
        .unwrap();

        let mut picked = Vec::new();
        for _ in 0..8 {
            let input = b"POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\n\r\n";
            let mock_io = Builder::new().read(input).build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            let res = pool
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            assert_eq!(RequestPluginResult::Continue, res);

            let mut upstream_req =
                RequestHeader::build("POST", b"/v1/chat/completions", None)
                    .unwrap();
            let hooks = ctx
                .features
                .as_mut()
                .unwrap()
                .upstream_attempt_hooks
                .as_mut()
                .unwrap();
            hooks[0]
                .prepare_upstream_request("openai", &mut upstream_req)
                .unwrap();
            picked.push(
                upstream_req
                    .headers
                    .get("authorization")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string(),
            );
        }
        let primary_count =
            picked.iter().filter(|v| *v == "Bearer sk-primary").count();
        let secondary_count = picked
            .iter()
            .filter(|v| *v == "Bearer sk-secondary")
            .count();
        assert_eq!(6, primary_count);
        assert_eq!(2, secondary_count);

        // Non-Authorization header defaults to empty prefix; explicit prefix = "" overrides Authorization.
        let anthropic = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
header = "x-api-key"
credentials = ["ant-key-1"]"#,
        ))
        .unwrap();
        let mock_io = Builder::new()
            .read(b"POST /v1/messages HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        anthropic
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        let mut up_req =
            RequestHeader::build("POST", b"/v1/messages", None).unwrap();
        ctx.features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0]
            .prepare_upstream_request("anthropic", &mut up_req)
            .unwrap();
        assert_eq!(
            "ant-key-1",
            up_req.headers.get("x-api-key").unwrap().to_str().unwrap()
        );
    }

    #[tokio::test]
    async fn test_query_injection_cooldown_and_retry_signal() {
        let pool = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
target = "query"
query_param = "key"
cooldown = "30s"
cooldown_status_codes = ["429", "401"]
credentials = ["k1 100", "k2 1"]"#,
        ))
        .unwrap();

        let mock_io = Builder::new()
            .read(b"POST /models/gemini:generateContent?alt=sse&key=stale HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        pool.handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();

        let mut up_req = RequestHeader::build(
            "POST",
            b"/models/gemini:generateContent?alt=sse&key=stale",
            None,
        )
        .unwrap();
        let hook = &mut ctx
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];
        hook.prepare_upstream_request("gemini", &mut up_req)
            .unwrap();
        assert_eq!(
            "/models/gemini:generateContent?alt=sse&key=k1",
            up_req.uri.path_and_query().unwrap().as_str()
        );

        // Attempt 1 hits 429 -> cools k1 down and asks proxy to retry with k2.
        assert_eq!(
            UpstreamAttemptAction::RetryWithFreshCredential,
            hook.on_upstream_status("gemini", StatusCode::TOO_MANY_REQUESTS)
        );
        // Second attempt selects k2 and replaces k1 cleanly.
        let mut retry_req = RequestHeader::build(
            "POST",
            b"/models/gemini:generateContent?alt=sse&key=stale",
            None,
        )
        .unwrap();
        hook.prepare_upstream_request("gemini", &mut retry_req)
            .unwrap();
        assert_eq!(
            "/models/gemini:generateContent?alt=sse&key=k2",
            retry_req.uri.path_and_query().unwrap().as_str()
        );

        // If k2 also returns 401, no healthy unattempted credentials remain -> stop retrying.
        assert_eq!(
            UpstreamAttemptAction::None,
            hook.on_upstream_status("gemini", StatusCode::UNAUTHORIZED)
        );

        // Once cooldown expires, k1 becomes healthy again.
        let past = now_ms().saturating_sub(1);
        pool.pool.entries[0]
            .cooled_until_ms
            .store(past, Ordering::Relaxed);
        assert_eq!(0, pool.pool.select_next(&[], now_ms()));
    }

    #[tokio::test]
    async fn test_all_keys_in_cooldown_picks_earliest_and_stops_retrying() {
        let pool = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
cooldown = "30s"
cooldown_status_codes = ["429"]
credentials = ["k1", "k2", "k3"]"#,
        ))
        .unwrap();

        let now = now_ms();
        pool.pool.entries[0]
            .cooled_until_ms
            .store(now + 50_000, Ordering::Relaxed);
        pool.pool.entries[1]
            .cooled_until_ms
            .store(now + 10_000, Ordering::Relaxed);
        pool.pool.entries[2]
            .cooled_until_ms
            .store(now + 30_000, Ordering::Relaxed);

        assert_eq!(1, pool.pool.select_next(&[], now));

        let mock_io = Builder::new()
            .read(b"POST /v1/chat HTTP/1.1\r\nHost: api.example\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        pool.handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();

        let hook = &mut ctx
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];
        let mut up_req =
            RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        hook.prepare_upstream_request("openai", &mut up_req)
            .unwrap();
        assert_eq!(
            "Bearer k2",
            up_req
                .headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
        );
        assert_eq!(
            UpstreamAttemptAction::None,
            hook.on_upstream_status("openai", StatusCode::TOO_MANY_REQUESTS)
        );
    }

    #[tokio::test]
    async fn test_partial_cooldown_and_403_retry() {
        let pool = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
cooldown = "30s"
credentials = ["k1", "k2", "k3"]"#,
        ))
        .unwrap();

        let now = now_ms();
        pool.pool.entries[0]
            .cooled_until_ms
            .store(now + 30_000, Ordering::Relaxed);

        let mock_io = Builder::new()
            .read(b"POST /v1/chat HTTP/1.1\r\nHost: api.example\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        pool.handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();

        let hook = &mut ctx
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];

        let mut req1 = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        hook.prepare_upstream_request("openai", &mut req1).unwrap();
        assert_eq!(
            "Bearer k2",
            req1.headers.get("authorization").unwrap().to_str().unwrap()
        );
        assert_eq!(
            UpstreamAttemptAction::RetryWithFreshCredential,
            hook.on_upstream_status("openai", StatusCode::FORBIDDEN)
        );
        assert!(
            pool.pool.entries[1].cooled_until_ms.load(Ordering::Relaxed) >= now
        );

        let mut req2 = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        hook.prepare_upstream_request("openai", &mut req2).unwrap();
        assert_eq!(
            "Bearer k3",
            req2.headers.get("authorization").unwrap().to_str().unwrap()
        );
        assert_eq!(
            UpstreamAttemptAction::None,
            hook.on_upstream_status("openai", StatusCode::OK)
        );
        assert_eq!(
            0,
            pool.pool.entries[2].cooled_until_ms.load(Ordering::Relaxed)
        );
    }

    #[tokio::test]
    async fn test_random_mode_weights_cooldown_and_zero_cooldown_retry() {
        // 1. `mode = "random"` selects across weighted keys and skips cooled keys.
        let random_pool = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
mode = "random"
cooldown = "30s"
credentials = ["k1 4", "k2 1"]"#,
        ))
        .unwrap();

        let now = now_ms();
        let mut counts = [0usize; 2];
        for _ in 0..200 {
            let idx = random_pool.pool.select_next(&[], now);
            counts[idx] += 1;
        }
        assert!(counts[0] > 0 && counts[1] > 0, "counts={counts:?}");
        assert!(counts[0] > counts[1], "counts={counts:?}");

        random_pool.pool.entries[0]
            .cooled_until_ms
            .store(now + 30_000, Ordering::Relaxed);
        for _ in 0..20 {
            assert_eq!(1, random_pool.pool.select_next(&[], now));
        }

        // 2. `cooldown = "0s"` does not persist cooldown across requests while
        //    allowing per-request retry to other unattempted keys.
        let zero_cd = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
cooldown = "0s"
credentials = ["k1 100", "k2 1"]"#,
        ))
        .unwrap();

        let start_request = async || {
            let mock_io = Builder::new()
                .read(b"POST /v1/chat HTTP/1.1\r\nHost: api.example\r\n\r\n")
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            zero_cd
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            ctx
        };

        let mut ctx1 = start_request().await;
        let hook1 = &mut ctx1
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];
        let mut r1_a1 =
            RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        hook1
            .prepare_upstream_request("openai", &mut r1_a1)
            .unwrap();
        assert_eq!(
            "Bearer k1",
            r1_a1
                .headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
        );
        assert_eq!(
            UpstreamAttemptAction::RetryWithFreshCredential,
            hook1.on_upstream_status("openai", StatusCode::TOO_MANY_REQUESTS)
        );
        assert_eq!(
            0,
            zero_cd.pool.entries[0]
                .cooled_until_ms
                .load(Ordering::Relaxed)
        );
        let mut r1_a2 =
            RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        hook1
            .prepare_upstream_request("openai", &mut r1_a2)
            .unwrap();
        assert_eq!(
            "Bearer k2",
            r1_a2
                .headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
        );

        let mut ctx2 = start_request().await;
        let hook2 = &mut ctx2
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];
        let mut r2_a1 =
            RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        hook2
            .prepare_upstream_request("openai", &mut r2_a1)
            .unwrap();
        assert_eq!(
            "Bearer k1",
            r2_a1
                .headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_explicit_empty_prefix_and_query_bare_or_encoded_param() {
        // 1. Explicit `prefix = ""` on default `Authorization` sends raw secret without `"Bearer "`.
        let raw_auth = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
prefix = ""
credentials = ["raw-secret-1"]"#,
        ))
        .unwrap();
        let mock_io = Builder::new()
            .read(b"POST /v1/chat HTTP/1.1\r\nHost: api.example\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx::default();
        raw_auth
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        let mut up_req =
            RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        ctx.features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0]
            .prepare_upstream_request("openai", &mut up_req)
            .unwrap();
        assert_eq!(
            "raw-secret-1",
            up_req
                .headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
        );

        // 2. `target = "query"` on bare URI without query string and percent-encoded matching param.
        let query_pool = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
target = "query"
query_param = "key"
credentials = ["k1"]"#,
        ))
        .unwrap();

        for (raw_uri, expected_uri) in [
            (
                b"/v1/models:generateContent".as_slice(),
                "/v1/models:generateContent?key=k1",
            ),
            (
                b"/v1/models:generateContent?alt=sse&%6Bey=stale&x=1"
                    .as_slice(),
                "/v1/models:generateContent?alt=sse&x=1&key=k1",
            ),
        ] {
            let mock_io = Builder::new()
                .read(b"POST /v1/models:generateContent HTTP/1.1\r\nHost: a\r\n\r\n")
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            query_pool
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            let mut req = RequestHeader::build("POST", raw_uri, None).unwrap();
            ctx.features
                .as_mut()
                .unwrap()
                .upstream_attempt_hooks
                .as_mut()
                .unwrap()[0]
                .prepare_upstream_request("gemini", &mut req)
                .unwrap();
            assert_eq!(
                expected_uri,
                req.uri.path_and_query().unwrap().as_str()
            );
        }
    }

    #[tokio::test]
    async fn test_upstreams_scoping_and_failover_isolation() {
        let start_request = async |pool: &CredentialPool| {
            let mock_io = Builder::new()
                .read(b"POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\n\r\n")
                .build();
            let mut session = Session::new_h1(Box::new(mock_io));
            session.read_request().await.unwrap();
            let mut ctx = Ctx::default();
            pool.handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            ctx
        };

        // 1. Unset / empty `upstreams` applies to any upstream (including fallback).
        let unscoped = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
credentials = ["sk-any-1", "sk-any-2"]"#,
        ))
        .unwrap();
        let mut ctx_unscoped = start_request(&unscoped).await;
        let hook_unscoped = &mut ctx_unscoped
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];
        let mut any_req =
            RequestHeader::build("POST", b"/v1/chat/completions", None)
                .unwrap();
        hook_unscoped
            .prepare_upstream_request("openai_fallback", &mut any_req)
            .unwrap();
        assert_eq!(
            "Bearer sk-any-1",
            any_req
                .headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
        );
        assert_eq!(
            UpstreamAttemptAction::RetryWithFreshCredential,
            hook_unscoped.on_upstream_status(
                "openai_fallback",
                StatusCode::TOO_MANY_REQUESTS,
            )
        );
        assert!(
            unscoped.pool.entries[0]
                .cooled_until_ms
                .load(Ordering::Relaxed)
                > 0
        );

        // 2. Scoped `upstreams` injects & cools down for matching upstream and
        //    skips injection/cooldown on fallback/other upstream using the same hook.
        let scoped = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
upstreams = ["openai_primary"]
cooldown = "30s"
credentials = ["sk-primary-1", "sk-primary-2"]"#,
        ))
        .unwrap();
        let mut ctx_scoped = start_request(&scoped).await;
        let hook = &mut ctx_scoped
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];

        // Primary upstream matches -> injects sk-primary-1 and 429 cools it down.
        let mut primary_req =
            RequestHeader::build("POST", b"/v1/chat/completions", None)
                .unwrap();
        hook.prepare_upstream_request("openai_primary", &mut primary_req)
            .unwrap();
        assert_eq!(
            "Bearer sk-primary-1",
            primary_req
                .headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
        );
        assert_eq!(
            UpstreamAttemptAction::RetryWithFreshCredential,
            hook.on_upstream_status(
                "openai_primary",
                StatusCode::TOO_MANY_REQUESTS,
            )
        );
        assert!(
            scoped.pool.entries[0]
                .cooled_until_ms
                .load(Ordering::Relaxed)
                > 0
        );
        assert_eq!(
            0,
            scoped.pool.entries[1]
                .cooled_until_ms
                .load(Ordering::Relaxed)
        );

        // Failover to `openai_fallback` using the same CredentialAttemptHook:
        // must reset `current = None`, skip injection, leave cursor untouched,
        // and skip cooling down sk-primary-2 on 429.
        let cursor_before = scoped.pool.rr_cursor.load(Ordering::Relaxed);
        let mut fallback_req =
            RequestHeader::build("POST", b"/v1/chat/completions", None)
                .unwrap();
        hook.prepare_upstream_request("openai_fallback", &mut fallback_req)
            .unwrap();
        assert_eq!(None, fallback_req.headers.get("authorization"));
        assert_eq!(
            cursor_before,
            scoped.pool.rr_cursor.load(Ordering::Relaxed)
        );
        assert_eq!(
            UpstreamAttemptAction::None,
            hook.on_upstream_status(
                "openai_fallback",
                StatusCode::TOO_MANY_REQUESTS,
            )
        );
        assert_eq!(
            0,
            scoped.pool.entries[1]
                .cooled_until_ms
                .load(Ordering::Relaxed)
        );

        // Direct `on_upstream_status` mismatch after primary `prepare` must reset
        // `self.current` and NOT cool down the previously selected primary key.
        let scoped_direct = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
upstreams = ["openai_primary"]
cooldown = "30s"
credentials = ["sk-primary-1", "sk-primary-2"]"#,
        ))
        .unwrap();
        let mut ctx_direct = start_request(&scoped_direct).await;
        let hook_direct = &mut ctx_direct
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];
        let mut req_p1 =
            RequestHeader::build("POST", b"/v1/chat/completions", None)
                .unwrap();
        hook_direct
            .prepare_upstream_request("openai_primary", &mut req_p1)
            .unwrap();
        assert_eq!(
            "Bearer sk-primary-1",
            req_p1
                .headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
        );
        assert_eq!(
            UpstreamAttemptAction::None,
            hook_direct
                .on_upstream_status("openai_canary", StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            0,
            scoped_direct.pool.entries[0]
                .cooled_until_ms
                .load(Ordering::Relaxed)
        );
        // Subsequent status for primary after mismatch must NOT cool down
        // `sk-primary-1` because `self.current` was reset to `None`.
        assert_eq!(
            UpstreamAttemptAction::RetryWithFreshCredential,
            hook_direct
                .on_upstream_status("openai_primary", StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            0,
            scoped_direct.pool.entries[0]
                .cooled_until_ms
                .load(Ordering::Relaxed)
        );

        // 3. Query-target pool scoped to `gemini_primary` skips `gemini_fallback`.
        let scoped_query = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
upstreams = ["gemini_primary"]
target = "query"
query_param = "key"
credentials = ["gem-1"]"#,
        ))
        .unwrap();
        let mut ctx_query = start_request(&scoped_query).await;
        let hook_query = &mut ctx_query
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];
        let mut q_fallback = RequestHeader::build(
            "POST",
            b"/models/gemini:generateContent?alt=sse",
            None,
        )
        .unwrap();
        hook_query
            .prepare_upstream_request("gemini_fallback", &mut q_fallback)
            .unwrap();
        assert_eq!(
            "/models/gemini:generateContent?alt=sse",
            q_fallback.uri.path_and_query().unwrap().as_str()
        );

        // 4. Two scoped pools on one request only touch their own upstream.
        let pool_a = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
upstreams = ["primary"]
credentials = ["key-a"]"#,
        ))
        .unwrap();
        let pool_b = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
upstreams = ["fallback"]
header = "x-api-key"
credentials = ["key-b"]"#,
        ))
        .unwrap();
        let mock_io = Builder::new()
            .read(b"POST /v1/chat/completions HTTP/1.1\r\nHost: api.example\r\n\r\n")
            .build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx_multi = Ctx::default();
        pool_a
            .handle_request(PluginStep::Request, &mut session, &mut ctx_multi)
            .await
            .unwrap();
        pool_b
            .handle_request(PluginStep::Request, &mut session, &mut ctx_multi)
            .await
            .unwrap();
        let hooks = ctx_multi
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap();
        let mut req_fb =
            RequestHeader::build("POST", b"/v1/chat/completions", None)
                .unwrap();
        for hook in hooks.iter_mut() {
            hook.prepare_upstream_request("fallback", &mut req_fb)
                .unwrap();
        }
        assert_eq!(None, req_fb.headers.get("authorization"));
        assert_eq!(
            "key-b",
            req_fb.headers.get("x-api-key").unwrap().to_str().unwrap()
        );
    }

    #[tokio::test]
    async fn test_pool_health_snapshots_and_throttled_exhaustion_event() {
        let pool_name = format!("exhaustion_pool_test_{}", std::process::id());
        let conf = parse_conf(
            r#"category = "credential_pool"
cooldown = "30s"
credentials = ["sk-ex-1", "sk-ex-2"]"#,
        );
        let plugin = crate::get_plugin_factory()
            .create_named(&pool_name, &conf)
            .unwrap();

        let snap_initial = pingap_core::credential_pool_health_snapshots()
            .into_iter()
            .find(|(id, _)| id == &pool_name)
            .map(|(_, s)| s);
        assert_eq!(
            Some(CredentialPoolHealthSnapshot {
                healthy: 2,
                cooled: 0,
            }),
            snap_initial
        );

        let before_events = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::Status5xx),
            pingap_core::MAX_RECENT_EVENTS,
        )
        .into_iter()
        .filter(|ev| ev.message.contains(&pool_name))
        .count();

        // Request 1: key 1 hits 429 -> healthy = 1 -> NO exhaustion event;
        // retry uses key 2 and hits 429 -> healthy drops to 0 -> ONE event.
        let s1 = Builder::new()
            .read(b"POST /v1/chat HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut sess1 = Session::new_h1(Box::new(s1));
        sess1.read_request().await.unwrap();
        let mut ctx1 = Ctx::default();
        plugin
            .handle_request(PluginStep::Request, &mut sess1, &mut ctx1)
            .await
            .unwrap();
        let hook1 = &mut ctx1
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];

        let mut req1 = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        hook1.prepare_upstream_request("openai", &mut req1).unwrap();
        assert_eq!(
            UpstreamAttemptAction::RetryWithFreshCredential,
            hook1.on_upstream_status("openai", StatusCode::TOO_MANY_REQUESTS)
        );
        let mid_snap = pingap_core::credential_pool_health_snapshots()
            .into_iter()
            .find(|(id, _)| id == &pool_name)
            .map(|(_, s)| s);
        assert_eq!(
            Some(CredentialPoolHealthSnapshot {
                healthy: 1,
                cooled: 1,
            }),
            mid_snap
        );

        let mut req2 = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        hook1.prepare_upstream_request("openai", &mut req2).unwrap();
        assert_eq!(
            UpstreamAttemptAction::None,
            hook1.on_upstream_status("openai", StatusCode::TOO_MANY_REQUESTS)
        );

        let exhausted_snap = pingap_core::credential_pool_health_snapshots()
            .into_iter()
            .find(|(id, _)| id == &pool_name)
            .map(|(_, s)| s);
        assert_eq!(
            Some(CredentialPoolHealthSnapshot {
                healthy: 0,
                cooled: 2,
            }),
            exhausted_snap
        );

        let after_first = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::Status5xx),
            pingap_core::MAX_RECENT_EVENTS,
        )
        .into_iter()
        .filter(|ev| {
            ev.category.as_deref() == Some("credential_pool")
                && ev.message.contains(&pool_name)
        })
        .count();
        assert_eq!(before_events + 1, after_first);

        // Request 2 hitting 429 inside the same cooldown window is throttled.
        let s2 = Builder::new()
            .read(b"POST /v1/chat HTTP/1.1\r\nHost: a\r\n\r\n")
            .build();
        let mut sess2 = Session::new_h1(Box::new(s2));
        sess2.read_request().await.unwrap();
        let mut ctx2 = Ctx::default();
        plugin
            .handle_request(PluginStep::Request, &mut sess2, &mut ctx2)
            .await
            .unwrap();
        let hook2 = &mut ctx2
            .features
            .as_mut()
            .unwrap()
            .upstream_attempt_hooks
            .as_mut()
            .unwrap()[0];
        let mut req3 = RequestHeader::build("POST", b"/v1/chat", None).unwrap();
        hook2.prepare_upstream_request("openai", &mut req3).unwrap();
        assert_eq!(
            UpstreamAttemptAction::None,
            hook2.on_upstream_status("openai", StatusCode::UNAUTHORIZED)
        );

        let after_second = pingap_core::recent_events(
            Some(pingap_core::RecentEventKind::Status5xx),
            pingap_core::MAX_RECENT_EVENTS,
        )
        .into_iter()
        .filter(|ev| {
            ev.category.as_deref() == Some("credential_pool")
                && ev.message.contains(&pool_name)
        })
        .count();
        assert_eq!(before_events + 1, after_second);

        // Dropping the plugin keeps the pool observable while requests still
        // hold a hook reference, and prunes once the final Arc drops.
        drop(plugin);
        assert_eq!(
            true,
            pingap_core::credential_pool_health_snapshots()
                .iter()
                .any(|(id, _)| id == &pool_name)
        );
        drop(ctx1);
        drop(ctx2);
        assert_eq!(
            None,
            pingap_core::credential_pool_health_snapshots()
                .into_iter()
                .find(|(id, _)| id == &pool_name)
        );
    }

    #[tokio::test]
    async fn test_cooldown_re_alert_dry_run_and_validation_edges() {
        // 1. Validation edge cases & trailing-space secret parsing.
        for bad in [
            "category = \"credential_pool\"\nmode = \"least\"\ncredentials = [\"sk-1\"]",
            "category = \"credential_pool\"\ntarget = \"body\"\ncredentials = [\"sk-1\"]",
            "category = \"credential_pool\"\nheader = \"bad header\"\ncredentials = [\"sk-1\"]",
            "category = \"credential_pool\"\ntarget = \"query\"\nquery_param = \"a&b\"\ncredentials = [\"sk-1\"]",
            "category = \"credential_pool\"\ntarget = \"query\"\nquery_param = \"k=1\"\ncredentials = [\"sk-1\"]",
            "category = \"credential_pool\"\ncooldown = \"not-dur\"\ncredentials = [\"sk-1\"]",
        ] {
            assert_eq!(
                true,
                CredentialPool::new(&parse_conf(bad)).is_err(),
                "{bad}"
            );
        }

        let spaced_pool = CredentialPool::new(&parse_conf(
            r#"category = "credential_pool"
credentials = ["Bearer my secret 5"]
cooldown = ""
cooldown_status_codes = ["429, 401 503"]"#,
        ))
        .unwrap();
        assert_eq!(5, spaced_pool.pool.entries[0].weight);
        assert_eq!(
            Some(HeaderValue::from_static("Bearer Bearer my secret")),
            spaced_pool.pool.entries[0].header_value
        );
        assert_eq!(vec![429, 401, 503], spaced_pool.pool.cooldown_statuses);

        // unread_keys flags singular `upstream` typo via KNOWN_KEYS.
        assert_eq!(
            vec!["unknown key \"upstream\"".to_string()],
            unread_keys(&parse_conf(
                r#"category = "credential_pool"
upstream = "openai_primary"
credentials = ["sk-1"]"#
            ))
        );

        // 2. dry_run suppresses global metric registration.
        let dry_pool_name =
            format!("dry_pool_no_metric_{}", std::process::id());
        let dry_plugin = pingap_cache::dry_run(|| {
            crate::get_plugin_factory().create_named(
                &dry_pool_name,
                &parse_conf(
                    r#"category = "credential_pool"
credentials = ["sk-dry"]"#,
                ),
            )
        })
        .unwrap();
        assert_eq!(
            None,
            pingap_core::credential_pool_health_snapshots()
                .into_iter()
                .find(|(id, _)| id == &dry_pool_name)
        );
        drop(dry_plugin);

        // 3. Exhaustion alert fires again once `cooldown_ms` elapses.
        let re_alert_name = format!("re_alert_pool_{}", std::process::id());
        let plugin = crate::get_plugin_factory()
            .create_named(
                &re_alert_name,
                &parse_conf(
                    r#"category = "credential_pool"
cooldown = "40ms"
credentials = ["sk-ra-1"]"#,
                ),
            )
            .unwrap();
        let count_alerts = || {
            pingap_core::recent_events(
                Some(pingap_core::RecentEventKind::Status5xx),
                pingap_core::MAX_RECENT_EVENTS,
            )
            .into_iter()
            .filter(|ev| {
                ev.category.as_deref() == Some("credential_pool")
                    && ev.message.contains(&re_alert_name)
            })
            .count()
        };
        let base_alerts = count_alerts();

        let fire_once = |sess_bytes: &'static [u8]| async {
            let mut s = Session::new_h1(Box::new(
                Builder::new().read(sess_bytes).build(),
            ));
            s.read_request().await.unwrap();
            let mut c = Ctx::default();
            plugin
                .handle_request(PluginStep::Request, &mut s, &mut c)
                .await
                .unwrap();
            let hook = &mut c
                .features
                .as_mut()
                .unwrap()
                .upstream_attempt_hooks
                .as_mut()
                .unwrap()[0];
            let mut r =
                RequestHeader::build("POST", b"/v1/chat", None).unwrap();
            hook.prepare_upstream_request("openai", &mut r).unwrap();
            hook.on_upstream_status("openai", StatusCode::TOO_MANY_REQUESTS);
        };

        fire_once(b"POST /v1/chat HTTP/1.1\r\nHost: a\r\n\r\n").await;
        assert_eq!(base_alerts + 1, count_alerts());

        tokio::time::sleep(Duration::from_millis(60)).await;
        fire_once(b"POST /v1/chat HTTP/1.1\r\nHost: a\r\n\r\n").await;
        assert_eq!(base_alerts + 2, count_alerts());
    }
}
