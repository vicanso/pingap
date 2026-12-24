// Copyright 2024-2026 Tree xie.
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
    DryRun, Error, get_duration_conf, get_hash_key, get_int_conf_or_default,
    get_step_conf_in, get_str_conf, get_str_slice_conf,
};
use async_trait::async_trait;
use bytes::Bytes;
use http::StatusCode;
use pingap_config::{PluginCategory, PluginConf};
use pingap_core::{
    AddrStr, Ctx, HTTP_HEADER_CONTENT_TEXT, HttpResponse, NotificationData,
    NotificationLevel, Plugin, PluginStep, RequestPluginResult,
    ResponsePluginResult, StrikeOutcome, StrikeParams,
    ensure_verified_client_ip, get_host, is_ip_banned, normalize_path,
    record_ip_strike, send_global_notification,
};
use pingap_util::IpRules;
use pingora::http::ResponseHeader;
use pingora::proxy::Session;
use std::borrow::Cow;
use std::collections::HashSet;
use std::time::Duration;
use tracing::{debug, warn};

type Result<T, E = Error> = std::result::Result<T, E>;

const CATEGORY: &str = "auto_ban";
const DEFAULT_BAN_DURATION: Duration = Duration::from_secs(15 * 60);
const DEFAULT_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_MAX_ERRORS: u32 = 20;
const DEFAULT_BLOCK_PATH_THRESHOLD: u32 = 1;
const DEFAULT_ERROR_STATUSES: &str = "401,403,404";
const DEFAULT_MESSAGE: &[u8] = b"Forbidden, IP banned";

const KNOWN_KEYS: [&str; 13] = [
    "category",
    "step",
    "remark",
    "ban_duration",
    "window",
    "max_errors",
    "error_statuses",
    "block_paths",
    "block_path_threshold",
    "whitelist",
    "status",
    "message",
    "dry_run",
];

pub(crate) fn unread_keys(value: &PluginConf) -> Vec<String> {
    let known: HashSet<&str> = KNOWN_KEYS.into_iter().collect();
    let mut found: Vec<String> = value
        .keys()
        .filter(|key| !known.contains(key.as_str()))
        .map(|key| format!("unknown key \"{key}\""))
        .collect();
    found.sort();
    found
}

#[derive(Debug, Default, Clone)]
struct ErrorStatusMatcher {
    match_4xx: bool,
    match_5xx: bool,
    exact: Vec<u16>,
}

impl ErrorStatusMatcher {
    fn parse(raw: &str, category: &str) -> Result<Self> {
        let mut matcher = Self::default();
        let mut count = 0usize;
        for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            count += 1;
            if token.eq_ignore_ascii_case("4xx") {
                matcher.match_4xx = true;
            } else if token.eq_ignore_ascii_case("5xx") {
                matcher.match_5xx = true;
            } else if let Ok(code) = token.parse::<u16>()
                && (400..=599).contains(&code)
            {
                if !matcher.exact.contains(&code) {
                    matcher.exact.push(code);
                }
            } else {
                return Err(Error::Invalid {
                    category: category.to_string(),
                    message: format!(
                        "invalid error_statuses entry {token:?}, expected \"4xx\", \"5xx\", or HTTP status codes in 400..=599"
                    ),
                });
            }
        }
        if count == 0 {
            return Err(Error::Invalid {
                category: category.to_string(),
                message: "error_statuses must not be empty".to_string(),
            });
        }
        Ok(matcher)
    }

    #[inline]
    fn matches(&self, status: u16) -> bool {
        (self.match_4xx && (400..=499).contains(&status))
            || (self.match_5xx && (500..=599).contains(&status))
            || self.exact.contains(&status)
    }
}

fn parse_duration_min_1s(
    value: &PluginConf,
    key: &str,
    default: Duration,
    category: &str,
) -> Result<u64> {
    let duration = get_duration_conf(value, key).unwrap_or(default);
    if duration < Duration::from_secs(1) {
        return Err(Error::Invalid {
            category: category.to_string(),
            message: format!("{key} must be at least 1s"),
        });
    }
    Ok(duration.as_secs().max(1))
}

fn parse_positive_u32(
    value: &PluginConf,
    key: &str,
    default: u32,
    category: &str,
) -> Result<u32> {
    let raw = get_int_conf_or_default(value, key, i64::from(default));
    u32::try_from(raw)
        .ok()
        .filter(|&n| n >= 1)
        .ok_or_else(|| Error::Invalid {
            category: category.to_string(),
            message: format!("{key} must be at least 1"),
        })
}

fn parse_status_code(value: &PluginConf, category: &str) -> Result<StatusCode> {
    if !value.contains_key("status") {
        return Ok(StatusCode::FORBIDDEN);
    }
    let raw = get_int_conf_or_default(value, "status", 403);
    u16::try_from(raw)
        .ok()
        .filter(|code| (400..=599).contains(code))
        .and_then(|code| StatusCode::from_u16(code).ok())
        .ok_or_else(|| Error::Invalid {
            category: category.to_string(),
            message: "status must be between 400 and 599".to_string(),
        })
}

fn parse_block_paths(
    value: &PluginConf,
    category: &str,
) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    for raw in get_str_slice_conf(value, "block_paths") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Error::Invalid {
                category: category.to_string(),
                message: "block_paths entry must not be empty".to_string(),
            });
        }
        let lower = trimmed.to_lowercase();
        if !paths.contains(&lower) {
            paths.push(lower);
        }
    }
    Ok(paths)
}

fn parse_whitelist(
    value: &PluginConf,
    category: &str,
) -> Result<Option<IpRules>> {
    let entries = get_str_slice_conf(value, "whitelist");
    if entries.is_empty() {
        return Ok(None);
    }
    IpRules::try_new(&entries)
        .map(Some)
        .map_err(|e| Error::Invalid {
            category: category.to_string(),
            message: format!("invalid whitelist: {e}"),
        })
}

#[inline]
fn contains_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    if needle_lower.is_ascii() {
        let needle = needle_lower.as_bytes();
        return haystack
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle));
    }
    haystack.to_lowercase().contains(needle_lower)
}

/// Automatically bans client IPs that repeatedly trigger configured error
/// status codes or request known scanner paths within a time window.
pub struct AutoBan {
    plugin_step: PluginStep,
    ban_duration_secs: u64,
    window_secs: u64,
    max_errors: u32,
    error_statuses: ErrorStatusMatcher,
    block_paths: Vec<String>,
    block_path_threshold: u32,
    whitelist: Option<IpRules>,
    status: StatusCode,
    message: Bytes,
    dry_run: DryRun,
    path_rule_key: String,
    status_rule_key: String,
    hash_value: String,
}

impl TryFrom<&PluginConf> for AutoBan {
    type Error = Error;

    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let category = PluginCategory::AutoBan.to_string();
        let plugin_step = get_step_conf_in(
            value,
            &category,
            PluginStep::Request,
            &[PluginStep::Request, PluginStep::EarlyRequest],
        )?;
        let ban_duration_secs = parse_duration_min_1s(
            value,
            "ban_duration",
            DEFAULT_BAN_DURATION,
            &category,
        )?;
        let window_secs =
            parse_duration_min_1s(value, "window", DEFAULT_WINDOW, &category)?;
        let max_errors = parse_positive_u32(
            value,
            "max_errors",
            DEFAULT_MAX_ERRORS,
            &category,
        )?;
        let raw_statuses = if value.contains_key("error_statuses") {
            get_str_conf(value, "error_statuses")
        } else {
            DEFAULT_ERROR_STATUSES.to_string()
        };
        let error_statuses =
            ErrorStatusMatcher::parse(&raw_statuses, &category)?;
        let block_paths = parse_block_paths(value, &category)?;
        let block_path_threshold = parse_positive_u32(
            value,
            "block_path_threshold",
            DEFAULT_BLOCK_PATH_THRESHOLD,
            &category,
        )?;
        let whitelist = parse_whitelist(value, &category)?;
        let status = parse_status_code(value, &category)?;
        let message = get_str_conf(value, "message");
        let message = if message.is_empty() {
            Bytes::from_static(DEFAULT_MESSAGE)
        } else {
            Bytes::from(message)
        };
        let path_rule_key = format!("auto_ban:path:{hash_value}");
        let status_rule_key = format!("auto_ban:status:{hash_value}");

        Ok(Self {
            plugin_step,
            ban_duration_secs,
            window_secs,
            max_errors,
            error_statuses,
            block_paths,
            block_path_threshold,
            whitelist,
            status,
            message,
            dry_run: DryRun::new(value),
            path_rule_key,
            status_rule_key,
            hash_value,
        })
    }
}

impl AutoBan {
    /// Creates a new `AutoBan` plugin instance from configuration.
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(
            params = pingap_config::masked_toml(params),
            "new auto ban plugin"
        );
        crate::build_plugin(CATEGORY, || Self::try_from(params))
    }

    fn is_whitelisted(&self, ip: &str) -> bool {
        self.whitelist
            .as_ref()
            .is_some_and(|rules| rules.is_match(ip).unwrap_or(false))
    }

    fn match_block_path(&self, raw_path: &str) -> Option<&str> {
        if self.block_paths.is_empty() {
            return None;
        }
        let normalized = normalize_path(raw_path);
        for pattern in &self.block_paths {
            if contains_ignore_case(&normalized, pattern)
                || (matches!(normalized, Cow::Owned(_))
                    && contains_ignore_case(raw_path, pattern))
            {
                return Some(pattern.as_str());
            }
        }
        None
    }

    fn forbidden_response(&self) -> HttpResponse {
        HttpResponse::builder(self.status)
            .header(HTTP_HEADER_CONTENT_TEXT.clone())
            .body(self.message.clone())
            .no_store()
            .finish()
    }

    fn record_dry_run_strike(
        &self,
        session: &Session,
        ctx: &Ctx,
        ip: &str,
        reason: &str,
        matched: &str,
    ) {
        let header = session.req_header();
        self.dry_run.record_event(
            CATEGORY,
            &ctx.upstream.location,
            ip,
            header.method.as_str(),
            get_host(header),
            &header.uri.to_string(),
            ctx.state.request_id.as_deref().unwrap_or_default(),
            self.status.as_u16(),
            reason,
            matched,
        );
    }

    async fn handle_path_outcome(
        &self,
        session: &Session,
        ctx: &Ctx,
        matched_pattern: &str,
        outcome: StrikeOutcome,
    ) -> RequestPluginResult {
        match outcome {
            StrikeOutcome::NewlyBanned(entry) => {
                warn!(
                    category = CATEGORY,
                    ip = %entry.ip,
                    hits = entry.hits,
                    expires_at = entry.expires_at,
                    reason = %entry.reason,
                    location = %ctx.upstream.location,
                    "ip auto-banned by path rule"
                );
                send_global_notification(NotificationData {
                    category: CATEGORY.to_string(),
                    level: NotificationLevel::Warn,
                    title: format!("IP auto-banned: {}", entry.ip),
                    message: format!(
                        "ip: {}, hits: {}, expires_at: {}, location: {}, reason: {}",
                        entry.ip,
                        entry.hits,
                        entry.expires_at,
                        ctx.upstream.location,
                        entry.reason
                    ),
                })
                .await;
                if self.dry_run.is_on() {
                    RequestPluginResult::Continue
                } else {
                    RequestPluginResult::Respond(self.forbidden_response())
                }
            },
            StrikeOutcome::AlreadyBanned(_) => {
                if self.dry_run.is_on() {
                    RequestPluginResult::Continue
                } else {
                    RequestPluginResult::Respond(self.forbidden_response())
                }
            },
            StrikeOutcome::DryRunTriggered { ip, hits, reason } => {
                let matched = format!("path:{matched_pattern},hits:{hits}");
                self.record_dry_run_strike(
                    session, ctx, &ip, &reason, &matched,
                );
                RequestPluginResult::Continue
            },
            StrikeOutcome::None => RequestPluginResult::Continue,
        }
    }

    async fn handle_status_outcome(
        &self,
        session: &Session,
        ctx: &Ctx,
        status_code: u16,
        outcome: StrikeOutcome,
    ) {
        match outcome {
            StrikeOutcome::NewlyBanned(entry) => {
                warn!(
                    category = CATEGORY,
                    ip = %entry.ip,
                    hits = entry.hits,
                    expires_at = entry.expires_at,
                    status = status_code,
                    reason = %entry.reason,
                    location = %ctx.upstream.location,
                    "ip auto-banned by error status threshold"
                );
                send_global_notification(NotificationData {
                    category: CATEGORY.to_string(),
                    level: NotificationLevel::Warn,
                    title: format!("IP auto-banned: {}", entry.ip),
                    message: format!(
                        "ip: {}, hits: {}, expires_at: {}, location: {}, reason: {}",
                        entry.ip,
                        entry.hits,
                        entry.expires_at,
                        ctx.upstream.location,
                        entry.reason
                    ),
                })
                .await;
            },
            StrikeOutcome::DryRunTriggered { ip, hits, reason } => {
                let matched = format!("status:{status_code},hits:{hits}");
                self.record_dry_run_strike(
                    session, ctx, &ip, &reason, &matched,
                );
            },
            StrikeOutcome::AlreadyBanned(_) | StrikeOutcome::None => {},
        }
    }
}

#[async_trait]
impl Plugin for AutoBan {
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    #[inline]
    fn step(&self) -> PluginStep {
        self.plugin_step
    }

    #[inline]
    fn handles_plugin_response(&self) -> bool {
        true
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
        let ip_addr = AddrStr::from(ensure_verified_client_ip(session, ctx));
        if ip_addr.is_empty() {
            return Ok(RequestPluginResult::Continue);
        }
        let ip = ip_addr.as_str();
        if self.is_whitelisted(ip) {
            return Ok(RequestPluginResult::Continue);
        }
        if let Some(entry) = is_ip_banned(ip) {
            return Ok(self.dry_run.refuse(
                CATEGORY,
                session,
                ctx,
                self.forbidden_response(),
                |_| format!("banned:{}", entry.reason),
            ));
        }
        if let Some(matched_pattern) =
            self.match_block_path(session.req_header().uri.path())
        {
            let reason = format!("blocked path match: {matched_pattern}");
            let outcome = record_ip_strike(StrikeParams {
                ip,
                rule_key: &self.path_rule_key,
                window_secs: self.window_secs,
                threshold: self.block_path_threshold,
                ban_duration_secs: self.ban_duration_secs,
                reason: &reason,
                source: CATEGORY,
                dry_run: self.dry_run.is_on(),
            });
            return Ok(self
                .handle_path_outcome(session, ctx, matched_pattern, outcome)
                .await);
        }
        Ok(RequestPluginResult::Continue)
    }

    #[inline]
    async fn handle_response(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        upstream_response: &mut ResponseHeader,
    ) -> pingora::Result<ResponsePluginResult> {
        let status_code = upstream_response.status.as_u16();
        if !self.error_statuses.matches(status_code) {
            return Ok(ResponsePluginResult::Unchanged);
        }
        let ip_addr = AddrStr::from(ensure_verified_client_ip(session, ctx));
        if ip_addr.is_empty() {
            return Ok(ResponsePluginResult::Unchanged);
        }
        let ip = ip_addr.as_str();
        if self.is_whitelisted(ip) {
            return Ok(ResponsePluginResult::Unchanged);
        }
        let reason = format!(
            "exceeded {} error responses (status {status_code}) within {}s",
            self.max_errors, self.window_secs
        );
        let outcome = record_ip_strike(StrikeParams {
            ip,
            rule_key: &self.status_rule_key,
            window_secs: self.window_secs,
            threshold: self.max_errors,
            ban_duration_secs: self.ban_duration_secs,
            reason: &reason,
            source: CATEGORY,
            dry_run: self.dry_run.is_on(),
        });
        self.handle_status_outcome(session, ctx, status_code, outcome)
            .await;
        Ok(ResponsePluginResult::Unchanged)
    }
}

register_plugin!("auto_ban", AutoBan);

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_core::{
        ConnectionInfo, RecentEventKind, clear_all_bans, recent_events,
        unban_ip,
    };
    use pretty_assertions::assert_eq;
    use tokio_test::io::Builder;

    static AUTO_BAN_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    struct CleanBansGuard;
    impl Drop for CleanBansGuard {
        fn drop(&mut self) {
            clear_all_bans();
        }
    }

    fn new_plugin(conf: &str) -> Result<AutoBan> {
        AutoBan::new(&toml::from_str::<PluginConf>(conf).unwrap())
    }

    async fn new_session(uri: &str, client_ip: Option<&str>) -> (Session, Ctx) {
        let input = format!("GET {uri} HTTP/1.1\r\nHost: app.test\r\n\r\n");
        let mock_io = Builder::new().read(input.as_bytes()).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let ctx = Ctx {
            conn: ConnectionInfo {
                remote_addr: client_ip.map(Into::into),
                ..Default::default()
            },
            ..Default::default()
        };
        (session, ctx)
    }

    #[test]
    fn test_auto_ban_config_validation_and_unread_keys() {
        let plugin = new_plugin("").unwrap();
        assert_eq!(PluginStep::Request, plugin.step());
        assert_eq!(true, plugin.handles_plugin_response());
        assert_eq!(900, plugin.ban_duration_secs);
        assert_eq!(60, plugin.window_secs);
        assert_eq!(20, plugin.max_errors);
        assert_eq!(1, plugin.block_path_threshold);
        assert_eq!(StatusCode::FORBIDDEN, plugin.status);
        assert_eq!(true, plugin.error_statuses.matches(401));
        assert_eq!(true, plugin.error_statuses.matches(403));
        assert_eq!(true, plugin.error_statuses.matches(404));
        assert_eq!(false, plugin.error_statuses.matches(500));

        let class_matcher = new_plugin(
            r#"
step = "early_request"
ban_duration = "30m"
window = "2m"
max_errors = 5
error_statuses = "4xx, 5xx"
block_paths = ["/.ENV", "/wp-admin"]
block_path_threshold = 2
whitelist = ["127.0.0.1", "10.0.0.0/8"]
status = 429
message = "Too Many Errors"
"#,
        )
        .unwrap();
        assert_eq!(PluginStep::EarlyRequest, class_matcher.step());
        assert_eq!(true, class_matcher.error_statuses.matches(400));
        assert_eq!(true, class_matcher.error_statuses.matches(503));
        assert_eq!(false, class_matcher.error_statuses.matches(200));
        assert_eq!(StatusCode::TOO_MANY_REQUESTS, class_matcher.status);

        for bad_conf in [
            r#"step = "proxy_upstream""#,
            r#"ban_duration = "500ms""#,
            r#"ban_duration = "0s""#,
            r#"ban_duration = "bad""#,
            r#"ban_duration = 60"#,
            r#"window = "0s""#,
            r#"window = "500ms""#,
            r#"max_errors = 0"#,
            r#"max_errors = -1"#,
            r#"max_errors = "20""#,
            r#"block_path_threshold = 0"#,
            r#"block_path_threshold = "1""#,
            r#"error_statuses = """#,
            r#"error_statuses = "200""#,
            r#"error_statuses = "3xx""#,
            r#"error_statuses = "600""#,
            r#"error_statuses = "401,abc""#,
            r#"block_paths = ["   "]"#,
            r#"whitelist = ["not-an-ip"]"#,
            r#"status = 200"#,
            r#"status = 600"#,
            r#"status = "403""#,
            r#"dry_run = "true""#,
        ] {
            assert_eq!(
                true,
                new_plugin(bad_conf).is_err(),
                "expected invalid config for: {bad_conf}"
            );
        }

        let clean = toml::from_str::<PluginConf>(
            "category = \"auto_ban\"\nmax_errors = 10\n",
        )
        .unwrap();
        assert_eq!(Vec::<String>::new(), unread_keys(&clean));

        let noisy = toml::from_str::<PluginConf>(
            "category = \"auto_ban\"\nmax_error = 10\n",
        )
        .unwrap();
        assert_eq!(
            vec!["unknown key \"max_error\"".to_string()],
            unread_keys(&noisy)
        );
    }

    #[tokio::test]
    async fn test_auto_ban_block_paths_whitelist_and_reject_subsequent() {
        let _guard = AUTO_BAN_TEST_LOCK.lock().await;
        clear_all_bans();
        let _clean = CleanBansGuard;

        let plugin = new_plugin(
            r#"
block_paths = ["/.env", "/wp-admin", "/phpmyadmin"]
block_path_threshold = 1
whitelist = ["10.10.0.0/16", "198.51.100.1"]
status = 403
message = "IP blocked"
"#,
        )
        .unwrap();

        // Whitelisted IPs never get banned even on scanner paths.
        for whitelisted in ["198.51.100.1", "10.10.5.9"] {
            let (mut session, mut ctx) =
                new_session("/.env", Some(whitelisted)).await;
            let res = plugin
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap();
            assert_eq!(RequestPluginResult::Continue, res);
            assert_eq!(None, is_ip_banned(whitelisted));
        }

        // Normal path from attacker IP passes before ban.
        let attacker = "203.0.113.50";
        let (mut session, mut ctx) =
            new_session("/api/health", Some(attacker)).await;
        assert_eq!(
            RequestPluginResult::Continue,
            plugin
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap()
        );

        // Decoded/normalized scanner path triggers immediate ban.
        let (mut session, mut ctx) =
            new_session("/public/../%2eENV", Some(attacker)).await;
        let res = plugin
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        match res {
            RequestPluginResult::Respond(resp) => {
                assert_eq!(StatusCode::FORBIDDEN, resp.status);
                assert_eq!(Bytes::from_static(b"IP blocked"), resp.body);
            },
            other => panic!("expected Respond, got {other:?}"),
        }
        assert_eq!(true, is_ip_banned(attacker).is_some());

        // Subsequent normal requests from banned IP are rejected immediately.
        let (mut session, mut ctx) = new_session("/", Some(attacker)).await;
        let res = plugin
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        match res {
            RequestPluginResult::Respond(resp) => {
                assert_eq!(StatusCode::FORBIDDEN, resp.status);
            },
            other => panic!("expected Respond for banned IP, got {other:?}"),
        }

        // Unbanning restores access.
        assert_eq!(true, unban_ip(attacker));
        let (mut session, mut ctx) = new_session("/", Some(attacker)).await;
        assert_eq!(
            RequestPluginResult::Continue,
            plugin
                .handle_request(PluginStep::Request, &mut session, &mut ctx)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_auto_ban_error_statuses_threshold_and_early_request_step() {
        let _guard = AUTO_BAN_TEST_LOCK.lock().await;
        clear_all_bans();
        let _clean = CleanBansGuard;

        let plugin = new_plugin(
            r#"
step = "early_request"
max_errors = 3
error_statuses = "401,403,404"
ban_duration = "5m"
window = "1m"
whitelist = ["198.51.100.99"]
"#,
        )
        .unwrap();

        let (mut s_skip, mut c_skip) =
            new_session("/login", Some("203.0.113.60")).await;
        assert_eq!(
            RequestPluginResult::Skipped,
            plugin
                .handle_request(PluginStep::Request, &mut s_skip, &mut c_skip)
                .await
                .unwrap()
        );

        let attacker = "203.0.113.61";
        // Non-matching 200 and 500 statuses do not contribute strikes.
        for ok_or_500 in [200_u16, 500] {
            let (mut session, mut ctx) =
                new_session("/login", Some(attacker)).await;
            let mut resp = ResponseHeader::build(ok_or_500, None).unwrap();
            assert_eq!(
                ResponsePluginResult::Unchanged,
                plugin
                    .handle_response(&mut session, &mut ctx, &mut resp)
                    .await
                    .unwrap()
            );
        }
        assert_eq!(None, is_ip_banned(attacker));

        // Three matching error statuses (401, 403, 404) ban the IP.
        for code in [401_u16, 403, 404] {
            let (mut session, mut ctx) =
                new_session("/login", Some(attacker)).await;
            let mut resp = ResponseHeader::build(code, None).unwrap();
            plugin
                .handle_response(&mut session, &mut ctx, &mut resp)
                .await
                .unwrap();
        }
        let ban = is_ip_banned(attacker).expect("attacker should be banned");
        assert_eq!("auto_ban", ban.source);

        // Subsequent early_request is blocked immediately.
        let (mut session, mut ctx) =
            new_session("/index.html", Some(attacker)).await;
        let res = plugin
            .handle_request(PluginStep::EarlyRequest, &mut session, &mut ctx)
            .await
            .unwrap();
        assert!(matches!(res, RequestPluginResult::Respond(_)));

        // Whitelisted IP exceeding threshold is never banned.
        let whitelisted = "198.51.100.99";
        for code in [401_u16, 403, 404, 404] {
            let (mut session, mut ctx) =
                new_session("/login", Some(whitelisted)).await;
            let mut resp = ResponseHeader::build(code, None).unwrap();
            plugin
                .handle_response(&mut session, &mut ctx, &mut resp)
                .await
                .unwrap();
        }
        assert_eq!(None, is_ip_banned(whitelisted));
    }

    #[tokio::test]
    async fn test_auto_ban_dry_run_emits_recent_event_without_blocking() {
        let _guard = AUTO_BAN_TEST_LOCK.lock().await;
        clear_all_bans();
        let _clean = CleanBansGuard;

        let plugin = new_plugin(
            r#"
max_errors = 2
error_statuses = "401,403,404"
block_paths = ["/wp-admin"]
block_path_threshold = 1
dry_run = true
"#,
        )
        .unwrap();

        let dry_ip = "203.0.113.77";
        let (mut session, mut ctx) =
            new_session("/wp-admin/setup-config.php", Some(dry_ip)).await;
        let res = plugin
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        assert_eq!(RequestPluginResult::Continue, res);
        assert_eq!(None, is_ip_banned(dry_ip));

        // Error threshold in dry_run also allows through and emits RecentEventKind::DryRun.
        for _ in 0..2 {
            let (mut session, mut ctx) =
                new_session("/secret-panel", Some(dry_ip)).await;
            let mut resp = ResponseHeader::build(403, None).unwrap();
            assert_eq!(
                ResponsePluginResult::Unchanged,
                plugin
                    .handle_response(&mut session, &mut ctx, &mut resp)
                    .await
                    .unwrap()
            );
        }
        assert_eq!(None, is_ip_banned(dry_ip));

        let dry_events = recent_events(Some(RecentEventKind::DryRun), 20);
        assert_eq!(
            true,
            dry_events.iter().any(|ev| {
                ev.category.as_deref() == Some("auto_ban")
                    && ev.client_ip.as_deref() == Some(dry_ip)
                    && ev.message.contains("/wp-admin")
            })
        );
        assert_eq!(
            true,
            dry_events.iter().any(|ev| {
                ev.category.as_deref() == Some("auto_ban")
                    && ev.client_ip.as_deref() == Some(dry_ip)
                    && ev.message.contains("status 403")
            })
        );
    }

    #[tokio::test]
    async fn test_auto_ban_ignores_spoofed_xff_and_emits_webhook_notification()
    {
        use parking_lot::Mutex;
        use pingap_core::{
            Notification, NotificationSender, set_global_notification_sender,
        };
        use std::sync::Arc;

        struct CaptureSender(Arc<Mutex<Vec<NotificationData>>>);
        #[async_trait]
        impl Notification for CaptureSender {
            async fn notify(&self, data: NotificationData) {
                self.0.lock().push(data);
            }
        }
        struct SenderGuard;
        impl Drop for SenderGuard {
            fn drop(&mut self) {
                set_global_notification_sender(None);
            }
        }

        let _guard = AUTO_BAN_TEST_LOCK.lock().await;
        clear_all_bans();
        let _clean = CleanBansGuard;

        let captured = Arc::new(Mutex::new(Vec::new()));
        let sender: NotificationSender =
            Box::new(CaptureSender(captured.clone()));
        set_global_notification_sender(Some(Arc::new(sender)));
        let _sender_guard = SenderGuard;

        let plugin = new_plugin(
            r#"
block_paths = ["/.env"]
block_path_threshold = 1
whitelist = ["10.0.0.0/8"]
max_errors = 2
error_statuses = "404"
"#,
        )
        .unwrap();

        // Untrusted peer spoofing both a whitelisted IP and a victim IP in XFF
        // must ban the real peer (`198.51.100.77`) rather than trusting XFF.
        let real_peer = "198.51.100.77";
        let input = b"GET /.env HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 10.9.8.7, 203.0.113.55\r\n\r\n";
        let mock_io = Builder::new().read(input).build();
        let mut session = Session::new_h1(Box::new(mock_io));
        session.read_request().await.unwrap();
        let mut ctx = Ctx {
            conn: ConnectionInfo {
                remote_addr: Some(real_peer.into()),
                ..Default::default()
            },
            ..Default::default()
        };

        let res = plugin
            .handle_request(PluginStep::Request, &mut session, &mut ctx)
            .await
            .unwrap();
        assert!(matches!(res, RequestPluginResult::Respond(_)));
        assert_eq!(true, is_ip_banned(real_peer).is_some());
        assert_eq!(None, is_ip_banned("203.0.113.55"));

        // Also verify status-based automatic ban emits an auto_ban notification.
        let peer_two = "198.51.100.78";
        for _ in 0..2 {
            let input2 = b"GET /missing HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 10.1.2.3\r\n\r\n";
            let mock_io2 = Builder::new().read(input2).build();
            let mut s2 = Session::new_h1(Box::new(mock_io2));
            s2.read_request().await.unwrap();
            let mut c2 = Ctx {
                conn: ConnectionInfo {
                    remote_addr: Some(peer_two.into()),
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut resp = ResponseHeader::build(404, None).unwrap();
            plugin
                .handle_response(&mut s2, &mut c2, &mut resp)
                .await
                .unwrap();
        }
        assert_eq!(true, is_ip_banned(peer_two).is_some());

        let events = captured.lock().clone();
        assert_eq!(2, events.len());
        assert_eq!("auto_ban", events[0].category);
        assert_eq!(NotificationLevel::Warn, events[0].level);
        assert_eq!(true, events[0].message.contains(real_peer));
        assert_eq!("auto_ban", events[1].category);
        assert_eq!(true, events[1].message.contains(peer_two));
    }
}
