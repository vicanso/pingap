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

//! Service Portal builder and public `status_page` plugin.

use super::{Plugin, get_hash_key};
use crate::runtime::ProxyRuntime;
use async_trait::async_trait;
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method, StatusCode};
use pingap_config::{
    ConfigManager, LocationConf, MissingReference, PingapConfig, PluginConf,
};
use pingap_core::{
    Ctx, HTTP_HEADER_NO_STORE, HttpResponse, PluginStep, RequestPluginResult,
    now_sec,
};
use pingap_performance::{
    TrafficSnapshot, TrafficWindow, traffic_snapshot_for,
};
use pingap_plugin::{Error, get_plugin_factory, get_step_conf_in};
use pingap_upstream::{UpstreamHealthyStatus, UpstreamProvider};
use pingap_util::parse_duration;
use pingora::proxy::Session;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tracing::{debug, warn};

static LOG_TARGET: &str = "main::status_page";
const CATEGORY: &str = "status_page";
const DEFAULT_PATH: &str = "/status";
const DEFAULT_TITLE: &str = "Service Status";
const DEFAULT_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

const KNOWN_KEYS: [&str; 9] = [
    "category",
    "step",
    "remark",
    "path",
    "refresh_interval",
    "title",
    "description",
    "show_health",
    "show_availability",
];

type Result<T> = std::result::Result<T, Error>;

/// Returns unrecognized keys configured on a `status_page` plugin.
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

/// Service entry shared by `/api/portal` and the public `status_page` renderer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(super) struct PortalSite {
    pub name: String,
    pub location: String,
    pub portal_name: Option<String>,
    pub description: Option<String>,
    pub portal_description: Option<String>,
    pub icon: Option<String>,
    pub portal_icon: Option<String>,
    pub url: Option<String>,
    pub portal_url: Option<String>,
    pub status: String,
    pub health: String,
    pub healthy_backends: u32,
    pub total_backends: u32,
    pub availability_1h: Option<f64>,
}

#[derive(Serialize)]
struct PublicStatusSite {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    health: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    healthy_backends: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total_backends: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    availability_1h: Option<f64>,
}

#[derive(Serialize)]
struct PublicStatusPayload {
    title: String,
    description: String,
    refresh_interval_secs: u64,
    generated_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    sites: Vec<PublicStatusSite>,
}

fn non_empty_trimmed(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn compute_location_health(
    loc: &LocationConf,
    upstream_health: &HashMap<String, UpstreamHealthyStatus>,
) -> (String, u32, u32) {
    let Some(upstream_name) = non_empty_trimmed(loc.upstream.as_deref()) else {
        return ("static".to_string(), 0, 0);
    };
    let Some(status) = upstream_health.get(&upstream_name) else {
        return ("down".to_string(), 0, 0);
    };
    let label = if status.total == 0 || status.healthy == 0 {
        "down"
    } else if status.healthy >= status.total {
        "healthy"
    } else {
        "degraded"
    };
    (label.to_string(), status.healthy, status.total)
}

fn compute_availability_1h(
    location_name: &str,
    traffic_1h: &TrafficSnapshot,
) -> Option<f64> {
    let entity = traffic_1h.locations.get(location_name)?;
    let requests: u64 = entity.requests.iter().sum();
    if requests == 0 {
        return None;
    }
    let status_5xx: u64 = entity.status_5xx.iter().sum();
    let ok = requests.saturating_sub(status_5xx);
    Some(100.0 * (ok as f64) / (requests as f64))
}

/// Builds service portal entries from `config`, live upstream health, and 1h
/// traffic metrics.
///
/// SECURITY: Never include upstream names, backend IP/port addresses, or
/// un-opted-in locations when `include_all` is `false`.
pub(super) fn build_portal_sites(
    config: &PingapConfig,
    upstream_health: &HashMap<String, UpstreamHealthyStatus>,
    traffic_1h: &TrafficSnapshot,
    include_all: bool,
) -> Vec<PortalSite> {
    let mut locations: Vec<(&String, &LocationConf)> =
        config.locations.iter().collect();
    locations.sort_by(|a, b| a.0.cmp(b.0));

    let mut sites = Vec::new();
    for (loc_name, loc) in locations {
        if !include_all && loc.portal_show != Some(true) {
            continue;
        }
        let portal_name = non_empty_trimmed(loc.portal_name.as_deref());
        let portal_description =
            non_empty_trimmed(loc.portal_description.as_deref());
        let portal_icon = non_empty_trimmed(loc.portal_icon.as_deref());
        let portal_url = non_empty_trimmed(loc.portal_url.as_deref());
        let name = portal_name.clone().unwrap_or_else(|| loc_name.clone());
        let (health_label, healthy_backends, total_backends) =
            compute_location_health(loc, upstream_health);
        let availability_1h = compute_availability_1h(loc_name, traffic_1h);
        sites.push(PortalSite {
            name,
            location: loc_name.clone(),
            portal_name,
            description: portal_description.clone(),
            portal_description,
            icon: portal_icon.clone(),
            portal_icon,
            url: portal_url.clone(),
            portal_url,
            status: health_label.clone(),
            health: health_label,
            healthy_backends,
            total_backends,
            availability_1h,
        });
    }
    sites
}

/// Computes portal entries from live running config when initialized,
/// falling back to loading storage (for control-panel or uninitialized
/// test managers) with `$ENV:`/`$FILE:` and `includes` resolved.
pub(super) async fn build_portal_sites_for_manager(
    manager: &ConfigManager,
    upstream_provider: Option<&Arc<dyn UpstreamProvider>>,
    include_all: bool,
) -> std::result::Result<Vec<PortalSite>, String> {
    let config = if manager.current_config_hash().is_some() {
        manager.get_current_config()
    } else {
        let raw = manager.load_all().await.map_err(|e| e.to_string())?;
        Arc::new(
            raw.to_running_config(MissingReference::Keep)
                .map_err(|e| e.to_string())?,
        )
    };
    let upstream_health = upstream_provider
        .map(|provider| provider.healthy_status())
        .unwrap_or_default();
    let traffic_1h = traffic_snapshot_for(TrafficWindow::OneHour);
    Ok(build_portal_sites(
        &config,
        &upstream_health,
        &traffic_1h,
        include_all,
    ))
}

fn invalid_error(message: impl Into<String>) -> Error {
    Error::Invalid {
        category: CATEGORY.to_string(),
        message: message.into(),
    }
}

fn str_conf_checked(value: &PluginConf, key: &str) -> Result<String> {
    match value.get(key) {
        None => Ok(String::new()),
        Some(toml::Value::String(val)) => Ok(val.clone()),
        Some(_) => Err(invalid_error(format!("{key} must be a string"))),
    }
}

fn bool_conf_checked(
    value: &PluginConf,
    key: &str,
    default: bool,
) -> Result<bool> {
    match value.get(key) {
        None => Ok(default),
        Some(toml::Value::Boolean(val)) => Ok(*val),
        Some(_) => Err(invalid_error(format!("{key} must be a boolean"))),
    }
}

fn parse_refresh_interval(value: &PluginConf) -> Result<Duration> {
    match value.get("refresh_interval") {
        None => Ok(DEFAULT_REFRESH_INTERVAL),
        Some(toml::Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(DEFAULT_REFRESH_INTERVAL);
            }
            let dur = parse_duration(trimmed).map_err(|e| {
                invalid_error(format!("refresh_interval is invalid: {e}"))
            })?;
            if dur.as_secs() == 0 {
                return Err(invalid_error(
                    "refresh_interval must be at least 1s",
                ));
            }
            Ok(dur)
        },
        Some(_) => Err(invalid_error(
            "refresh_interval must be a duration string such as \"10s\"",
        )),
    }
}

/// Public status page plugin rendering opted-in portal locations.
pub struct StatusPage {
    hash_value: String,
    plugin_step: PluginStep,
    path: String,
    refresh_interval: Duration,
    title: String,
    description: String,
    show_health: bool,
    show_availability: bool,
    runtime: Weak<ProxyRuntime>,
}

impl TryFrom<&PluginConf> for StatusPage {
    type Error = Error;

    fn try_from(value: &PluginConf) -> Result<Self> {
        let hash_value = get_hash_key(value);
        let step = get_step_conf_in(
            value,
            CATEGORY,
            PluginStep::Request,
            &[PluginStep::Request],
        )?;

        let raw_path = str_conf_checked(value, "path")?;
        let mut path = raw_path.trim().to_string();
        if path.is_empty() {
            path = DEFAULT_PATH.to_string();
        } else if !path.starts_with('/') {
            return Err(invalid_error("path must start with /"));
        } else if path.len() > 1 && path.ends_with('/') {
            path.pop();
        }

        let refresh_interval = parse_refresh_interval(value)?;
        let raw_title = str_conf_checked(value, "title")?;
        let title = if raw_title.trim().is_empty() {
            DEFAULT_TITLE.to_string()
        } else {
            raw_title.trim().to_string()
        };
        let description =
            str_conf_checked(value, "description")?.trim().to_string();
        let show_health = bool_conf_checked(value, "show_health", true)?;
        let show_availability =
            bool_conf_checked(value, "show_availability", true)?;

        Ok(Self {
            hash_value,
            plugin_step: step,
            path,
            refresh_interval,
            title,
            description,
            show_health,
            show_availability,
            runtime: ProxyRuntime::resolve_for_plugin()
                .as_ref()
                .map(Arc::downgrade)
                .unwrap_or_default(),
        })
    }
}

impl StatusPage {
    /// Creates a new `StatusPage` instance from plugin configuration.
    pub fn new(params: &PluginConf) -> Result<Self> {
        debug!(
            target: LOG_TARGET,
            params = pingap_config::masked_toml(params),
            "new status_page plugin"
        );
        Self::try_from(params)
    }

    fn build_public_payload(
        &self,
        sites: &[PortalSite],
    ) -> PublicStatusPayload {
        let public_sites: Vec<PublicStatusSite> = sites
            .iter()
            .map(|site| PublicStatusSite {
                name: site.name.clone(),
                description: site.description.clone(),
                icon: site.icon.clone(),
                url: site.url.clone(),
                status: self.show_health.then(|| site.status.clone()),
                health: self.show_health.then(|| site.health.clone()),
                healthy_backends: self
                    .show_health
                    .then_some(site.healthy_backends),
                total_backends: self.show_health.then_some(site.total_backends),
                availability_1h: self
                    .show_availability
                    .then_some(site.availability_1h)
                    .flatten(),
            })
            .collect();
        let overall_status =
            self.show_health.then(|| summarize_overall_status(sites));

        PublicStatusPayload {
            title: self.title.clone(),
            description: self.description.clone(),
            refresh_interval_secs: self.refresh_interval.as_secs(),
            generated_at: now_sec(),
            status: overall_status,
            sites: public_sites,
        }
    }

    fn render_json_response(&self, sites: &[PortalSite]) -> HttpResponse {
        let payload = self.build_public_payload(sites);
        HttpResponse::try_from_json(&payload)
            .map(|mut resp| {
                resp.max_age = Some(0);
                resp.headers
                    .get_or_insert_default()
                    .push(HTTP_HEADER_NO_STORE.clone());
                resp
            })
            .unwrap_or_else(|e| HttpResponse::unknown_error(e.to_string()))
    }

    fn render_html_response(&self, sites: &[PortalSite]) -> HttpResponse {
        let payload = self.build_public_payload(sites);
        let html = render_status_html(&payload, self.show_health);
        HttpResponse {
            status: StatusCode::OK,
            max_age: Some(0),
            headers: Some(vec![
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                ),
                HTTP_HEADER_NO_STORE.clone(),
            ]),
            body: Bytes::from(html),
            ..Default::default()
        }
    }
}

fn summarize_overall_status(sites: &[PortalSite]) -> String {
    if sites.is_empty() {
        return "operational".to_string();
    }
    let mut down = 0usize;
    let mut degraded = 0usize;
    for site in sites {
        match site.status.as_str() {
            "down" => down += 1,
            "degraded" => degraded += 1,
            _ => {},
        }
    }
    if down == sites.len() {
        "down".to_string()
    } else if down > 0 || degraded > 0 {
        "degraded".to_string()
    } else {
        "healthy".to_string()
    }
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn is_safe_href(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.starts_with("https://")
        || trimmed.starts_with("http://")
        || (trimmed.starts_with('/')
            && !trimmed.starts_with("//")
            && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control()))
}

fn badge_label(status: &str) -> &'static str {
    match status {
        "healthy" => "Operational",
        "degraded" => "Degraded",
        "down" => "Outage",
        "static" => "Static",
        _ => "Operational",
    }
}

fn badge_class(status: &str) -> &'static str {
    match status {
        "healthy" | "operational" => "ok",
        "degraded" => "warn",
        "down" => "down",
        _ => "neutral",
    }
}

fn append_site_card_html(
    out: &mut String,
    site: &PublicStatusSite,
    show_health: bool,
) {
    let _ = writeln!(out, "<article class=\"card\">");
    let _ = writeln!(out, "<div class=\"card-head\">");
    let _ = writeln!(out, "<div class=\"card-title\">");
    if let Some(icon) = site
        .icon
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if is_safe_href(icon) {
            let _ = writeln!(
                out,
                "<img class=\"icon-img\" src=\"{}\" alt=\"\" aria-hidden=\"true\">",
                escape_html(icon)
            );
        } else {
            let _ = writeln!(
                out,
                "<span class=\"icon\" aria-hidden=\"true\">{}</span>",
                escape_html(icon)
            );
        }
    }
    let name_html = escape_html(&site.name);
    if let Some(url) = site.url.as_deref().filter(|u| is_safe_href(u)) {
        let _ = writeln!(
            out,
            "<a class=\"name-link\" href=\"{}\" rel=\"noopener noreferrer\">{}</a>",
            escape_html(url),
            name_html
        );
    } else {
        let _ = writeln!(out, "<span class=\"name\">{name_html}</span>");
    }
    let _ = writeln!(out, "</div>");
    if show_health && let Some(status) = site.status.as_deref() {
        let _ = writeln!(
            out,
            "<span class=\"badge {}\">{}</span>",
            badge_class(status),
            badge_label(status)
        );
    }
    let _ = writeln!(out, "</div>");
    if let Some(desc) = site.description.as_deref().filter(|s| !s.is_empty()) {
        let _ = writeln!(out, "<p class=\"desc\">{}</p>", escape_html(desc));
    }
    let _ = writeln!(out, "<div class=\"meta\">");
    if show_health
        && let (Some(healthy), Some(total), Some(status)) = (
            site.healthy_backends,
            site.total_backends,
            site.status.as_deref(),
        )
        && status != "static"
    {
        let _ = writeln!(out, "<span>Backends: {healthy}/{total}</span>");
    }
    if let Some(avail) = site.availability_1h {
        let _ = writeln!(out, "<span>1h Availability: {avail:.2}%</span>");
    }
    let _ = writeln!(out, "</div></article>");
}

fn render_status_html(
    payload: &PublicStatusPayload,
    show_health: bool,
) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "<!doctype html><html lang=\"en\"><head>");
    let _ = writeln!(out, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        out,
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    );
    if payload.refresh_interval_secs > 0 {
        let _ = writeln!(
            out,
            "<meta http-equiv=\"refresh\" content=\"{}\">",
            payload.refresh_interval_secs
        );
    }
    let _ = writeln!(out, "<title>{}</title>", escape_html(&payload.title));
    let _ = writeln!(
        out,
        "<style>:root{{color-scheme:light dark;--bg:#f8fafc;--card:#ffffff;--fg:#0f172a;--muted:#475569;--border:#e2e8f0;--ok:#15803d;--ok-bg:#dcfce7;--warn:#b45309;--warn-bg:#fef3c7;--down:#b91c1c;--down-bg:#fee2e2;--neutral:#475569;--neutral-bg:#f1f5f9}}@media(prefers-color-scheme:dark){{:root{{--bg:#0b1220;--card:#111a2e;--fg:#e2e8f0;--muted:#94a3b8;--border:#23304d;--ok:#4ade80;--ok-bg:rgba(34,197,94,.16);--warn:#fbbf24;--warn-bg:rgba(245,158,11,.16);--down:#f87171;--down-bg:rgba(239,68,68,.16);--neutral:#cbd5e1;--neutral-bg:#1e293b}}}}*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.5}}.wrap{{max-width:960px;margin:0 auto;padding:32px 16px}}.header{{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin-bottom:24px;padding-bottom:16px;border-bottom:1px solid var(--border)}}h1{{margin:0;font-size:1.5rem}}.sub{{margin:4px 0 0;color:var(--muted);font-size:.95rem}}.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:14px}}.card{{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px}}.card-head{{display:flex;align-items:center;justify-content:space-between;gap:10px}}.card-title{{display:flex;align-items:center;gap:8px;min-width:0}}.icon-img{{width:20px;height:20px;border-radius:4px;object-fit:contain;flex-shrink:0}}.name,.name-link{{font-weight:600;color:var(--fg);text-decoration:none;overflow-wrap:anywhere}}.name-link:hover{{text-decoration:underline}}.desc{{margin:8px 0 0;color:var(--muted);font-size:.9rem}}.meta{{display:flex;flex-wrap:wrap;gap:12px;margin-top:12px;font-size:.82rem;color:var(--muted)}}.badge{{display:inline-flex;align-items:center;padding:2px 10px;border-radius:999px;font-size:.78rem;font-weight:600;white-space:nowrap}}.ok{{color:var(--ok);background:var(--ok-bg)}}.warn{{color:var(--warn);background:var(--warn-bg)}}.down{{color:var(--down);background:var(--down-bg)}}.neutral{{color:var(--neutral);background:var(--neutral-bg)}}.empty{{padding:28px;text-align:center;color:var(--muted);background:var(--card);border:1px dashed var(--border);border-radius:10px}}</style></head><body><main class=\"wrap\">"
    );
    let _ = writeln!(out, "<header class=\"header\"><div>");
    let _ = writeln!(out, "<h1>{}</h1>", escape_html(&payload.title));
    if !payload.description.is_empty() {
        let _ = writeln!(
            out,
            "<p class=\"sub\">{}</p>",
            escape_html(&payload.description)
        );
    }
    let _ = writeln!(out, "</div>");
    if let Some(status) = payload.status.as_deref() {
        let _ = writeln!(
            out,
            "<span class=\"badge {}\">{}</span>",
            badge_class(status),
            badge_label(status)
        );
    }
    let _ = writeln!(out, "</header>");
    if payload.sites.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"empty\">No public services are currently listed.</div>"
        );
    } else {
        let _ = writeln!(out, "<section class=\"grid\">");
        for site in &payload.sites {
            append_site_card_html(&mut out, site, show_health);
        }
        let _ = writeln!(out, "</section>");
    }
    let _ = writeln!(out, "</main></body></html>");
    out
}

fn wants_json_response(session: &Session) -> bool {
    let req_header = session.req_header();
    if let Some(query) = req_header.uri.query() {
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k == "format" {
                if v.eq_ignore_ascii_case("json") {
                    return true;
                }
                if v.eq_ignore_ascii_case("html") {
                    return false;
                }
            }
        }
    }
    req_header
        .headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| {
            accept.to_ascii_lowercase().contains("application/json")
        })
}

#[async_trait]
impl Plugin for StatusPage {
    #[inline]
    fn config_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.hash_value)
    }

    #[inline]
    fn step(&self) -> PluginStep {
        self.plugin_step
    }

    async fn handle_request(
        &self,
        step: PluginStep,
        session: &mut Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<RequestPluginResult> {
        if step != self.plugin_step {
            return Ok(RequestPluginResult::Skipped);
        }
        if session.req_header().uri.path() != self.path {
            return Ok(RequestPluginResult::Skipped);
        }
        if !matches!(session.req_header().method, Method::GET | Method::HEAD) {
            return Ok(RequestPluginResult::Respond(HttpResponse {
                status: StatusCode::METHOD_NOT_ALLOWED,
                ..Default::default()
            }));
        }

        let sites = match self
            .runtime
            .upgrade()
            .or_else(ProxyRuntime::try_process_default)
        {
            Some(rt) => {
                match build_portal_sites_for_manager(
                    rt.config_manager(),
                    Some(&rt.upstream_provider()),
                    false,
                )
                .await
                {
                    Ok(sites) => sites,
                    Err(err) => {
                        return Ok(RequestPluginResult::Respond(
                            HttpResponse::unknown_error(err),
                        ));
                    },
                }
            },
            None => Vec::new(),
        };

        let mut resp = if wants_json_response(session) {
            self.render_json_response(&sites)
        } else {
            self.render_html_response(&sites)
        };
        if session.req_header().method == Method::HEAD {
            resp.body = Bytes::new();
        }
        ctx.state.status = Some(resp.status);
        Ok(RequestPluginResult::Respond(resp))
    }
}

/// Registers the built-in `status_page` plugin into the global factory.
pub(super) fn register() {
    if let Err(err) = get_plugin_factory()
        .register(CATEGORY, |params| Ok(Arc::new(StatusPage::new(params)?)))
    {
        warn!(target: LOG_TARGET, error = %err, "register status_page plugin fail");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_performance::EntityTraffic;
    use pretty_assertions::assert_eq;

    fn sample_config() -> PingapConfig {
        let mut config = PingapConfig::default();
        config.locations.insert(
            "public-api".to_string(),
            LocationConf {
                upstream: Some("secret-backend-pool".to_string()),
                path: Some("/api".to_string()),
                portal_show: Some(true),
                portal_name: Some("Public API".to_string()),
                portal_description: Some(
                    "Core <script>alert(1)</script> endpoint".to_string(),
                ),
                portal_icon: Some("globe".to_string()),
                portal_url: Some("https://api.example.com".to_string()),
                ..Default::default()
            },
        );
        config.locations.insert(
            "static-docs".to_string(),
            LocationConf {
                upstream: None,
                portal_show: Some(true),
                portal_name: Some("Developer Docs".to_string()),
                portal_url: Some("/docs".to_string()),
                ..Default::default()
            },
        );
        config.locations.insert(
            "internal-admin-hidden".to_string(),
            LocationConf {
                upstream: Some("secret-backend-pool".to_string()),
                portal_show: Some(false),
                portal_name: Some("Hidden Admin".to_string()),
                ..Default::default()
            },
        );
        config.locations.insert(
            "default-unlisted".to_string(),
            LocationConf {
                upstream: Some("secret-backend-pool".to_string()),
                ..Default::default()
            },
        );
        config
    }

    #[test]
    fn test_status_page_config_validation_and_unread_keys() {
        let ok = StatusPage::new(
            &toml::from_str::<PluginConf>(
                r#"
                category = "status_page"
                path = "/status/"
                refresh_interval = "15s"
                title = "Gateway Status"
                "#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!("/status", ok.path);
        assert_eq!(Duration::from_secs(15), ok.refresh_interval);
        assert_eq!("Gateway Status", ok.title);
        assert_eq!(true, ok.show_health);
        assert_eq!(true, ok.show_availability);

        let wrong_bool = StatusPage::new(
            &toml::from_str::<PluginConf>(r#"show_health = "yes""#).unwrap(),
        );
        assert!(wrong_bool.is_err());

        let wrong_interval = StatusPage::new(
            &toml::from_str::<PluginConf>(r#"refresh_interval = 10"#).unwrap(),
        );
        assert!(wrong_interval.is_err());

        let zero_interval = StatusPage::new(
            &toml::from_str::<PluginConf>(r#"refresh_interval = "0s""#)
                .unwrap(),
        );
        assert!(zero_interval.is_err());

        let bad_path = StatusPage::new(
            &toml::from_str::<PluginConf>(r#"path = "status""#).unwrap(),
        );
        assert!(bad_path.is_err());

        let bad_step = StatusPage::new(
            &toml::from_str::<PluginConf>(r#"step = "response""#).unwrap(),
        );
        assert!(bad_step.is_err());

        let conf = toml::from_str::<PluginConf>(
            r#"
            category = "status_page"
            path = "/status"
            bogus_option = true
            "#,
        )
        .unwrap();
        assert_eq!(vec!["unknown key \"bogus_option\""], unread_keys(&conf));
    }

    #[test]
    fn test_portal_builder_status_availability_and_include_all() {
        let config = sample_config();
        let mut upstream_health = HashMap::new();
        upstream_health.insert(
            "secret-backend-pool".to_string(),
            UpstreamHealthyStatus {
                healthy: 1,
                total: 2,
                unhealthy_backends: vec!["10.42.99.88:8443".to_string()],
            },
        );
        let mut traffic = TrafficSnapshot::default();
        traffic.locations.insert(
            "public-api".to_string(),
            EntityTraffic {
                requests: vec![100, 100],
                status_5xx: vec![1, 1],
                ..Default::default()
            },
        );

        let public_only =
            build_portal_sites(&config, &upstream_health, &traffic, false);
        assert_eq!(2, public_only.len());
        assert_eq!("Public API", public_only[0].name);
        assert_eq!("degraded", public_only[0].status);
        assert_eq!(1, public_only[0].healthy_backends);
        assert_eq!(2, public_only[0].total_backends);
        assert_eq!(Some(99.0), public_only[0].availability_1h);
        assert_eq!("static", public_only[1].status);
        assert_eq!(None, public_only[1].availability_1h);

        let all = build_portal_sites(&config, &upstream_health, &traffic, true);
        assert_eq!(4, all.len());
    }

    #[test]
    fn test_status_page_security_invariant_no_internal_leaks() {
        let config = sample_config();
        let mut upstream_health = HashMap::new();
        upstream_health.insert(
            "secret-backend-pool".to_string(),
            UpstreamHealthyStatus {
                healthy: 2,
                total: 2,
                unhealthy_backends: vec!["10.42.99.88:8443".to_string()],
            },
        );
        let mut traffic = TrafficSnapshot::default();
        traffic.locations.insert(
            "public-api".to_string(),
            EntityTraffic {
                requests: vec![1000],
                status_5xx: vec![0],
                ..Default::default()
            },
        );
        let sites =
            build_portal_sites(&config, &upstream_health, &traffic, false);

        let plugin = StatusPage::new(
            &toml::from_str::<PluginConf>(
                r#"
                category = "status_page"
                title = "Edge <Status>"
                description = "Live Services"
                refresh_interval = "30s"
                "#,
            )
            .unwrap(),
        )
        .unwrap();

        let html_resp = plugin.render_html_response(&sites);
        let html = String::from_utf8(html_resp.body.to_vec()).unwrap();
        assert!(html.contains("Public API"), "{html}");
        assert!(html.contains("Developer Docs"), "{html}");
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        for forbidden in [
            "secret-backend-pool",
            "10.42.99.88",
            "8443",
            "internal-admin-hidden",
            "Hidden Admin",
            "default-unlisted",
        ] {
            assert!(
                !html.contains(forbidden),
                "HTML leaked forbidden {forbidden:?}: {html}"
            );
        }

        let json_resp = plugin.render_json_response(&sites);
        let json_text = String::from_utf8(json_resp.body.to_vec()).unwrap();
        assert!(json_text.contains("Public API"), "{json_text}");
        for forbidden in [
            "secret-backend-pool",
            "10.42.99.88",
            "8443",
            "internal-admin-hidden",
            "Hidden Admin",
            "default-unlisted",
        ] {
            assert!(
                !json_text.contains(forbidden),
                "JSON leaked forbidden {forbidden:?}: {json_text}"
            );
        }
    }

    #[test]
    fn test_status_page_respects_show_health_and_availability_flags() {
        let config = sample_config();
        let mut upstream_health = HashMap::new();
        upstream_health.insert(
            "secret-backend-pool".to_string(),
            UpstreamHealthyStatus {
                healthy: 0,
                total: 2,
                unhealthy_backends: vec![],
            },
        );
        let mut traffic = TrafficSnapshot::default();
        traffic.locations.insert(
            "public-api".to_string(),
            EntityTraffic {
                requests: vec![10],
                status_5xx: vec![2],
                ..Default::default()
            },
        );
        let sites =
            build_portal_sites(&config, &upstream_health, &traffic, false);
        assert_eq!("down", sites[0].status);
        assert_eq!(Some(80.0), sites[0].availability_1h);

        let hidden = StatusPage::new(
            &toml::from_str::<PluginConf>(
                r#"
                show_health = false
                show_availability = false
                "#,
            )
            .unwrap(),
        )
        .unwrap();
        let val: serde_json::Value =
            serde_json::from_slice(&hidden.render_json_response(&sites).body)
                .unwrap();
        assert!(val.get("status").is_none());
        let first = &val["sites"][0];
        assert!(first.get("status").is_none());
        assert!(first.get("healthy_backends").is_none());
        assert!(first.get("availability_1h").is_none());
    }

    #[tokio::test]
    async fn test_portal_builder_uses_running_config_and_rejects_protocol_relative_href()
     {
        use pingap_config::new_file_config_manager;

        assert_eq!(false, is_safe_href("//evil.example.com"));
        assert_eq!(false, is_safe_href("/app\nLocation: x"));
        assert_eq!(true, is_safe_href("/app"));
        assert_eq!(true, is_safe_href("https://app.test"));
        assert_eq!("ok", badge_class("operational"));
        assert_eq!(
            "degraded",
            summarize_overall_status(&[
                PortalSite {
                    name: "s".to_string(),
                    location: "s".to_string(),
                    portal_name: None,
                    description: None,
                    portal_description: None,
                    icon: None,
                    portal_icon: None,
                    url: None,
                    portal_url: None,
                    status: "static".to_string(),
                    health: "static".to_string(),
                    healthy_backends: 0,
                    total_backends: 0,
                    availability_1h: None,
                },
                PortalSite {
                    name: "d".to_string(),
                    location: "d".to_string(),
                    portal_name: None,
                    description: None,
                    portal_description: None,
                    icon: None,
                    portal_icon: None,
                    url: None,
                    portal_url: None,
                    status: "down".to_string(),
                    health: "down".to_string(),
                    healthy_backends: 0,
                    total_backends: 1,
                    availability_1h: None,
                },
            ])
        );

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pingap.toml");
        std::fs::write(
            &file,
            r#"
[storages.portal_frag]
category = "config"
value = 'portal_show = true'

[upstreams.api]
addrs = ["127.0.0.1:8080"]

[locations.env_site]
upstream = "api"
path = "/env"
portal_name = "Env Site"
portal_url = "https://resolved.app.test"
includes = ["portal_frag"]
"#,
        )
        .unwrap();
        let manager = new_file_config_manager(&file.to_string_lossy()).unwrap();
        let running = manager
            .load_all()
            .await
            .unwrap()
            .to_running_config(MissingReference::Keep)
            .unwrap();
        manager.set_current_config(running);

        // Corrupt the on-disk TOML; public portal continues reading running config.
        std::fs::write(&file, "[[[broken toml").unwrap();

        let sites = build_portal_sites_for_manager(&manager, None, false)
            .await
            .unwrap();
        assert_eq!(1, sites.len());
        assert_eq!("Env Site", sites[0].name);
        assert_eq!(Some("https://resolved.app.test".to_string()), sites[0].url);
    }

    #[test]
    fn test_status_page_icon_rendering_and_xss_guard() {
        let sites = vec![
            PortalSite {
                name: "ImgHTTPS".to_string(),
                location: "img1".to_string(),
                portal_name: None,
                description: None,
                portal_description: None,
                icon: Some(
                    "https://cdn.example.com/icon.png?a=1&b=2".to_string(),
                ),
                portal_icon: None,
                url: None,
                portal_url: None,
                status: "healthy".to_string(),
                health: "healthy".to_string(),
                healthy_backends: 1,
                total_backends: 1,
                availability_1h: None,
            },
            PortalSite {
                name: "ImgRel".to_string(),
                location: "img2".to_string(),
                portal_name: None,
                description: None,
                portal_description: None,
                icon: Some("/assets/logo.svg".to_string()),
                portal_icon: None,
                url: None,
                portal_url: None,
                status: "healthy".to_string(),
                health: "healthy".to_string(),
                healthy_backends: 1,
                total_backends: 1,
                availability_1h: None,
            },
            PortalSite {
                name: "Emoji".to_string(),
                location: "emoji".to_string(),
                portal_name: None,
                description: None,
                portal_description: None,
                icon: Some("🚀".to_string()),
                portal_icon: None,
                url: None,
                portal_url: None,
                status: "static".to_string(),
                health: "static".to_string(),
                healthy_backends: 0,
                total_backends: 0,
                availability_1h: None,
            },
            PortalSite {
                name: "UnsafeJs".to_string(),
                location: "js".to_string(),
                portal_name: None,
                description: None,
                portal_description: None,
                icon: Some("javascript:alert(1)".to_string()),
                portal_icon: None,
                url: None,
                portal_url: None,
                status: "static".to_string(),
                health: "static".to_string(),
                healthy_backends: 0,
                total_backends: 0,
                availability_1h: None,
            },
            PortalSite {
                name: "UnsafeProtoRel".to_string(),
                location: "proto".to_string(),
                portal_name: None,
                description: None,
                portal_description: None,
                icon: Some("//evil.example.com/x.png".to_string()),
                portal_icon: None,
                url: None,
                portal_url: None,
                status: "static".to_string(),
                health: "static".to_string(),
                healthy_backends: 0,
                total_backends: 0,
                availability_1h: None,
            },
        ];

        let plugin = StatusPage::new(
            &toml::from_str::<PluginConf>(r#"category = "status_page""#)
                .unwrap(),
        )
        .unwrap();
        let html = String::from_utf8(
            plugin.render_html_response(&sites).body.to_vec(),
        )
        .unwrap();

        assert!(
            html.contains(".icon-img{width:20px;height:20px;border-radius:4px;object-fit:contain;flex-shrink:0}"),
            "{html}"
        );
        assert!(
            html.contains(
                r#"<img class="icon-img" src="https://cdn.example.com/icon.png?a=1&amp;b=2" alt="" aria-hidden="true">"#
            ),
            "{html}"
        );
        assert!(
            html.contains(
                r#"<img class="icon-img" src="/assets/logo.svg" alt="" aria-hidden="true">"#
            ),
            "{html}"
        );
        assert!(
            html.contains(r#"<span class="icon" aria-hidden="true">🚀</span>"#),
            "{html}"
        );
        assert!(
            html.contains(
                r#"<span class="icon" aria-hidden="true">javascript:alert(1)</span>"#
            ),
            "{html}"
        );
        assert!(
            html.contains(
                r#"<span class="icon" aria-hidden="true">//evil.example.com/x.png</span>"#
            ),
            "{html}"
        );
        assert!(!html.contains(r#"src="javascript:"#), "{html}");
        assert!(!html.contains(r#"src="//evil.example.com"#), "{html}");
    }
}
