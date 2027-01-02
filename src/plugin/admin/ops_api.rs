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

//! Admin operational endpoints: certificates, local CA, traffic, upstreams,
//! docker containers, cache lookup/purge, webhooks, portal, and config convert.

use super::router::{config_error_response, get_request_body, query_param};
use super::{AdminServe, ErrorResponse};
use http::StatusCode;
use pingap_config::{BasicConf, ConfigManager, PingapConfig, PingapTomlConfig};
use pingap_core::HttpResponse;
use pingora::proxy::Session;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// What `/certificates` says of a loaded certificate.
///
/// The certificate itself was written out, its chain and its private key
/// among the fields: a key that the configuration only names the file of
/// was read from that file and handed to whoever asked.
#[derive(Serialize)]
pub(super) struct CertificateInfo<'a> {
    domains: &'a [String],
    acme: Option<&'a str>,
    not_after: i64,
    not_before: i64,
    issuer: &'a str,
    issuer_cn: String,
    is_ca: bool,
    ocsp_stapling: bool,
    ocsp_stapled: bool,
    chain_count: usize,
    renewal_days: i64,
}

fn extract_issuer_cn(info: &pingap_certificate::Certificate) -> String {
    let cn = info.get_issuer_common_name();
    if !cn.is_empty() {
        return cn;
    }
    if let Some(org) = info.issuer.split(',').find_map(|part| {
        part.trim().strip_prefix("O=").filter(|v| !v.is_empty())
    }) {
        return org.to_string();
    }
    info.issuer.clone()
}

/// What `/certificates` answers with: the loaded certificates by name.
pub(super) fn certificate_infos(
    certificates: &pingap_certificate::DynamicCertificates,
) -> HashMap<&String, CertificateInfo<'_>> {
    let now = pingap_core::now_sec() as i64;
    certificates
        .iter()
        .filter_map(|(name, certificate)| {
            let info = certificate.info.as_ref()?;
            let name = certificate.name.as_ref().unwrap_or(name);
            let ocsp_stapled = certificate
                .certificate
                .as_ref()
                .is_some_and(|loaded| loaded.has_staple(now));
            Some((
                name,
                CertificateInfo {
                    domains: &info.domains,
                    acme: info.acme.as_deref(),
                    not_after: info.not_after,
                    not_before: info.not_before,
                    issuer: &info.issuer,
                    issuer_cn: extract_issuer_cn(info),
                    is_ca: certificate.is_ca,
                    ocsp_stapling: certificate.ocsp.is_some(),
                    ocsp_stapled,
                    chain_count: certificate.chain_certificates.len(),
                    renewal_days: info.renewal_margin(certificate.buffer_days)
                        / 86_400,
                },
            ))
        })
        .collect()
}

pub(in crate::plugin) fn certificates_json(
    provider: Option<&dyn pingap_certificate::CertificateProvider>,
) -> serde_json::Value {
    let certificates = provider.map(|p| p.list()).unwrap_or_default();
    serde_json::to_value(certificate_infos(&certificates))
        .unwrap_or_else(|_| json!({}))
}

#[derive(Deserialize, Default)]
struct TestWebhookRequest {
    webhook: Option<String>,
    webhook_type: Option<String>,
    webhook_headers: Option<Vec<String>>,
    webhook_secret: Option<String>,
    webhook_template: Option<String>,
}

fn webhook_test_error_status(err: &str) -> StatusCode {
    let lower = err.to_ascii_lowercase();
    if lower.contains("empty")
        || lower.contains("invalid")
        || lower.contains("header")
        || lower.contains("template")
        || lower.contains("secret")
        || lower.contains("missing chat_id")
    {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::BAD_GATEWAY
    }
}

fn normalize_optional_str(raw: String) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn normalize_optional_vec(values: Vec<String>) -> Option<Vec<String>> {
    let cleaned: Vec<String> = values
        .into_iter()
        .map(|val| val.trim().to_string())
        .filter(|val| !val.is_empty())
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn set_toml_opt_str(
    table: &mut toml::map::Map<String, toml::Value>,
    key: &str,
    val: Option<String>,
) {
    if let Some(raw) = val {
        if let Some(clean) = normalize_optional_str(raw) {
            table.insert(key.to_string(), toml::Value::String(clean));
        } else {
            table.remove(key);
        }
    }
}

fn apply_webhook_test_overrides(
    toml_cfg: &mut PingapTomlConfig,
    req: TestWebhookRequest,
) {
    let basic_val = toml_cfg
        .basic
        .get_or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let Some(table) = basic_val.as_table_mut() else {
        return;
    };
    set_toml_opt_str(table, "webhook", req.webhook);
    set_toml_opt_str(table, "webhook_type", req.webhook_type);
    if let Some(values) = req.webhook_headers {
        if let Some(cleaned) = normalize_optional_vec(values) {
            table.insert(
                "webhook_headers".to_string(),
                toml::Value::Array(
                    cleaned.into_iter().map(toml::Value::String).collect(),
                ),
            );
        } else {
            table.remove("webhook_headers");
        }
    }
    set_toml_opt_str(table, "webhook_secret", req.webhook_secret);
    set_toml_opt_str(table, "webhook_template", req.webhook_template);
}

fn validate_telegram_test_url(
    parsed: &url::Url,
) -> std::result::Result<(), String> {
    let mut has_chat_id = false;
    for (key, value) in parsed.query_pairs() {
        let trimmed = value.trim();
        if key == "chat_id" && !trimmed.is_empty() {
            has_chat_id = true;
        } else if key == "message_thread_id" && !trimmed.is_empty() {
            trimmed.parse::<i64>().map_err(|_| {
                "invalid telegram message_thread_id".to_string()
            })?;
        }
    }
    if !has_chat_id {
        return Err("invalid telegram webhook url: missing chat_id".to_string());
    }
    Ok(())
}

fn validate_webhook_test_target(
    basic: &BasicConf,
) -> std::result::Result<(), String> {
    let raw_url = basic.webhook.as_deref().map(str::trim).unwrap_or("");
    if raw_url.is_empty() {
        return Err("webhook url is empty".to_string());
    }
    let parsed = url::Url::parse(raw_url)
        .map_err(|_| "invalid webhook url".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none_or(str::is_empty)
    {
        return Err(
            "invalid webhook url: expected http or https host".to_string()
        );
    }
    let kind = basic
        .webhook_type
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    if kind.eq_ignore_ascii_case("telegram") {
        validate_telegram_test_url(&parsed)?;
    } else if pingap_core::is_ntfy_notification(kind) {
        let _ = pingap_core::parse_ntfy_url(raw_url)?;
    }
    Ok(())
}

fn prepare_webhook_test_basic(
    mut toml_cfg: PingapTomlConfig,
    req: TestWebhookRequest,
) -> std::result::Result<BasicConf, String> {
    apply_webhook_test_overrides(&mut toml_cfg, req);
    let basic_only = PingapTomlConfig {
        basic: toml_cfg.basic,
        ..Default::default()
    };
    let running = basic_only
        .to_running_config(pingap_config::MissingReference::Refuse)
        .map_err(|e| format!("invalid webhook configuration reference: {e}"))?;
    validate_webhook_test_target(&running.basic)?;
    let _ = crate::webhook::build_test_sender(&running.basic)?;
    Ok(running.basic)
}

pub(super) async fn test_webhook_response(
    plugin: &AdminServe,
    session: &mut Session,
) -> HttpResponse {
    let body = match get_request_body(session).await {
        Ok(buf) => buf,
        Err(err) => return config_error_response(&err),
    };
    let req: TestWebhookRequest = if body.is_empty() {
        TestWebhookRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return HttpResponse::try_from_json_status(
                    &ErrorResponse {
                        message: err.to_string(),
                    },
                    StatusCode::BAD_REQUEST,
                )
                .unwrap_or_else(|_| {
                    HttpResponse::unknown_error("Json serde fail")
                });
            },
        }
    };
    let toml_cfg = plugin.manager.load_all().await.unwrap_or_default();
    let basic = match tokio::task::spawn_blocking(move || {
        prepare_webhook_test_basic(toml_cfg, req)
    })
    .await
    {
        Ok(Ok(basic)) => basic,
        Ok(Err(message)) => {
            return HttpResponse::try_from_json_status(
                &ErrorResponse { message },
                StatusCode::BAD_REQUEST,
            )
            .unwrap_or_else(|_| {
                HttpResponse::unknown_error("Json serde fail")
            });
        },
        Err(err) => {
            return HttpResponse::unknown_error(err.to_string());
        },
    };
    match crate::webhook::send_test_webhook(Some(&basic)).await {
        Ok(()) => HttpResponse::try_from_json(&json!({ "ok": true }))
            .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")),
        Err(err) => HttpResponse::try_from_json_status(
            &ErrorResponse {
                message: err.clone(),
            },
            webhook_test_error_status(&err),
        )
        .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")),
    }
}

pub(super) async fn local_ca_cert_response(
    ca_dir: Option<std::path::PathBuf>,
) -> HttpResponse {
    let res = tokio::task::spawn_blocking(move || {
        let dir =
            ca_dir.unwrap_or_else(pingap_certificate::default_local_ca_dir);
        let (pem, _key_pem) = pingap_certificate::ensure_local_ca(&dir)?;
        let instructions = pingap_certificate::local_ca_trust_instructions(
            &dir.join("rootCA.pem"),
        );
        Ok::<_, pingap_certificate::Error>((pem, instructions))
    })
    .await;
    match res {
        Ok(Ok((pem, instructions))) => HttpResponse::try_from_json(&json!({
            "pem": pem,
            "instructions": instructions,
        }))
        .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")),
        Ok(Err(err)) => HttpResponse::unknown_error(err.to_string()),
        Err(err) => HttpResponse::unknown_error(err.to_string()),
    }
}

pub(super) async fn portal_response(
    manager: &ConfigManager,
    upstream_provider: Option<&Arc<dyn pingap_upstream::UpstreamProvider>>,
    session: &Session,
) -> HttpResponse {
    let include_all =
        query_param(session.req_header().uri.query(), "include_all")
            .is_some_and(|val| {
                let trimmed = val.trim();
                trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
            });
    match super::super::status_page::build_portal_sites_for_manager(
        manager,
        upstream_provider,
        include_all,
    )
    .await
    {
        Ok(sites) => HttpResponse::try_from_json(&json!({ "sites": sites }))
            .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")),
        Err(message) => HttpResponse::try_from_json_status(
            &ErrorResponse { message },
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")),
    }
}

#[derive(Serialize)]
struct BackendStatusDetail {
    addr: String,
    healthy: bool,
    circuit_state: &'static str,
    failure_rate_percent: f64,
    rps: f64,
    total_requests: u64,
}

#[derive(Serialize)]
struct UpstreamStatusEntry {
    name: String,
    healthy: u32,
    total: u32,
    processing: i32,
    connected: Option<i32>,
    backends: Vec<BackendStatusDetail>,
}

#[derive(Serialize)]
struct UpstreamsStatusResponse {
    control_panel: bool,
    upstreams: Vec<UpstreamStatusEntry>,
}

pub(in crate::plugin) fn admin_traffic_snapshot(
    window: pingap_performance::TrafficWindow,
) -> pingap_performance::TrafficSnapshot {
    let mut snap = pingap_performance::traffic_snapshot_for(window);
    snap.control_panel = crate::validate::is_control_panel();
    let (persistence_enabled, persisted_path) =
        crate::process::traffic_persistence_meta();
    snap.persistence_enabled = persistence_enabled;
    snap.persisted_path = persisted_path;
    snap
}

pub(super) fn clear_traffic_response() -> HttpResponse {
    match crate::process::clear_traffic_all() {
        Ok(()) => HttpResponse::try_from_json(&json!({
            "cleared": true,
            "memory_bytes": pingap_performance::traffic_memory_bytes(),
        }))
        .unwrap_or(HttpResponse::unknown_error("Json serde fail")),
        Err(err) => HttpResponse::unknown_error(err),
    }
}

pub(super) fn circuit_state_name(code: u8) -> &'static str {
    match code {
        1 => "open",
        2 => "half_open",
        _ => "closed",
    }
}

fn build_upstream_status(
    name: String,
    upstream: &pingap_upstream::Upstream,
) -> UpstreamStatusEntry {
    let stats = upstream.stats();
    let mut healthy = 0u32;
    let mut total = 0u32;
    let mut seen = HashSet::new();
    let mut backends = Vec::new();

    if let Some(pool) = upstream.get_backends() {
        for backend in pool.get_backend().iter() {
            let addr = backend.addr.to_string();
            seen.insert(addr.clone());
            let is_healthy = pool.ready(backend);
            total += 1;
            if is_healthy {
                healthy += 1;
            }
            let state_code =
                stats.circuit_states.get(&addr).copied().unwrap_or(0);
            let window =
                stats.backend_stats.get(&addr).copied().unwrap_or_default();
            backends.push(BackendStatusDetail {
                addr,
                healthy: is_healthy,
                circuit_state: circuit_state_name(state_code),
                failure_rate_percent: window.failure_rate_percent,
                rps: window.rps,
                total_requests: window.total_requests,
            });
        }
    }

    let mut extra_addrs: Vec<String> = stats
        .circuit_states
        .keys()
        .chain(stats.backend_stats.keys())
        .filter(|addr| !seen.contains(addr.as_str()))
        .cloned()
        .collect();
    extra_addrs.sort();
    extra_addrs.dedup();
    for addr in extra_addrs {
        let state_code = stats.circuit_states.get(&addr).copied().unwrap_or(0);
        let window =
            stats.backend_stats.get(&addr).copied().unwrap_or_default();
        backends.push(BackendStatusDetail {
            addr,
            healthy: false,
            circuit_state: circuit_state_name(state_code),
            failure_rate_percent: window.failure_rate_percent,
            rps: window.rps,
            total_requests: window.total_requests,
        });
    }

    UpstreamStatusEntry {
        name,
        healthy,
        total,
        processing: stats.processing,
        connected: stats.connected,
        backends,
    }
}

pub(in crate::plugin) fn upstreams_status_json(
    provider: Option<&dyn pingap_upstream::UpstreamProvider>,
) -> serde_json::Value {
    let mut list = provider.map(|p| p.list()).unwrap_or_default();
    list.sort_by(|(a, _), (b, _)| a.cmp(b));
    let upstreams = list
        .into_iter()
        .map(|(name, upstream)| build_upstream_status(name, &upstream))
        .collect();
    serde_json::to_value(&UpstreamsStatusResponse {
        control_panel: crate::validate::is_control_panel(),
        upstreams,
    })
    .unwrap_or_else(|_| json!({ "control_panel": false, "upstreams": [] }))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct AdminDockerContainer {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) image: String,
    pub(super) state: String,
    pub(super) status: String,
    pub(super) ports: Vec<pingap_discovery::LocalDockerPort>,
    pub(super) network_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) labels: Option<std::collections::BTreeMap<String, String>>,
    pub(super) suggested_upstream: Option<String>,
    pub(super) matched_upstreams: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct DockerContainersResponse {
    pub(super) available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) error: Option<String>,
    pub(super) containers: Vec<AdminDockerContainer>,
}

fn format_docker_endpoint(host: &str, port: u16) -> String {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return std::net::SocketAddr::new(ip, port).to_string();
    }
    format!("{host}:{port}")
}

fn container_candidate_endpoints(
    container: &pingap_discovery::LocalDockerContainer,
) -> std::collections::HashSet<String> {
    let mut endpoints = std::collections::HashSet::new();
    if let Some(suggested) = &container.suggested_upstream {
        endpoints.insert(suggested.clone());
    }
    for port in &container.ports {
        if let Some(public_port) = port.public_port.filter(|p| *p > 0) {
            endpoints.insert(format!("127.0.0.1:{public_port}"));
            if let Some(ip) = port.ip.as_deref().map(str::trim).filter(|ip| {
                !ip.is_empty() && !matches!(*ip, "0.0.0.0" | "::" | "[::]")
            }) {
                endpoints.insert(format_docker_endpoint(ip, public_port));
            }
        }
        if port.private_port > 0 {
            for net_ip in &container.network_ips {
                endpoints
                    .insert(format_docker_endpoint(net_ip, port.private_port));
            }
        }
    }
    endpoints
}

fn strip_upstream_addr_weight(raw: &str) -> Option<&str> {
    raw.split_whitespace()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn find_matched_upstreams(
    container: &pingap_discovery::LocalDockerContainer,
    config: &PingapConfig,
) -> Vec<String> {
    let candidates = container_candidate_endpoints(container);
    if candidates.is_empty() {
        return vec![];
    }
    let mut matched: Vec<String> = config
        .upstreams
        .iter()
        .filter(|(_, upstream)| {
            upstream.addrs.iter().any(|addr| {
                strip_upstream_addr_weight(addr)
                    .is_some_and(|endpoint| candidates.contains(endpoint))
            })
        })
        .map(|(name, _)| name.clone())
        .collect();
    matched.sort();
    matched
}

pub(super) async fn query_docker_containers_for_config(
    socket_override: Option<&str>,
    config: &PingapConfig,
    read_only: bool,
) -> DockerContainersResponse {
    match pingap_discovery::list_local_docker_containers(socket_override).await
    {
        Ok(list) => {
            let containers = list
                .into_iter()
                .map(|container| {
                    let matched_upstreams =
                        find_matched_upstreams(&container, config);
                    AdminDockerContainer {
                        id: container.id,
                        name: container.name,
                        image: container.image,
                        state: container.state,
                        status: container.status,
                        ports: container.ports,
                        network_ips: container.network_ips,
                        labels: (!read_only).then_some(container.labels),
                        suggested_upstream: container.suggested_upstream,
                        matched_upstreams,
                    }
                })
                .collect();
            DockerContainersResponse {
                available: true,
                error: None,
                containers,
            }
        },
        Err(err) => DockerContainersResponse {
            available: false,
            error: Some(err.to_string()),
            containers: vec![],
        },
    }
}

pub(super) async fn docker_containers_response(
    manager: &ConfigManager,
    read_only: bool,
) -> HttpResponse {
    let stored_config = match manager.load_all().await {
        Ok(doc) if !doc.upstreams.as_ref().is_none_or(|map| map.is_empty()) => {
            tokio::task::spawn_blocking(move || {
                doc.to_running_config(pingap_config::MissingReference::Keep)
            })
            .await
            .ok()
            .and_then(|res| res.ok())
        },
        _ => None,
    };
    let current = manager.get_current_config();
    let config_ref = stored_config.as_ref().unwrap_or(current.as_ref());
    let payload =
        query_docker_containers_for_config(None, config_ref, read_only).await;
    HttpResponse::try_from_json(&payload)
        .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
}

pub(super) async fn lookup_cache_response(
    manager: &ConfigManager,
    session: &mut Session,
    read_only: bool,
) -> pingora::Result<HttpResponse> {
    let buf = get_request_body(session).await?;
    let req: super::super::admin_cache::CacheLookupRequest =
        if buf.iter().all(u8::is_ascii_whitespace) {
            super::super::admin_cache::CacheLookupRequest::default()
        } else {
            serde_json::from_slice(&buf)
                .map_err(|e| pingap_core::new_internal_error(400, e))?
        };
    let val = super::super::admin_cache::execute_cache_lookup(
        manager, req, read_only,
    )
    .await
    .map_err(|e| pingap_core::new_internal_error(400, e))?;
    HttpResponse::try_from_json(&val)
}

pub(super) async fn purge_cache_response(
    manager: &ConfigManager,
    session: &mut Session,
) -> pingora::Result<HttpResponse> {
    let buf = get_request_body(session).await?;
    let req: super::super::admin_cache::CachePurgeRequest =
        if buf.iter().all(u8::is_ascii_whitespace) {
            super::super::admin_cache::CachePurgeRequest::default()
        } else {
            serde_json::from_slice(&buf)
                .map_err(|e| pingap_core::new_internal_error(400, e))?
        };
    let val = super::super::admin_cache::execute_cache_purge(manager, req)
        .await
        .map_err(|e| pingap_core::new_internal_error(400, e))?;
    HttpResponse::try_from_json(&val)
}

#[derive(Deserialize)]
struct ConvertConfigRequest {
    format: String,
    content: String,
    #[serde(default)]
    files: std::collections::BTreeMap<String, String>,
}

#[derive(Serialize)]
struct ConvertConfigResponse {
    toml: String,
    warnings: Vec<String>,
}

pub(in crate::plugin) fn convert_config_from_bytes(
    buf: &[u8],
) -> std::result::Result<HttpResponse, pingora::BError> {
    let params: ConvertConfigRequest = serde_json::from_slice(buf)
        .map_err(|e| pingap_core::new_internal_error(400, e))?;
    let format = params.format.trim().to_ascii_lowercase();
    let converted = match format.as_str() {
        "nginx" => {
            if params.files.is_empty() {
                pingap_config::import::convert_nginx_to_toml(&params.content)
            } else {
                pingap_config::import::convert_nginx_with_files_to_toml(
                    &params.content,
                    &params.files,
                )
            }
        },
        "caddy" | "caddyfile" => {
            if params.files.is_empty() {
                pingap_config::import::convert_caddy_to_toml(&params.content)
            } else {
                pingap_config::import::convert_caddy_with_files_to_toml(
                    &params.content,
                    &params.files,
                )
            }
        },
        _ => {
            return Err(pingap_core::new_internal_error(
                400,
                format!("Unsupported import format: {}", params.format),
            ));
        },
    }
    .map_err(|e| pingap_core::new_internal_error(400, e))?;

    Ok(HttpResponse::try_from_json(&ConvertConfigResponse {
        toml: converted.toml,
        warnings: converted.warnings,
    })
    .unwrap_or(HttpResponse::unknown_error("Json serde fail")))
}

pub(super) async fn convert_config_response(
    session: &mut Session,
) -> std::result::Result<HttpResponse, pingora::BError> {
    let buf = get_request_body(session).await?;
    convert_config_from_bytes(&buf)
}
