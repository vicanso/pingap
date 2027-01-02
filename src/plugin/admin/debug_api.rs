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

//! Route-match simulator and recent diagnostic events endpoints.

use super::AdminServe;
use super::router::get_request_body;
use crate::runtime::order_location_names;
use ahash::AHashMap;
use http::header;
use pingap_config::{LocationConf, PingapConfig};
use pingap_core::{
    HttpResponse, LocationInstance, RecentEventKind, get_host, normalize_path,
    recent_events,
};
use pingap_location::{Location, ServerLocationRoute};
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use urlencoding::decode;

#[derive(Deserialize, Default)]
struct RouteMatchRequest {
    server: Option<String>,
    method: Option<String>,
    host: Option<String>,
    path: String,
    query: Option<String>,
    #[serde(alias = "cookies")]
    cookie: Option<String>,
    headers: Option<HashMap<String, String>>,
}

#[derive(Serialize)]
struct MatchedRouteDetail {
    name: String,
    weight: u16,
    upstream: String,
    fallback_upstream: String,
    plugins: Vec<String>,
    rewritten_uri: Option<String>,
}

#[derive(Serialize)]
struct RouteCandidateResult {
    name: String,
    weight: u16,
    matched: bool,
    host_path_matched: bool,
    conditions_matched: bool,
    reason: &'static str,
    upstream: String,
    plugins: Vec<String>,
}

#[derive(Serialize)]
struct RouteMatchResponse {
    server: String,
    normalized_path: String,
    matched: Option<MatchedRouteDetail>,
    candidates: Vec<RouteCandidateResult>,
}

fn resolve_simulation_server(
    config: &PingapConfig,
    requested: Option<&str>,
) -> std::result::Result<String, pingora::BError> {
    if let Some(name) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        if config.servers.contains_key(name) {
            return Ok(name.to_string());
        }
        return Err(pingap_core::new_internal_error(
            400,
            format!("Server \"{name}\" not found"),
        ));
    }
    let mut names: Vec<&String> = config.servers.keys().collect();
    names.sort();
    names.first().map(|s| (*s).clone()).ok_or_else(|| {
        pingap_core::new_internal_error(400, "No server configured")
    })
}

fn build_fallback_route(
    server_name: &str,
    config: &PingapConfig,
) -> Option<ServerLocationRoute> {
    let server = config.servers.get(server_name)?;
    let raw_items = server.locations.as_deref().unwrap_or_default();
    let items = order_location_names(raw_items, &config.locations);
    Some(ServerLocationRoute::build(items, |loc_name| {
        let conf = config.locations.get(loc_name)?;
        Location::new(loc_name, conf).ok().map(Arc::new)
    }))
}

fn build_synthetic_request(
    req: &RouteMatchRequest,
) -> std::result::Result<(RequestHeader, String), pingora::BError> {
    let method = req
        .method
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let raw_path = req.path.trim();
    let path_with_slash = if raw_path.is_empty() {
        "/".to_string()
    } else if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    };
    let normalized = normalize_path(&path_with_slash).into_owned();
    let query = req
        .query
        .as_deref()
        .map(str::trim)
        .map(|q| q.trim_start_matches('?'))
        .filter(|q| !q.is_empty());
    let uri = match query {
        Some(q) => format!("{path_with_slash}?{q}"),
        None => path_with_slash,
    };
    let mut header =
        RequestHeader::build(method.as_bytes(), uri.as_bytes(), None)
            .map_err(|e| pingap_core::new_internal_error(400, e))?;
    if let Some(host) =
        req.host.as_deref().map(str::trim).filter(|h| !h.is_empty())
    {
        let _ = header.insert_header(header::HOST, host);
    }
    if let Some(cookie) = req
        .cookie
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        let _ = header.insert_header(header::COOKIE, cookie);
    }
    if let Some(extra) = &req.headers {
        for (k, v) in extra {
            if let Ok(name) =
                http::header::HeaderName::from_bytes(k.trim().as_bytes())
            {
                let _ = header.insert_header(name, v.trim());
            }
        }
    }
    Ok((header, normalized))
}

struct RouteProbe<'a> {
    host: &'a str,
    normalized_path: &'a str,
    req_header: &'a RequestHeader,
}

fn evaluate_candidate(
    name: &str,
    location: Option<&Arc<Location>>,
    weight: u16,
    indexed: bool,
    probe: &RouteProbe<'_>,
    already_matched: bool,
) -> (RouteCandidateResult, Option<MatchedRouteDetail>) {
    let Some(loc) = location else {
        return (
            RouteCandidateResult {
                name: name.to_string(),
                weight,
                matched: false,
                host_path_matched: false,
                conditions_matched: false,
                reason: "location_not_loaded",
                upstream: String::new(),
                plugins: Vec::new(),
            },
            None,
        );
    };
    let plugins: Vec<String> = loc
        .plugins
        .as_ref()
        .map(|list| list.iter().map(|s| s.to_string()).collect())
        .unwrap_or_default();
    let (host_path_matched, captures) =
        loc.match_host_path(probe.host, probe.normalized_path);
    let conditions_matched = if host_path_matched {
        loc.match_conditions(probe.req_header)
    } else {
        false
    };
    let would_match = indexed && host_path_matched && conditions_matched;
    let is_winner = would_match && !already_matched;
    let reason = if is_winner {
        "matched"
    } else if would_match {
        "shadowed_by_higher_priority"
    } else if !indexed {
        "host_not_indexed"
    } else if !host_path_matched {
        "host_or_path_mismatch"
    } else {
        "conditions_mismatch"
    };

    let matched_detail = if is_winner {
        let mut cloned = probe.req_header.clone();
        let mut vars: Option<AHashMap<String, String>> = captures;
        let rewritten_uri = match loc.rewrite(&mut cloned, &mut vars) {
            Ok(true) => Some(cloned.uri.to_string()),
            _ => None,
        };
        Some(MatchedRouteDetail {
            name: loc.name().to_string(),
            weight,
            upstream: loc.upstream().to_string(),
            fallback_upstream: loc.fallback_upstream().to_string(),
            plugins: plugins.clone(),
            rewritten_uri,
        })
    } else {
        None
    };

    (
        RouteCandidateResult {
            name: name.to_string(),
            weight,
            matched: is_winner,
            host_path_matched,
            conditions_matched,
            reason,
            upstream: loc.upstream().to_string(),
            plugins,
        },
        matched_detail,
    )
}

impl AdminServe {
    async fn active_config_for_debug(
        &self,
    ) -> std::result::Result<PingapConfig, pingora::BError> {
        let current = self.manager.get_current_config();
        if !current.servers.is_empty() {
            return Ok(current.as_ref().clone());
        }
        self.load_config(true).await
    }

    pub(in crate::plugin) async fn simulate_route_match_from_bytes(
        &self,
        buf: &[u8],
    ) -> std::result::Result<HttpResponse, pingora::BError> {
        let params: RouteMatchRequest = serde_json::from_slice(buf)
            .map_err(|e| pingap_core::new_internal_error(400, e))?;
        let config = self.active_config_for_debug().await?;
        let server =
            resolve_simulation_server(&config, params.server.as_deref())?;
        let (req_header, normalized_path) = build_synthetic_request(&params)?;
        let host = get_host(&req_header).unwrap_or_default().to_string();

        let runtime = self.runtime();
        let route = runtime
            .as_ref()
            .and_then(|rt| rt.server_locations_provider().get(&server))
            .or_else(|| build_fallback_route(&server, &config).map(Arc::new));
        let location_provider =
            runtime.as_ref().map(|rt| rt.location_provider());
        let mut matched = None;
        let mut candidates = Vec::new();
        if let Some(route) = route {
            let indexed: HashSet<usize> = route
                .host_index
                .candidate_indices(&host)
                .into_iter()
                .collect();
            for (idx, name) in route.ordered.iter().enumerate() {
                let looked_up;
                let location = match route.location(idx) {
                    Some(loc) => Some(loc),
                    None => {
                        looked_up = location_provider
                            .as_ref()
                            .and_then(|lp| lp.get(name));
                        looked_up.as_ref()
                    },
                };
                let weight = config
                    .locations
                    .get(name.as_str())
                    .map(LocationConf::get_weight)
                    .unwrap_or_default();
                let probe = RouteProbe {
                    host: &host,
                    normalized_path: &normalized_path,
                    req_header: &req_header,
                };
                let (candidate, detail) = evaluate_candidate(
                    name,
                    location,
                    weight,
                    indexed.contains(&idx),
                    &probe,
                    matched.is_some(),
                );
                if matched.is_none() {
                    matched = detail;
                }
                candidates.push(candidate);
            }
        }

        Ok(HttpResponse::try_from_json(&RouteMatchResponse {
            server,
            normalized_path,
            matched,
            candidates,
        })
        .unwrap_or(HttpResponse::unknown_error("Json serde fail")))
    }

    pub(super) async fn simulate_route_match(
        &self,
        session: &mut Session,
    ) -> std::result::Result<HttpResponse, pingora::BError> {
        let buf = get_request_body(session).await?;
        self.simulate_route_match_from_bytes(&buf).await
    }
}

fn parse_event_kind(
    raw: &str,
) -> std::result::Result<Option<RecentEventKind>, pingora::BError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "all" => Ok(None),
        "5xx" => Ok(Some(RecentEventKind::Status5xx)),
        "slow" => Ok(Some(RecentEventKind::Slow)),
        "stream_error" => Ok(Some(RecentEventKind::StreamError)),
        "dry_run" => Ok(Some(RecentEventKind::DryRun)),
        "reload_fail" => Ok(Some(RecentEventKind::ReloadFail)),
        _ => Err(pingap_core::new_internal_error(
            400,
            format!("Invalid event kind: {raw}"),
        )),
    }
}

fn parse_events_query(
    query: Option<&str>,
) -> std::result::Result<(Option<RecentEventKind>, usize), pingora::BError> {
    let mut kind = None;
    let mut limit = 100usize;
    for pair in query.unwrap_or_default().split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = decode(v).unwrap_or_default();
        if k == "kind" {
            kind = parse_event_kind(val.as_ref())?;
        } else if k == "limit" && !val.is_empty() {
            let parsed = val.parse::<usize>().map_err(|_| {
                pingap_core::new_internal_error(400, "Invalid limit")
            })?;
            limit = parsed.clamp(1, pingap_core::MAX_RECENT_EVENTS);
        }
    }
    Ok((kind, limit))
}

fn recent_events_json(
    kind: Option<RecentEventKind>,
    limit: usize,
) -> HttpResponse {
    let events =
        recent_events(kind, limit.clamp(1, pingap_core::MAX_RECENT_EVENTS));
    HttpResponse::try_from_json(&json!({ "events": events }))
        .unwrap_or(HttpResponse::unknown_error("Json serde fail"))
}

pub(in crate::plugin) fn recent_events_from_params(
    kind: Option<&str>,
    limit: Option<usize>,
) -> std::result::Result<HttpResponse, pingora::BError> {
    let parsed_kind = match kind {
        Some(raw) => parse_event_kind(raw)?,
        None => None,
    };
    Ok(recent_events_json(parsed_kind, limit.unwrap_or(100)))
}

pub(super) fn recent_events_response(
    session: &Session,
) -> std::result::Result<HttpResponse, pingora::BError> {
    let (kind, limit) = parse_events_query(session.req_header().uri.query())?;
    Ok(recent_events_json(kind, limit))
}
