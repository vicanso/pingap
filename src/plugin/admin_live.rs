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

//! Admin handlers for Live Request Tail (`/api/debug/requests*`) and Auto-Ban
//! IP management (`/api/bans*`).

use super::admin::{
    ErrorResponse, get_request_body, query_param, security_headers,
};
use bytes::Bytes;
use http::StatusCode;
use http::header::{self, HeaderName, HeaderValue};
use pingap_core::{
    BanEntry, Ctx, HTTP_HEADER_TRANSFER_CHUNKED, HttpResponse,
    LiveRequestEntry, LiveRequestFilter, MAX_LIVE_REQUESTS, NotificationData,
    NotificationLevel, ban_ip_manual, is_live_tail_active, list_active_bans,
    live_tail_sample_rate, live_tail_subscriber_count, query_live_requests,
    set_live_tail_sample_rate, subscribe_live_requests, touch_live_tail_lease,
    unban_ip,
};
use pingora::http::ResponseHeader;
use pingora::proxy::Session;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::broadcast;
use tracing::debug;

const DEFAULT_LIVE_LIMIT: usize = 100;
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const SSE_MAX_LIFETIME: Duration = Duration::from_secs(30 * 60);

#[cfg(test)]
pub(super) static LIVE_TAIL_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[derive(Serialize)]
struct LiveRequestsResponse {
    active: bool,
    subscribers: usize,
    sample_rate: u32,
    requests: Vec<LiveRequestEntry>,
}

#[derive(Serialize)]
struct BansResponse {
    bans: Vec<BanEntry>,
}

#[derive(Serialize)]
struct BanCreatedResponse {
    ban: BanEntry,
}

#[derive(Serialize)]
struct UnbanResponse {
    removed: bool,
}

#[derive(Deserialize)]
struct ManualBanPayload {
    ip: String,
    duration_secs: Option<u64>,
    reason: Option<String>,
}

fn non_empty_query(query: Option<&str>, key: &str) -> Option<String> {
    query_param(query, key)
        .map(|val| val.trim().to_string())
        .filter(|val| !val.is_empty())
}

fn apply_live_controls(
    query: Option<&str>,
    allow_sample_rate: bool,
    allow_lease: bool,
) {
    if allow_sample_rate
        && let Some(raw_rate) = non_empty_query(query, "sample_rate")
        && let Ok(rate) = raw_rate.parse::<u32>()
        && (1..=100).contains(&rate)
    {
        set_live_tail_sample_rate(rate);
    }
    if allow_lease
        && let Some(raw_lease) = non_empty_query(query, "lease_secs")
        && let Ok(secs) = raw_lease.parse::<u64>()
    {
        touch_live_tail_lease(secs);
    }
}

fn mask_live_entry(
    mut entry: LiveRequestEntry,
    read_only: bool,
) -> LiveRequestEntry {
    if read_only {
        entry.uri = pingap_config::mask_uri_query_secrets(&entry.uri);
    }
    entry
}

fn parse_live_filter(query: Option<&str>) -> LiveRequestFilter {
    let limit = non_empty_query(query, "limit")
        .and_then(|val| val.parse::<usize>().ok())
        .unwrap_or(DEFAULT_LIVE_LIMIT)
        .clamp(1, MAX_LIVE_REQUESTS);
    LiveRequestFilter {
        host: non_empty_query(query, "host"),
        status: non_empty_query(query, "status"),
        path_prefix: non_empty_query(query, "path_prefix"),
        location: non_empty_query(query, "location"),
        method: non_empty_query(query, "method"),
        limit,
    }
}

fn json_error(status: StatusCode, message: impl Into<String>) -> HttpResponse {
    HttpResponse::try_from_json_status(
        &ErrorResponse {
            message: message.into(),
        },
        status,
    )
    .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail"))
}

fn ignore_response() -> HttpResponse {
    HttpResponse {
        status: StatusCode::from_u16(999)
            .expect("999 is a valid HTTP sentinel status"),
        ..Default::default()
    }
}

/// `GET /api/debug/requests` handler.
pub(super) fn handle_get_requests(
    query: Option<&str>,
    read_only: bool,
) -> HttpResponse {
    apply_live_controls(query, !read_only, true);
    let filter = parse_live_filter(query);
    let requests = query_live_requests(&filter)
        .into_iter()
        .map(|entry| mask_live_entry(entry, read_only))
        .collect();
    let payload = LiveRequestsResponse {
        active: is_live_tail_active(),
        subscribers: live_tail_subscriber_count(),
        sample_rate: live_tail_sample_rate(),
        requests,
    };
    HttpResponse::try_from_json(&payload)
        .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail"))
}

fn build_sse_header(
    extra_headers: &[(HeaderName, HeaderValue)],
) -> pingora::Result<ResponseHeader> {
    let mut header = ResponseHeader::build(StatusCode::OK, Some(10))?;
    header.insert_header(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    )?;
    header.insert_header(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    )?;
    header.insert_header(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    )?;
    let chunked = HTTP_HEADER_TRANSFER_CHUNKED.clone();
    header.insert_header(chunked.0, chunked.1)?;
    for (name, value) in security_headers() {
        header.insert_header(name, value)?;
    }
    for (name, value) in extra_headers {
        header.append_header(name.clone(), value.clone())?;
    }
    Ok(header)
}

async fn write_sse_chunk(session: &mut Session, data: Bytes) -> bool {
    session.write_response_body(Some(data), false).await.is_ok()
}

fn format_sse_event(entry: &LiveRequestEntry) -> Option<Bytes> {
    let json = serde_json::to_string(entry).ok()?;
    Some(Bytes::from(format!("data: {json}\n\n")))
}

async fn wait_for_client_disconnect(session: &mut Session) {
    match session.downstream_session.read_body_or_idle(true).await {
        Err(_) => {},
        Ok(_) => std::future::pending::<()>().await,
    }
}

async fn stream_sse_loop(
    session: &mut Session,
    filter: &LiveRequestFilter,
    read_only: bool,
    rx: &mut broadcast::Receiver<LiveRequestEntry>,
) -> bool {
    let mut keepalive = tokio::time::interval(SSE_KEEPALIVE_INTERVAL);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the immediate first tick so keepalive starts after 15s.
    keepalive.tick().await;
    let deadline = tokio::time::sleep(SSE_MAX_LIFETIME);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            _ = &mut deadline => return true,
            _ = keepalive.tick() => {
                if !write_sse_chunk(session, Bytes::from_static(b": keepalive\n\n")).await {
                    return false;
                }
            }
            recv = rx.recv() => {
                match recv {
                    Ok(entry) => {
                        if entry.matches(filter)
                            && let Some(chunk) = format_sse_event(&mask_live_entry(entry, read_only))
                            && !write_sse_chunk(session, chunk).await
                        {
                            return false;
                        }
                    },
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        let note = Bytes::from(format!(": lagged {skipped}\n\n"));
                        if !write_sse_chunk(session, note).await {
                            return false;
                        }
                    },
                    Err(broadcast::error::RecvError::Closed) => return true,
                }
            }
            _ = wait_for_client_disconnect(session) => return false,
        }
    }
}

/// `GET /api/debug/requests/stream` SSE handler.
pub(super) async fn handle_requests_stream(
    session: &mut Session,
    ctx: &mut Ctx,
    read_only: bool,
    extra_headers: &[(HeaderName, HeaderValue)],
) -> pingora::Result<HttpResponse> {
    let query = session.req_header().uri.query().map(str::to_string);
    apply_live_controls(query.as_deref(), !read_only, false);
    let filter = parse_live_filter(query.as_deref());

    let (_guard, mut rx) = match subscribe_live_requests() {
        Ok(sub) => sub,
        Err(reason) => {
            return Ok(json_error(StatusCode::TOO_MANY_REQUESTS, reason));
        },
    };

    if let Some(c) = session
        .downstream_modules_ctx
        .get_mut::<pingap_core::ResponseCompression>()
        && c.is_header_phase()
    {
        c.adjust_level(0);
    }

    let header = build_sse_header(extra_headers)?;
    ctx.state.status = Some(StatusCode::OK);
    if let Err(err) =
        session.write_response_header(Box::new(header), false).await
    {
        debug!(error = %err, "failed writing SSE response header");
        return Ok(ignore_response());
    }
    if !write_sse_chunk(session, Bytes::from_static(b": connected\n\n")).await {
        return Ok(ignore_response());
    }

    if stream_sse_loop(session, &filter, read_only, &mut rx).await {
        let _ = session.write_response_body(None, true).await;
        let _ = session.finish_body().await;
    }
    Ok(ignore_response())
}

/// `GET /api/bans` handler.
pub(super) fn handle_get_bans() -> HttpResponse {
    let payload = BansResponse {
        bans: list_active_bans(),
    };
    HttpResponse::try_from_json(&payload)
        .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail"))
}

/// `POST /api/bans` handler.
pub(super) async fn handle_post_ban(
    session: &mut Session,
) -> pingora::Result<HttpResponse> {
    let body = get_request_body(session).await?;
    let payload: ManualBanPayload = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return Ok(json_error(StatusCode::BAD_REQUEST, err.to_string()));
        },
    };
    let duration_secs = payload.duration_secs.unwrap_or(900);
    let reason = payload
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .unwrap_or("Manual ban");

    let ban = match ban_ip_manual(payload.ip.trim(), duration_secs, reason) {
        Ok(entry) => entry,
        Err(err) => return Ok(json_error(StatusCode::BAD_REQUEST, err)),
    };

    crate::webhook::send_notification(NotificationData {
        category: "auto_ban".to_string(),
        level: NotificationLevel::Warn,
        title: format!("Manual IP ban added: {}", ban.ip),
        message: format!(
            "ip: {}, duration_secs: {}, reason: {}",
            ban.ip, duration_secs, ban.reason
        ),
    })
    .await;

    Ok(HttpResponse::try_from_json(&BanCreatedResponse { ban })
        .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail")))
}

/// `DELETE /api/bans/<ip>` handler.
pub(super) fn handle_delete_ban(raw_ip_segment: &str) -> HttpResponse {
    let decoded = urlencoding::decode(raw_ip_segment)
        .map(|val| val.into_owned())
        .unwrap_or_else(|_| raw_ip_segment.to_string());
    let removed = unban_ip(decoded.trim());
    HttpResponse::try_from_json(&UnbanResponse { removed })
        .unwrap_or_else(|_| HttpResponse::unknown_error("Json serde fail"))
}
