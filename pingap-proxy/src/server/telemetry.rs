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

use super::{LOG_TARGET, Server};
use bstr::ByteSlice;
use bytes::BytesMut;
use http::StatusCode;
use pingap_core::Ctx;
use pingora::proxy::Session;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tracing::{error, info};

/// Access-log lines dropped because the async logger channel was full.
pub(super) static ACCESS_LOG_DROPPED: AtomicU64 = AtomicU64::new(0);

impl Server {
    pub(super) fn write_access_log(&self, buf: BytesMut, to_application: bool) {
        let logger = self.access_logger.load();
        let Some(sender) = &logger.sender else {
            let msg = buf.as_bstr();
            info!(target: LOG_TARGET, "{msg}");
            return;
        };
        let Err(err) = sender.try_send(buf) else {
            return;
        };
        // At shutdown the async logger task stops taking lines (`Closed`):
        // write draining requests to the application log so final access lines
        // are preserved. Under live overload (`Full`), drop rather than block
        // Tokio worker threads on synchronous stdout/stderr writes.
        if (logger.to_application || to_application)
            && let tokio::sync::mpsc::error::TrySendError::Closed(msg) = err
        {
            info!(target: LOG_TARGET, "{}", msg.as_bstr());
            return;
        }
        // Channel full: drop the line rather than block the request path, but
        // surface the loss so operators can size the buffer.
        let dropped = ACCESS_LOG_DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
        #[cfg(feature = "tracing")]
        {
            let rt = self.runtime.load();
            if (rt.prometheus_push_target.is_some()
                || rt.prometheus_pull_path.is_some())
                && let Some(prom) = self.prometheus.get()
            {
                prom.on_access_log_dropped();
            }
        }
        // Rate-limit the warning: log every power-of-two drop so a saturated
        // channel does not flood the error log.
        if dropped.is_power_of_two() {
            error!(
                target: LOG_TARGET,
                dropped,
                "access log channel full, dropping lines"
            );
        }
    }
}

fn build_request_recent_event(
    kind: pingap_core::RecentEventKind,
    server_name: &str,
    session: &Session,
    ctx: &Ctx,
    status: Option<u16>,
    category: Option<String>,
    message: String,
) -> pingap_core::RecentEvent {
    let header = session.req_header();
    let client_ip = ctx
        .conn
        .client_ip
        .as_deref()
        .map(str::to_string)
        .or_else(|| ctx.conn.remote_addr.as_deref().map(str::to_string));
    pingap_core::RecentEvent {
        kind,
        server: Some(server_name.to_string()),
        location: (!ctx.upstream.location.is_empty())
            .then(|| ctx.upstream.location.to_string()),
        status,
        method: Some(header.method.as_str().to_string()),
        host: pingap_core::get_host(header).map(str::to_string),
        uri: Some(header.uri.to_string()),
        client_ip,
        category,
        message,
        ..Default::default()
    }
}

pub(super) fn record_5xx_recent_event(
    server_name: &str,
    session: &Session,
    e: Option<&pingora::Error>,
    ctx: &Ctx,
) {
    let Some(status) = ctx.state.status.filter(|s| s.as_u16() >= 500) else {
        return;
    };
    let message = e
        .map(|err| err.to_string())
        .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
    pingap_core::record_recent_event(build_request_recent_event(
        pingap_core::RecentEventKind::Status5xx,
        server_name,
        session,
        ctx,
        Some(status.as_u16()),
        None,
        message,
    ));
}

pub(super) fn record_slow_recent_event(
    server_name: &str,
    session: &Session,
    status: StatusCode,
    header_latency: Option<Duration>,
    ctx: &Ctx,
) {
    if ctx.state.admin || session.subrequest_ctx.is_some() {
        return;
    }
    let Some(latency) = header_latency else {
        return;
    };
    let Some(threshold) = ctx
        .upstream
        .upstream_instance
        .as_ref()
        .and_then(|upstream| upstream.slow_threshold())
    else {
        return;
    };
    if latency <= threshold {
        return;
    }
    let category =
        (!ctx.upstream.name.is_empty()).then(|| ctx.upstream.name.to_string());
    let message = format!(
        "upstream backend {} header latency {}ms exceeded threshold {}ms",
        ctx.upstream.address,
        latency.as_millis(),
        threshold.as_millis(),
    );
    pingap_core::record_recent_event(build_request_recent_event(
        pingap_core::RecentEventKind::Slow,
        server_name,
        session,
        ctx,
        Some(status.as_u16()),
        category,
        message,
    ));
}

struct LiveRequestMeta<'a> {
    uri: &'a http::Uri,
    path: &'a str,
    host: &'a str,
    client_ip: std::borrow::Cow<'a, str>,
    latency_ms: u64,
    resp_bytes: u64,
}

fn upstream_latency_ms(ctx: &Ctx) -> Option<u64> {
    match (
        ctx.get_upstream_processing_time(),
        ctx.get_upstream_response_time(),
    ) {
        (Some(proc_ms), resp_ms) => {
            Some(u64::from(proc_ms) + resp_ms.map_or(0, u64::from))
        },
        (None, Some(resp_ms)) => Some(u64::from(resp_ms)),
        (None, None) => None,
    }
}

fn build_live_request_entry(
    server_name: &str,
    session: &Session,
    ctx: &Ctx,
    meta: LiveRequestMeta<'_>,
) -> pingap_core::LiveRequestEntry {
    let scheme = if ctx.conn.tls_version.is_some() {
        "https"
    } else {
        "http"
    };
    let uri = meta.uri.path_and_query().map_or_else(
        || meta.uri.path().to_string(),
        |pq| pq.as_str().to_string(),
    );
    let proto = if session.is_http2() {
        "HTTP/2.0"
    } else {
        "HTTP/1.1"
    };
    pingap_core::LiveRequestEntry {
        id: 0,
        timestamp: pingap_core::now_ms(),
        server: server_name.to_string(),
        scheme: scheme.to_string(),
        host: meta.host.to_string(),
        method: session.req_header().method.as_str().to_string(),
        uri,
        path: meta.path.to_string(),
        location: ctx.upstream.location.to_string(),
        upstream: ctx.upstream.name.to_string(),
        upstream_addr: ctx.upstream.address.to_string(),
        status: ctx.state.status.map_or(0, |status| status.as_u16()),
        latency_ms: meta.latency_ms,
        upstream_latency_ms: upstream_latency_ms(ctx),
        req_bytes: ctx.state.payload_size as u64,
        resp_bytes: meta.resp_bytes,
        client_ip: meta.client_ip.into_owned(),
        request_id: ctx.state.request_id.clone(),
        proto: proto.to_string(),
        tls_version: ctx.conn.tls_version.as_deref().map(str::to_string),
    }
}

pub(super) fn record_request_telemetry(
    server_name: &str,
    session: &Session,
    e: Option<&pingora::Error>,
    ctx: &Ctx,
    latency_ms: u64,
) {
    let traffic_enabled = pingap_performance::is_traffic_enabled();
    let live_tail_sample = pingap_core::should_sample_live_request();
    if !traffic_enabled && !live_tail_sample {
        record_5xx_recent_event(server_name, session, e, ctx);
        return;
    }
    let req_header = session.req_header();
    let uri = ctx
        .features
        .as_ref()
        .and_then(|features| features.original_uri.as_ref())
        .unwrap_or(&req_header.uri);
    let norm_path = pingap_core::normalize_path(uri.path());
    let path = if norm_path.is_empty() {
        "/"
    } else {
        norm_path.as_ref()
    };
    let host = pingap_core::get_host(req_header).unwrap_or_default();
    let client_ip = match &ctx.conn.client_ip {
        Some(ip) => std::borrow::Cow::Borrowed(ip.as_str()),
        None => pingap_core::resolve_client_ip_str(
            session,
            ctx.conn.remote_addr.as_deref(),
        ),
    };
    let sent_bytes = session.body_bytes_sent() as u64;
    if traffic_enabled {
        let user_agent = req_header
            .headers
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let referer = req_header
            .headers
            .get(http::header::REFERER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        pingap_performance::record_traffic_request_with_meta(
            ctx,
            pingap_performance::TrafficRequestMeta {
                host,
                path,
                client_ip: client_ip.as_ref(),
                user_agent,
                referer,
                country: ctx.conn.country.as_deref(),
                sent_bytes,
            },
            e,
        );
    }
    record_5xx_recent_event(server_name, session, e, ctx);
    if live_tail_sample {
        let entry = build_live_request_entry(
            server_name,
            session,
            ctx,
            LiveRequestMeta {
                uri,
                path,
                host,
                client_ip,
                latency_ms,
                resp_bytes: sent_bytes,
            },
        );
        pingap_core::record_live_request(entry);
    }
}
